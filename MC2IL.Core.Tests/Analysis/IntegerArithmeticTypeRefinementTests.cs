using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class IntegerArithmeticTypeRefinementTests
{
    private static readonly ApplicationAnalysisContext Context = TestGameLoader.LoadSimple2022Game();
    private static readonly SystemTypesContext Types = Context.SystemTypes;
    private static readonly MethodAnalysisContext Method = Context.Assemblies
        .SelectMany(assembly => assembly.Types)
        .SelectMany(type => type.Methods)
        .First();

    private static Instruction Subtract(LocalVariable destination, LocalVariable left, LocalVariable right) =>
        new(0, OpCode.Subtract, destination, left, right) { OperandWidth = 32 };

    [Test]
    public void IntPtrMValueFieldProvesItsReceiverType()
    {
        var field = Types.SystemIntPtrType.Fields.Single(candidate => candidate.Name == "m_value");
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemInt32Type);
        var fieldReference = new FieldReference(field, receiver, 0);

        Assert.That(LocalVariables.NativePointerWrapperReceiverType(fieldReference),
            Is.SameAs(Types.SystemIntPtrType));
    }

    [Test]
    public void IntPtrMValueFieldProofRejectsWrongOffset()
    {
        var field = Types.SystemIntPtrType.Fields.Single(candidate => candidate.Name == "m_value");
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemInt32Type);
        var fieldReference = new FieldReference(field, receiver, 4);

        Assert.That(LocalVariables.NativePointerWrapperReceiverType(fieldReference), Is.Null);
    }

    [Test]
    public void IntPtrArithmeticRefinesDestinationOnlyWhenUsedAsMemoryAddress()
    {
        var destination = new LocalVariable("pointerResult", new Register(null, "r0"), Types.SystemInt32Type);
        var pointer = new LocalVariable("pointer", new Register(null, "r4"), Types.SystemIntPtrType);
        var objectAddress = new LocalVariable("objectAddress", new Register(null, "r5"), Types.SystemObjectType);
        var arithmetic = new Instruction(0, OpCode.Subtract, destination, pointer, objectAddress)
        {
            OperandWidth = 32
        };
        var dereferenceResult = new LocalVariable("loaded", new Register(null, "r1"), Types.SystemUInt32Type);
        var dereference = new Instruction(1, OpCode.Move, dereferenceResult,
            new MemoryOperand(destination, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateArmV7NativePointerArithmetic(
            arithmetic, new List<Instruction> { arithmetic, dereference }, pointerSize: 4);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemIntPtrType));
    }

    [Test]
    public void IntPtrArithmeticDoesNotRetypeScalarOnlyResult()
    {
        var destination = new LocalVariable("scalarResult", new Register(null, "r0"), Types.SystemInt32Type);
        var pointer = new LocalVariable("pointer", new Register(null, "r4"), Types.SystemIntPtrType);
        var offset = new LocalVariable("offset", new Register(null, "r5"), Types.SystemInt32Type);
        var arithmetic = new Instruction(0, OpCode.Add, destination, pointer, offset)
        {
            OperandWidth = 32
        };
        var comparison = new Instruction(1, OpCode.CheckEqual,
            new LocalVariable("condition", new Register(null, "r1"), Types.SystemBooleanType),
            destination, new Immediate(0))
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateArmV7NativePointerArithmetic(
            arithmetic, new List<Instruction> { arithmetic, comparison }, pointerSize: 4);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void IntPtrArithmeticDoesNotInferFromUnprovenIntegerBase()
    {
        var destination = new LocalVariable("pointerResult", new Register(null, "r0"), Types.SystemInt32Type);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var offset = new LocalVariable("offset", new Register(null, "r5"), Types.SystemInt32Type);
        var arithmetic = new Instruction(0, OpCode.Add, destination, integer, offset)
        {
            OperandWidth = 32
        };
        var dereferenceResult = new LocalVariable("loaded", new Register(null, "r1"), Types.SystemUInt32Type);
        var dereference = new Instruction(1, OpCode.Move, dereferenceResult,
            new MemoryOperand(destination, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateArmV7NativePointerArithmetic(
            arithmetic, new List<Instruction> { arithmetic, dereference }, pointerSize: 4);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void RefinesStaleObjectWhenBitwiseInputsProveInt32()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var bitwiseAnd = new Instruction(0, OpCode.And, destination, integer, new Immediate(255))
        {
            OperandWidth = 32
        };

        Assert.That(LocalVariables.PropagateIntegerResult(bitwiseAnd, Method), Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void DoesNotRefineStaleObjectForBitwiseOperationWithUnknownOperand()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var unknown = new LocalVariable("unknown", new Register(null, "r5"));
        var bitwiseAnd = new Instruction(0, OpCode.And, destination, integer, unknown)
        {
            OperandWidth = 32
        };

        Assert.That(LocalVariables.PropagateIntegerResult(bitwiseAnd, Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void DoesNotRefineRuntimeClassHandleForBitwiseIntegerOperation()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            Types.SystemObjectType, Types.SystemObjectType.DeclaringAssembly);
        var destination = new LocalVariable("result", new Register(null, "r0"), runtimeClass);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var bitwiseAnd = new Instruction(0, OpCode.And, destination, integer, new Immediate(255))
        {
            OperandWidth = 32
        };

        Assert.That(LocalVariables.PropagateIntegerResult(bitwiseAnd, Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(runtimeClass));
    }

    [Test]
    public void NumericConversionRefinesStaleObjectDestinationToProvenNumericType()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var source = new LocalVariable("source", new Register(null, "r1"), Types.SystemSingleType);
        var conversion = new Instruction(0, OpCode.Convert, destination, source,
            new NumericConversion(NumericConversionKind.Float32ToInt32Truncate));

        Assert.That(LocalVariables.PropagateNumericConversion(conversion, Types), Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void NumericConversionDoesNotReplaceRuntimeClassHandle()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            Types.SystemObjectType, Types.SystemObjectType.DeclaringAssembly);
        var destination = new LocalVariable("result", new Register(null, "r0"), runtimeClass);
        var source = new LocalVariable("source", new Register(null, "r1"), Types.SystemSingleType);
        var conversion = new Instruction(0, OpCode.Convert, destination, source,
            new NumericConversion(NumericConversionKind.Float32ToInt32Truncate));

        Assert.That(LocalVariables.PropagateNumericConversion(conversion, Types), Is.False);
        Assert.That(destination.Type, Is.SameAs(runtimeClass));
    }

    [Test]
    public void NumericConversionRefinesStaleObjectSourceToProvenInputType()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"));
        var source = new LocalVariable("source", new Register(null, "r1"), Types.SystemObjectType);
        var conversion = new Instruction(0, OpCode.Convert, destination, source,
            new NumericConversion(NumericConversionKind.Float32ToInt32Truncate));

        Assert.That(LocalVariables.PropagateNumericConversion(conversion, Types), Is.True);
        Assert.That(source.Type, Is.SameAs(Types.SystemSingleType));
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void DeclaredCallResultRefinesStaleObjectLocalToInt32()
    {
        var destination = new LocalVariable("returnValue", new Register(null, "r0"), Types.SystemObjectType);

        var changed = LocalVariables.PropagateCallResultType(destination, Types.SystemInt32Type);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void DeclaredCallResultRefinesStaleObjectLocalToBoolean()
    {
        var destination = new LocalVariable("returnValue", new Register(null, "r0"), Types.SystemObjectType);

        var changed = LocalVariables.PropagateCallResultType(destination, Types.SystemBooleanType);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void DeclaredCallResultDoesNotReplaceSyntheticRuntimeClassHandle()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            Types.SystemObjectType, Types.SystemObjectType.DeclaringAssembly);
        var destination = new LocalVariable("returnValue", new Register(null, "r0"), runtimeClass);

        var changed = LocalVariables.PropagateCallResultType(destination, Types.SystemInt32Type);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.SameAs(runtimeClass));
    }

    [Test]
    public void RefinesStaleManagedReferenceWhenBothArithmeticInputsAreProvenInt32()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var defaultValue = new LocalVariable("default", new Register(null, "r5"), Types.SystemInt32Type);

        var changed = LocalVariables.PropagateIntegerArithmetic(
            Subtract(destination, defaultValue, minimum), Method);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void RefinesStaleGenericListReceiverToInt32ForLaterGetItemCall()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var defaultValue = new LocalVariable("default", new Register(null, "r5"), Types.SystemInt32Type);

        // The real-game failure had the same shape: a register previously used for
        // List<COW.RoomCreateCSEcoData> was overwritten by (Default - Min), but kept
        // the old reference type and was then emitted as the receiver of List.get_Item.
        Assert.That(LocalVariables.PropagateIntegerArithmetic(
            Subtract(destination, defaultValue, minimum), Method), Is.True);
        Assert.That(destination.Type?.FullName, Is.EqualTo("System.Int32"));
    }

    [Test]
    public void DoesNotRefineRuntimeClassHandleFromIntegerLookingOperands()
    {
        var representedType = Types.SystemObjectType;
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            representedType, representedType.DeclaringAssembly);
        var destination = new LocalVariable("classHandle", new Register(null, "r0"), runtimeClass);
        var left = new LocalVariable("left", new Register(null, "r4"), Types.SystemInt32Type);
        var right = new LocalVariable("right", new Register(null, "r5"), Types.SystemInt32Type);

        Assert.That(LocalVariables.PropagateIntegerArithmetic(
            Subtract(destination, left, right), Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(runtimeClass));
    }

    [Test]
    public void DoesNotRefineStaleReferenceWhenAnyArithmeticInputIsUnknown()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var known = new LocalVariable("known", new Register(null, "r4"), Types.SystemInt32Type);
        var unknown = new LocalVariable("unknown", new Register(null, "r5"));

        Assert.That(LocalVariables.PropagateIntegerArithmetic(
            Subtract(destination, known, unknown), Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void DoesNotReplaceAnAlreadyProvenNumericType()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemUInt32Type);
        var left = new LocalVariable("left", new Register(null, "r4"), Types.SystemInt32Type);
        var right = new LocalVariable("right", new Register(null, "r5"), Types.SystemInt32Type);

        Assert.That(LocalVariables.PropagateIntegerArithmetic(
            Subtract(destination, left, right), Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemUInt32Type));
    }
    [Test]
    public void PostSsaRefinementRepairsUniqueRegisterReuseWithProvenIntegerInputs()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var defaultValue = new LocalVariable("default", new Register(null, "r5"), Types.SystemInt32Type);
        var subtract = Subtract(destination, defaultValue, minimum);

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            new List<Instruction> { subtract }, Method);

        Assert.That(refined, Is.EqualTo(1));
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void PostSsaRefinementLeavesMultiplyDefinedLocalsUntouched()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var defaultValue = new LocalVariable("default", new Register(null, "r5"), Types.SystemInt32Type);
        var subtract = Subtract(destination, defaultValue, minimum);
        var otherDefinition = new Instruction(1, OpCode.Move, destination, new Immediate(0));

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            new List<Instruction> { subtract, otherDefinition }, Method);

        Assert.That(refined, Is.Zero);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void PostSsaRefinementLeavesUnknownIntegerInputsUntouched()
    {
        var destination = new LocalVariable("r0", new Register(null, "r0"), Types.SystemObjectType);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var unknown = new LocalVariable("unknown", new Register(null, "r5"));
        var subtract = Subtract(destination, unknown, minimum);

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            new List<Instruction> { subtract }, Method);

        Assert.That(refined, Is.Zero);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void PostSsaRefinementLeavesRuntimeHandlesUntouched()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            Types.SystemObjectType, Types.SystemObjectType.DeclaringAssembly);
        var destination = new LocalVariable("r0", new Register(null, "r0"), runtimeClass);
        var minimum = new LocalVariable("minimum", new Register(null, "r4"), Types.SystemInt32Type);
        var defaultValue = new LocalVariable("default", new Register(null, "r5"), Types.SystemInt32Type);
        var subtract = Subtract(destination, defaultValue, minimum);

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            new List<Instruction> { subtract }, Method);

        Assert.That(refined, Is.Zero);
        Assert.That(destination.Type, Is.SameAs(runtimeClass));
    }


    [Test]
    public void RefinesArithmeticResultWhenAddingCanonicalBooleanFlag()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var flag = new LocalVariable("flag", new Register(null, "r5"), Types.SystemBooleanType);
        var add = new Instruction(0, OpCode.Add, destination, integer, flag) { OperandWidth = 32 };

        Assert.That(LocalVariables.PropagateIntegerArithmetic(add, Method), Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void RefinesArithmeticResultWhenSubtractingCanonicalBooleanFlag()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"));
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var flag = new LocalVariable("flag", new Register(null, "r5"), Types.SystemBooleanType);
        var subtract = new Instruction(0, OpCode.Subtract, destination, integer, flag) { OperandWidth = 32 };

        Assert.That(LocalVariables.PropagateIntegerArithmetic(subtract, Method), Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void DoesNotInferBooleanArithmeticResultWhenOtherInputIsUnknown()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var flag = new LocalVariable("flag", new Register(null, "r4"), Types.SystemBooleanType);
        var unknown = new LocalVariable("unknown", new Register(null, "r5"));
        var add = new Instruction(0, OpCode.Add, destination, flag, unknown) { OperandWidth = 32 };

        Assert.That(LocalVariables.PropagateIntegerArithmetic(add, Method), Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void PostSsaRefinementAcceptsKnownBooleanAndInt32Operands()
    {
        var destination = new LocalVariable("result", new Register(null, "r0"), Types.SystemObjectType);
        var integer = new LocalVariable("integer", new Register(null, "r4"), Types.SystemInt32Type);
        var flag = new LocalVariable("flag", new Register(null, "r5"), Types.SystemBooleanType);
        var add = new Instruction(0, OpCode.Add, destination, integer, flag) { OperandWidth = 32 };

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            new List<Instruction> { add }, Method);

        Assert.That(refined, Is.EqualTo(1));
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }
}
