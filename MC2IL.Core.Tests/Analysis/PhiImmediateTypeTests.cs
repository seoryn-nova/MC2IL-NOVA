using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class PhiImmediateTypeTests
{
    private static readonly SystemTypesContext Types = TestGameLoader.LoadSimple2019Game().SystemTypes;

    private static (bool Changed, LocalVariable Destination) Infer(TypeAnalysisContext inputType, long immediateValue)
    {
        var destination = new LocalVariable("merged", new Register(null, "merged"));
        var source = new LocalVariable("typed", new Register(null, "typed"), inputType);
        var phi = new Instruction(-1, OpCode.Phi, Ops(destination, new Immediate(immediateValue), source));
        var changed = LocalVariables.PropagatePhi(phi, new Dictionary<LocalVariable, Instruction?>());
        return (changed, destination);
    }

    private static (bool Changed, LocalVariable Destination) InferPair(TypeAnalysisContext firstType, TypeAnalysisContext secondType)
    {
        var destination = new LocalVariable("merged", new Register(null, "merged"));
        var first = new LocalVariable("first", new Register(null, "first"), firstType);
        var second = new LocalVariable("second", new Register(null, "second"), secondType);
        var phi = new Instruction(-1, OpCode.Phi, Ops(destination, first, second));
        var changed = LocalVariables.PropagatePhi(phi, new Dictionary<LocalVariable, Instruction?>());
        return (changed, destination);
    }

    [Test]
    public void RuntimeClassPhiJoinsSeparateHandlesForSameRepresentedType()
    {
        var owner = Types.SystemObjectType;
        var first = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var second = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);

        var (changed, destination) = InferPair(first, second);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(first));
    }

    [Test]
    public void RuntimeClassPhiRejectsDifferentRepresentedTypes()
    {
        var firstOwner = Types.SystemObjectType;
        var secondOwner = Types.SystemStringType;
        var first = new RuntimeClassTypeAnalysisContext(firstOwner, firstOwner.DeclaringAssembly);
        var second = new RuntimeClassTypeAnalysisContext(secondOwner, secondOwner.DeclaringAssembly);

        var (changed, destination) = InferPair(first, second);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void StaticFieldStoragePhiJoinsSeparateHandlesForSameOwner()
    {
        var owner = Types.SystemObjectType;
        var first = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var second = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);

        var (changed, destination) = InferPair(first, second);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(first));
    }

    [Test]
    public void StaticFieldStoragePhiRejectsDifferentOwners()
    {
        var firstOwner = Types.SystemObjectType;
        var secondOwner = Types.SystemStringType;
        var first = new StaticFieldStorageTypeAnalysisContext(firstOwner, firstOwner.DeclaringAssembly);
        var second = new StaticFieldStorageTypeAnalysisContext(secondOwner, secondOwner.DeclaringAssembly);

        var (changed, destination) = InferPair(first, second);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void Int32PhiInfersTypeFromImmediateOne()
    {
        var expected = Types.SystemInt32Type;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiInfersTypeFromImmediateOne()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiAcceptsMaximumUnsignedValue()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, uint.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiAcceptsSignExtended32BitPattern()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, -1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void Int32PhiRejectsPositiveValueOutsideItsRange()
    {
        var (changed, destination) = Infer(Types.SystemInt32Type, (long)int.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void UInt32PhiRejectsValueOutsideItsBitWidth()
    {
        var (changed, destination) = Infer(Types.SystemUInt32Type, (long)uint.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void ReferencePhiRejectsNonZeroImmediate()
    {
        var (changed, destination) = Infer(Types.SystemStringType, 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void ReferencePhiRetainsNullImmediateCompatibility()
    {
        var expected = Types.SystemStringType;
        var (changed, destination) = Infer(expected, 0);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BooleanPhiAcceptsOneAsTrue()
    {
        var expected = Types.SystemBooleanType;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void SBytePhiAcceptsMaximumValue()
    {
        var expected = Types.SystemSByteType;
        var (changed, destination) = Infer(expected, sbyte.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void SBytePhiRejectsValueAboveItsRange()
    {
        var (changed, destination) = Infer(Types.SystemSByteType, (long)sbyte.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void BytePhiAcceptsMaximumValue()
    {
        var expected = Types.SystemByteType;
        var (changed, destination) = Infer(expected, byte.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BytePhiRejectsNegativeValue()
    {
        var (changed, destination) = Infer(Types.SystemByteType, -1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void Int16PhiAcceptsMinimumValue()
    {
        var expected = Types.SystemInt16Type;
        var (changed, destination) = Infer(expected, short.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void Int16PhiRejectsValueBelowItsRange()
    {
        var (changed, destination) = Infer(Types.SystemInt16Type, (long)short.MinValue - 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void UInt16PhiAcceptsMaximumValue()
    {
        var expected = Types.SystemUInt16Type;
        var (changed, destination) = Infer(expected, ushort.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt16PhiRejectsNegativeValue()
    {
        var (changed, destination) = Infer(Types.SystemUInt16Type, -1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void CharPhiAcceptsMaximumCodeUnit()
    {
        var expected = Types.SystemCharType;
        var (changed, destination) = Infer(expected, char.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BooleanPhiRejectsValuesOtherThanZeroOrOne()
    {
        var (changed, destination) = Infer(Types.SystemBooleanType, 2);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void Int64PhiAcceptsMinimumSignedValue()
    {
        var expected = Types.SystemInt64Type;
        var (changed, destination) = Infer(expected, long.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt64PhiAcceptsSignBitPatternStoredInSignedImmediate()
    {
        var expected = Types.SystemUInt64Type;
        var (changed, destination) = Infer(expected, long.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void NativePointerPhiDoesNotGuessFromNonZeroImmediate()
    {
        var (changed, destination) = Infer(Types.SystemIntPtrType, 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void BooleanEqualOneFalseEdgeProvesZero()
    {
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var condition = new LocalVariable("condition", new Register(null, "condition"), Types.SystemBooleanType);
        var comparison = new Instruction(-1, OpCode.CheckEqual,
            Ops(condition, flag, new Immediate(1)));
        var definitions = new Dictionary<LocalVariable, Instruction?> { [condition] = comparison };

        Assert.That(LocalVariables.ConditionProvesZero(
            condition, conditionValue: false, flag, definitions, new HashSet<LocalVariable>()), Is.True);
    }

    [Test]
    public void BooleanNotEqualOneTrueEdgeProvesZero()
    {
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var condition = new LocalVariable("condition", new Register(null, "condition"), Types.SystemBooleanType);
        var comparison = new Instruction(-1, OpCode.CheckNotEqual,
            Ops(condition, flag, new Immediate(1)));
        var definitions = new Dictionary<LocalVariable, Instruction?> { [condition] = comparison };

        Assert.That(LocalVariables.ConditionProvesZero(
            condition, conditionValue: true, flag, definitions, new HashSet<LocalVariable>()), Is.True);
    }

    [Test]
    public void BooleanEqualOneTrueEdgeDoesNotProveZero()
    {
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var condition = new LocalVariable("condition", new Register(null, "condition"), Types.SystemBooleanType);
        var comparison = new Instruction(-1, OpCode.CheckEqual,
            Ops(condition, flag, new Immediate(1)));
        var definitions = new Dictionary<LocalVariable, Instruction?> { [condition] = comparison };

        Assert.That(LocalVariables.ConditionProvesZero(
            condition, conditionValue: true, flag, definitions, new HashSet<LocalVariable>()), Is.False);
    }

    [Test]
    public void IntegerEqualOneFalseEdgeDoesNotProveZero()
    {
        var value = new LocalVariable("value", new Register(null, "value"), Types.SystemInt32Type);
        var condition = new LocalVariable("condition", new Register(null, "condition"), Types.SystemBooleanType);
        var comparison = new Instruction(-1, OpCode.CheckEqual,
            Ops(condition, value, new Immediate(1)));
        var definitions = new Dictionary<LocalVariable, Instruction?> { [condition] = comparison };

        Assert.That(LocalVariables.ConditionProvesZero(
            condition, conditionValue: false, value, definitions, new HashSet<LocalVariable>()), Is.False);
    }
}
