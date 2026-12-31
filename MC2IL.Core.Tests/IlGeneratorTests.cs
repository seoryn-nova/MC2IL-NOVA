using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using ReflectionMethodAttributes = System.Reflection.MethodAttributes;
using ReflectionTypeAttributes = System.Reflection.TypeAttributes;
using ReflectionFieldAttributes = System.Reflection.FieldAttributes;

namespace MC2IL.Core.Tests;

public class IlGeneratorTests
{
    [SetUp]
    public void Setup()
    {
        MC2ILApi.ResetInternalState();
        TestGameLoader.LoadSimple2019Game();
    }

    [Test]
    public void RuntimeHelpersClassInitReferenceEmitsLdtokenAndExternalCall()
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var systemTypes = appContext.SystemTypes;
        var ownerContext = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "ExternalClassInit", systemTypes.SystemObjectType,
            ReflectionTypeAttributes.Public);
        var callerContext = new InjectedMethodAnalysisContext(
            ownerContext, "InitializeStringType", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        callerContext.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.CallVoid,
                RuntimeHelpersRunClassConstructorReference.Instance, systemTypes.SystemStringType),
            new Instruction(1, OpCode.Return)
        ]);
        callerContext.Locals = [];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("ExternalClassInit.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object",
            TypeAttributes.Public | TypeAttributes.Class);
        var stringDefinition = new TypeDefinition("System", "String",
            TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.Class, objectDefinition);
        var ownerDefinition = new TypeDefinition("Tests", "ExternalClassInit",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(stringDefinition);
        module.TopLevelTypes.Add(ownerDefinition);
        systemTypes.SystemObjectType.PutExtraData("AsmResolverType", objectDefinition);
        systemTypes.SystemStringType.PutExtraData("AsmResolverType", stringDefinition);
        ownerContext.PutExtraData("AsmResolverType", ownerDefinition);

        var callerDefinition = new MethodDefinition("InitializeStringType",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        ownerDefinition.Methods.Add(callerDefinition);
        callerContext.PutExtraData("AsmResolverMethod", callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        var body = callerDefinition.CilMethodBody!;
        Assert.That(body.Instructions.Any(instruction => instruction.OpCode == CilOpCodes.Ldtoken
            && instruction.Operand?.ToString()?.Contains("String", StringComparison.Ordinal) == true), Is.True,
            "The represented managed type must become a RuntimeTypeHandle via ldtoken.");
        Assert.That(body.Instructions.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && instruction.Operand?.ToString()?.Contains("RunClassConstructor", StringComparison.Ordinal) == true), Is.True,
            "The call must target the real external RuntimeHelpers MemberReference.");
        Assert.That(body.Instructions.Any(instruction => instruction.OpCode == CilOpCodes.Ldnull), Is.False);
        Assert.That(body.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void IsInstanceUnwrapsRuntimeClassTargetAndEmitsManagedReferenceLocal()
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var systemTypes = appContext.SystemTypes;
        var ownerContext = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "RuntimeClassIsInstance", systemTypes.SystemObjectType,
            ReflectionTypeAttributes.Public);
        var callerContext = new InjectedMethodAnalysisContext(
            ownerContext, "EmitRuntimeClassIsInstance", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);

        var source = new LocalVariable("source", new Register(null, "r1"), systemTypes.SystemObjectType);
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            systemTypes.SystemStringType, systemTypes.SystemObjectType.DeclaringAssembly);
        var result = new LocalVariable("result", new Register(null, "r0"), runtimeClass);
        var isInstance = new Instruction(1, OpCode.IsInstance, result, source, runtimeClass);
        callerContext.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, source, new StringLiteral("DPI: ")),
            isInstance,
            new Instruction(2, OpCode.Return)
        ]);
        callerContext.Locals = [source, result];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("RuntimeClassIsInstance.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        // The minimal test-game metadata has no populated AsmResolver definitions for
        // these imported core types. Supply them explicitly so local signatures can be
        // emitted through the same type-definition path used by the real output builder.
        var objectDefinition = new TypeDefinition("System", "Object",
            TypeAttributes.Public | TypeAttributes.Class);
        var stringDefinition = new TypeDefinition("System", "String",
            TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.Class,
            objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(stringDefinition);
        systemTypes.SystemObjectType.PutExtraData("AsmResolverType", objectDefinition);
        systemTypes.SystemStringType.PutExtraData("AsmResolverType", stringDefinition);

        var ownerDefinition = new TypeDefinition("Tests", "RuntimeClassIsInstance",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(ownerDefinition);
        ownerContext.PutExtraData("AsmResolverType", ownerDefinition);

        var callerDefinition = new MethodDefinition("EmitRuntimeClassIsInstance",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        ownerDefinition.Methods.Add(callerDefinition);
        callerContext.PutExtraData("AsmResolverMethod", callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        Assert.That(isInstance.Operands[2], Is.SameAs(systemTypes.SystemStringType),
            "CIL isinst must target the represented managed type, not Il2CppClass/System.IntPtr.");
        Assert.That(result.Type, Is.SameAs(systemTypes.SystemStringType),
            "the isinst result local must have an object-reference signature.");

        var body = callerDefinition.CilMethodBody!;
        var isinst = body.Instructions.Single(instruction => instruction.OpCode == CilOpCodes.Isinst);
        Assert.That(isinst.Operand?.ToString(), Does.Contain("String"));
        Assert.That(body.LocalVariables.Any(local => local.VariableType.FullName == "System.String"), Is.True,
            "the result local must be emitted as System.String, not native int.");
        Assert.That(body.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void CSharpIlGenerationPrunesDetachedBlocksBeforeEmittingNativeMemoryReads()
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var systemTypes = appContext.SystemTypes;
        var ownerContext = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "ReachableOnlyCil", systemTypes.SystemObjectType,
            ReflectionTypeAttributes.Public);
        var callerContext = new InjectedMethodAnalysisContext(
            ownerContext, "EmitReachableOnly", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);

        var graph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Return)
        ]);

        var unreachablePointer = new LocalVariable(
            "unreachablePointer", new Register(null, "unreachablePointer"));
        var detached = new Block { ID = 100 };
        detached.Instructions.Add(new Instruction(100, OpCode.Move, unreachablePointer,
            new MemoryOperand(null, addend: 0))
        {
            OperandWidth = 32,
            MemoryAccessSize = 4
        });
        detached.Instructions.Add(new Instruction(101, OpCode.Return, unreachablePointer));
        graph.Blocks.Add(detached);

        callerContext.ControlFlowGraph = graph;
        callerContext.Locals = [];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("ReachableOnlyCil.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var ownerDefinition = new TypeDefinition("Tests", "ReachableOnlyCil",
            TypeAttributes.Public | TypeAttributes.Class,
            module.CorLibTypeFactory.Object.ToTypeDefOrRef());
        module.TopLevelTypes.Add(ownerDefinition);
        ownerContext.PutExtraData("AsmResolverType", ownerDefinition);

        var callerDefinition = new MethodDefinition("EmitReachableOnly",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        ownerDefinition.Methods.Add(callerDefinition);
        callerContext.PutExtraData("AsmResolverMethod", callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        Assert.That(graph.Blocks, Does.Not.Contain(detached),
            "A detached block containing a zero-base native load must be pruned before CIL is emitted.");
        Assert.That(callerDefinition.CilMethodBody!.Instructions.Any(
            instruction => instruction.OpCode == CilOpCodes.Ret), Is.True);
        Assert.That(callerDefinition.CilMethodBody.Instructions.Any(
            instruction => instruction.OpCode == CilOpCodes.Ldobj), Is.False);
    }

    [TestCase("System.Int64")]
    [TestCase("System.UInt64")]
    [TestCase("System.Double")]
    public void ArmV7PackInt64EmitsBitExactLowHighPair(string returnTypeName)
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var resultType = appContext.AllTypes.Single(type => type.FullName == returnTypeName);
        var systemObject = appContext.SystemTypes.SystemObjectType;
        var systemVoid = appContext.SystemTypes.SystemVoidType;
        var systemInt32 = appContext.SystemTypes.SystemInt32Type;

        var callerContext = new InjectedMethodAnalysisContext(
            systemObject, "PackArmV7Pair", systemVoid,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);

        var low = new LocalVariable("low", new Register(null, "low"), resultType);
        var high = new LocalVariable("high", new Register(null, "high"), resultType);
        var result = new LocalVariable("result", new Register(null, "result"), resultType);
        callerContext.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, low, Imm(0x89ABCDEF)),
            new Instruction(1, OpCode.Move, high, Imm(0x01234567)),
            new Instruction(2, OpCode.PackInt64, result, resultType, low, high),
            new Instruction(3, OpCode.Return)
        ]);
        callerContext.Locals = [low, high, result];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("ArmV7Pair.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        // The minimal test-game metadata does not carry full AsmResolver definitions for
        // every primitive numeric type. Supply the exact local type definition used by
        // this isolated generated-IL test instead of relying on an absent assembly map.
        var pairTypeDefinition = new TypeDefinition("System",
            returnTypeName.Substring("System.".Length), TypeAttributes.Public | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(pairTypeDefinition);
        resultType.PutExtraData("AsmResolverType", pairTypeDefinition);
        var int32Definition = new TypeDefinition("System", "Int32",
            TypeAttributes.Public | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(int32Definition);
        appContext.SystemTypes.SystemInt32Type.PutExtraData("AsmResolverType", int32Definition);

        var typeDefinition = new TypeDefinition("Tests", "ArmV7Pair",
            TypeAttributes.Public | TypeAttributes.Class);
        module.TopLevelTypes.Add(typeDefinition);
        var callerDefinition = new MethodDefinition("PackArmV7Pair",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        typeDefinition.Methods.Add(callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Conv_U4), Is.True);
        Assert.That(il.Count(instruction => instruction.OpCode == CilOpCodes.Conv_U8), Is.EqualTo(2));
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Shl), Is.True);
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Or), Is.True);
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ret), Is.True);

        var bitReinterpretCall = il.FirstOrDefault(instruction =>
            instruction.OpCode == CilOpCodes.Call
            && instruction.Operand?.ToString()?.Contains("Int64BitsToDouble", StringComparison.Ordinal) == true);
        Assert.That(bitReinterpretCall != null, Is.EqualTo(returnTypeName == "System.Double"));
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(2));
    }

    [TestCase("System.Int64", 0, false)]
    [TestCase("System.Int64", 4, true)]
    [TestCase("System.UInt64", 0, false)]
    [TestCase("System.UInt64", 4, true)]
    public void ArmV7UnpackParameterWordUsesTyped64BitLaneExtraction(
        string sourceTypeName, int byteOffset, bool expectsHighWordShift)
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var sourceType = appContext.AllTypes.Single(type => type.FullName == sourceTypeName);
        var int32Type = appContext.SystemTypes.SystemInt32Type;
        var systemObject = appContext.SystemTypes.SystemObjectType;
        var systemVoid = appContext.SystemTypes.SystemVoidType;

        var callerContext = new InjectedMethodAnalysisContext(
            systemObject, "UnpackArmV7PairWord", int32Type,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [sourceType]);
        var source = new LocalVariable("source", new Register(null, "source"), sourceType);
        var result = new LocalVariable("result", new Register(null, "result"), int32Type);
        callerContext.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.UnpackParameterWord, result, source, new Immediate(byteOffset)),
            new Instruction(1, OpCode.Return, result)
        ]);
        callerContext.Locals = [source, result];
        callerContext.ParameterLocals = [source];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("ArmV7UnpackPair.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var sourceTypeDefinition = new TypeDefinition(
            "System", sourceTypeName.Substring("System.".Length),
            TypeAttributes.Public | TypeAttributes.Sealed);
        var int32Definition = new TypeDefinition(
            "System", "Int32", TypeAttributes.Public | TypeAttributes.Sealed);
        var ownerDefinition = new TypeDefinition(
            "Tests", "ArmV7UnpackPair", TypeAttributes.Public | TypeAttributes.Class);
        module.TopLevelTypes.Add(sourceTypeDefinition);
        module.TopLevelTypes.Add(int32Definition);
        module.TopLevelTypes.Add(ownerDefinition);
        sourceType.PutExtraData("AsmResolverType", sourceTypeDefinition);
        int32Type.PutExtraData("AsmResolverType", int32Definition);
        systemObject.PutExtraData("AsmResolverType", ownerDefinition);

        var callerDefinition = new MethodDefinition(
            "UnpackArmV7PairWord", MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(
                module.CorLibTypeFactory.Int32,
                [sourceTypeDefinition.ToTypeSignature()]));
        ownerDefinition.Methods.Add(callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldind_I4), Is.False,
            "a scalar 64-bit lane must not be read through a pointer to the managed local");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Conv_I4), Is.True);
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Shr_Un),
            Is.EqualTo(expectsHighWordShift));
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldarga
            || instruction.OpCode == CilOpCodes.Ldarga_S), Is.False,
            "scalar lane extraction should use the parameter value, not its address");
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void GenericInstanceNewobjFindsAndClosesParameterlessConstructor()
    {
        var app = TestGameLoader.LoadSimple2022Game();
        var listDefinition = app.AllTypes.Single(type =>
            type.FullName == "System.Collections.Generic.List`1");
        var stringType = app.SystemTypes.SystemStringType;
        var allocatedType = listDefinition.MakeGenericInstanceType([stringType]);

        var constructor = IlGenerator.FindParameterlessConstructorForAllocation(allocatedType);

        Assert.That(constructor, Is.TypeOf<ConcreteGenericMethodAnalysisContext>());
        var closedConstructor = (ConcreteGenericMethodAnalysisContext)constructor!;
        Assert.That(closedConstructor.BaseMethodContext.Name, Is.EqualTo(".ctor"));
        Assert.That(closedConstructor.Parameters, Is.Empty);
        Assert.That(closedConstructor.DeclaringType, Is.TypeOf<GenericInstanceTypeAnalysisContext>());
        Assert.That(((GenericInstanceTypeAnalysisContext)closedConstructor.DeclaringType!).GenericArguments,
            Is.EqualTo(new[] { stringType }));
    }

    [Test]
    public void ConstructorCallThroughSsaMoveAliasIsFusedIntoNewobj()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var type = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "AllocatedObject", systemTypes.SystemObjectType,
            ReflectionTypeAttributes.Public);
        var constructor = type.InjectMethodContext(
            ".ctor", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public);
        var caller = new InjectedMethodAnalysisContext(
            type, "Create", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);

        var module = new ModuleDefinition("ConstructorAlias.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var typeDefinition = new TypeDefinition("Tests", "AllocatedObject",
            TypeAttributes.Public | TypeAttributes.Class,
            module.CorLibTypeFactory.Object.ToTypeDefOrRef());
        module.TopLevelTypes.Add(typeDefinition);
        type.PutExtraData("AsmResolverType", typeDefinition);

        var constructorDefinition = new MethodDefinition(
            ".ctor",
            MethodAttributes.Public | MethodAttributes.SpecialName,
            MethodSignature.CreateInstance(module.CorLibTypeFactory.Void));
        typeDefinition.Methods.Add(constructorDefinition);
        constructor.PutExtraData("AsmResolverMethod", constructorDefinition);

        var callerDefinition = new MethodDefinition(
            "Create",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        typeDefinition.Methods.Add(callerDefinition);

        var allocated = new LocalVariable("allocated", new Register(null, "r0"), type);
        var alias = new LocalVariable("alias", new Register(null, "r1"), type);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Newobj, allocated, type),
            new Instruction(1, OpCode.Move, alias, allocated),
            new Instruction(2, OpCode.CallVoid, constructor, alias),
            new Instruction(3, OpCode.Return)
        ]);
        caller.Locals = [allocated, alias];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        IlGenerator.GenerateIl(caller, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Newobj
            && ReferenceEquals(instruction.Operand, constructorDefinition)), Is.True,
            "the allocation and constructor must become one managed newobj");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldnull), Is.False,
            "a proven allocation must never be replaced with null");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && ReferenceEquals(instruction.Operand, constructorDefinition)), Is.False,
            "the separate native constructor call must be suppressed after fusion");
        Assert.That(caller.AnalysisWarnings, Is.Empty);
    }

    [Test]
    public void StaticCall_DoesNotLoadMethodInfoOperand()
    {
        var appContext = MC2ILApi.CurrentAppContext!;
        var systemObject = appContext.SystemTypes.SystemObjectType;
        var systemVoid = appContext.SystemTypes.SystemVoidType;
        var systemInt = appContext.SystemTypes.SystemInt32Type;

        var callerContext = new InjectedMethodAnalysisContext(
            systemObject,
            "Caller",
            systemVoid,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            []);

        var targetContext = new InjectedMethodAnalysisContext(
            systemObject,
            "TargetStatic",
            systemVoid,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [systemInt, systemInt]);

        var x = new LocalVariable("x", new Register(null, "x"));
        var y = new LocalVariable("y", new Register(null, "y"));

        var instructions = new List<Instruction>
        {
            
            new(0, OpCode.Move, x, Imm(5)),
            new(1, OpCode.Move, y, Imm(10)),
            // Operand layout: target, arg0, arg1, trailing-non-parameter.
            new(2, OpCode.CallVoid, targetContext, x, y, Imm(999)),
            new(3, OpCode.Return),
        };

        callerContext.ControlFlowGraph = new ISILControlFlowGraph(instructions);
        callerContext.Locals = [x, y];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("Test.dll", new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var typeDef = new TypeDefinition("MC2IL.Core.Tests", "IlGeneratorTestType", TypeAttributes.Class | TypeAttributes.Public);
        module.TopLevelTypes.Add(typeDef);

        var callerMethodDef = new MethodDefinition("Caller", MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        typeDef.Methods.Add(callerMethodDef);

        var targetMethodDef = new MethodDefinition("TargetStatic", MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void,
                [module.CorLibTypeFactory.Int32, module.CorLibTypeFactory.Int32]));
        typeDef.Methods.Add(targetMethodDef);
        targetContext.PutExtraData("AsmResolverMethod", targetMethodDef);

        IlGenerator.GenerateIl(callerContext, callerMethodDef);

        var il = callerMethodDef.CilMethodBody!.Instructions;

        Assert.That(il.Any(i => i.OpCode == CilOpCodes.Call), Is.True, "expected generated method to contain a call");
        Assert.That(il.Any(i => i.Operand is int intOperand && intOperand == 999), Is.False,
            "trailing non-parameter operand must not be emitted as a call argument");
        // Single-use argument expressions may be inlined, so the number of ldloc instructions is
        // an optimization detail. The target signature and absence of the trailing sentinel above
        // are the stable contract for this test.
    }

    [Test]
    public void NativeMemoryMoveToManagedReferenceDoesNotEmitNumericConversion()
    {
        var systemTypes = MC2ILApi.CurrentAppContext!.SystemTypes;
        var referenceContext = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests",
            "RecoveredReference",
            systemTypes.SystemObjectType,
            ReflectionTypeAttributes.Public);

        var callerContext = new InjectedMethodAnalysisContext(
            referenceContext,
            "ReadNativeReference",
            referenceContext,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            []);

        var destination = new LocalVariable("result", new Register(null, "r0"), referenceContext);
        var move = new Instruction(0, OpCode.Move, destination,
            new MemoryOperand(null, addend: 0x1000))
        {
            OperandWidth = 32,
            MemoryAccessSize = 4
        };
        callerContext.ControlFlowGraph = new ISILControlFlowGraph(
        [
            move,
            new Instruction(1, OpCode.Return, destination)
        ]);
        callerContext.Locals = [destination];
        callerContext.ParameterLocals = [];
        callerContext.AnalysisWarnings = [];

        var module = new ModuleDefinition("ManagedReferenceMove.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var typeDefinition = new TypeDefinition("Tests", "RecoveredReference",
            TypeAttributes.Public, module.CorLibTypeFactory.Object.ToTypeDefOrRef());
        module.TopLevelTypes.Add(typeDefinition);
        referenceContext.PutExtraData("AsmResolverType", typeDefinition);
        var referenceSignature = typeDefinition.ToTypeSignature();
        var callerDefinition = new MethodDefinition("ReadNativeReference",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(referenceSignature));
        typeDefinition.Methods.Add(callerDefinition);
        callerContext.PutExtraData("AsmResolverMethod", callerDefinition);

        IlGenerator.GenerateIl(callerContext, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldind_Ref), Is.True,
            "the native reference load must remain a managed reference load");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Conv_U4), Is.False,
            "a managed reference must not be converted to an integer before it is stored or returned");
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void UnreadLocalCleanupKeepsAddressedAndBranchTargetStores()
    {
        var module = new ModuleDefinition("Test.dll");
        var type = new TypeDefinition("Tests", "Locals", TypeAttributes.Public);
        module.TopLevelTypes.Add(type);
        var factory = module.CorLibTypeFactory;
        var method = new MethodDefinition("Cleanup", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Void, [factory.Boolean]));
        type.Methods.Add(method);
        var body = new CilMethodBody();
        method.CilMethodBody = body;

        var addressed = new CilLocalVariable(factory.Int32);
        var readUsingMacro = new CilLocalVariable(factory.Int32);
        var unused = new CilLocalVariable(factory.Int64);
        var writeAtJoin = new CilLocalVariable(factory.Int32);
        var neededCall = new CilLocalVariable(factory.String);
        foreach (var local in new[] { addressed, readUsingMacro, unused, writeAtJoin, neededCall })
            body.LocalVariables.Add(local);

        var deadLoad = new CilInstruction(CilOpCodes.Ldc_I8, 0L);
        var deadStore = new CilInstruction(CilOpCodes.Stloc, unused);
        var joinStore = new CilInstruction(CilOpCodes.Stloc_3);
        var sideEffect = new MethodDefinition("Prepare", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.String));
        type.Methods.Add(sideEffect);
        var il = body.Instructions;
        il.Add(CilOpCodes.Ldc_I4_1);
        il.Add(CilOpCodes.Stloc_0);
        il.Add(CilOpCodes.Ldc_I4_2);
        il.Add(CilOpCodes.Stloc_S, readUsingMacro);
        il.Add(deadLoad);
        il.Add(deadStore);
        il.Add(CilOpCodes.Ldc_I4_3);
        il.Add(CilOpCodes.Ldarg_0);
        il.Add(CilOpCodes.Brtrue, new CilInstructionLabel(joinStore));
        il.Add(CilOpCodes.Pop);
        il.Add(CilOpCodes.Ldc_I4_4);
        il.Add(joinStore);
        il.Add(CilOpCodes.Ldloca_S, addressed);
        il.Add(CilOpCodes.Pop);
        il.Add(CilOpCodes.Ldloc_1);
        il.Add(CilOpCodes.Pop);
        il.Add(CilOpCodes.Call, sideEffect);
        il.Add(CilOpCodes.Stloc, neededCall);
        il.Add(CilOpCodes.Ret);

        Assert.That(IlGenerator.RemoveUnreadSimpleLocalStores(body), Is.EqualTo(1));
        Assert.That(deadLoad.OpCode, Is.EqualTo(CilOpCodes.Nop));
        Assert.That(deadStore.OpCode, Is.EqualTo(CilOpCodes.Nop));
        Assert.That(il.Where(i => i.IsStloc()).Select(i => i.GetLocalVariable(body.LocalVariables)),
            Is.EqualTo(new[] { addressed, readUsingMacro, writeAtJoin, neededCall }));
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(2));
    }

    [TestCase(false)]
    [TestCase(true)]
    public void FieldReceiverKeepsOriginalReadOrderAcrossArgumentCall(bool hasSecondUse)
    {
        var systemTypes = MC2ILApi.CurrentAppContext!.SystemTypes;
        var type = new InjectedTypeAnalysisContext(systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "Widget", systemTypes.SystemObjectType, ReflectionTypeAttributes.Public);
        var field = type.InjectFieldContext("text", type, ReflectionFieldAttributes.Public);
        var caller = type.InjectMethodContext("UpdateText", systemTypes.SystemVoidType, ReflectionMethodAttributes.Public);
        var prepare = type.InjectMethodContext("BuildArgument", type, ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static);
        var apply = type.InjectMethodContext("Apply", systemTypes.SystemVoidType, ReflectionMethodAttributes.Public, type);

        var module = new ModuleDefinition("Test.dll", new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var widget = new TypeDefinition("Tests", "Widget", TypeAttributes.Public, module.CorLibTypeFactory.Object.ToTypeDefOrRef());
        module.TopLevelTypes.Add(widget);
        type.PutExtraData("AsmResolverType", widget);
        var widgetSignature = widget.ToTypeSignature();
        var textField = new FieldDefinition("text", FieldAttributes.Public, new FieldSignature(widgetSignature));
        widget.Fields.Add(textField);
        field.PutExtraData("AsmResolverField", textField);

        var callerDefinition = AddMethod(caller, MethodAttributes.Public,
            MethodSignature.CreateInstance(module.CorLibTypeFactory.Void));
        var prepareDefinition = AddMethod(prepare, MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(widgetSignature));
        var applyDefinition = AddMethod(apply, MethodAttributes.Public,
            MethodSignature.CreateInstance(module.CorLibTypeFactory.Void, [widgetSignature]));

        var self = new LocalVariable("this", new Register(null, "X0"), type) { IsThis = true };
        var receiver = new LocalVariable("receiver", new Register(null, "X1"), type);
        var argument = new LocalVariable("argument", new Register(null, "X2"), type);
        var instructions = new List<Instruction>
        {
            new(0, OpCode.Move, receiver, new FieldReference(field, self, 0)),
            new(1, OpCode.Call, prepare, argument),
            new(2, OpCode.CallVoid, apply, receiver, argument),
        };
        if (hasSecondUse)
            instructions.Add(new Instruction(3, OpCode.CallVoid, apply, receiver, Imm(0)));
        instructions.Add(new Instruction(4, OpCode.Return));
        caller.ControlFlowGraph = new ISILControlFlowGraph(instructions);
        caller.Locals = [self, receiver, argument];
        caller.ParameterLocals = [self];
        caller.AnalysisWarnings = [];

        IlGenerator.GenerateIl(caller, callerDefinition);

        var body = callerDefinition.CilMethodBody!;
        var il = body.Instructions.ToArray();
        var readIndex = Array.FindIndex(il, i => i.OpCode == CilOpCodes.Ldfld && ReferenceEquals(i.Operand, textField));
        var prepareIndex = Array.FindIndex(il, i => ReferenceEquals(i.Operand, prepareDefinition));
        var applyIndex = Array.FindIndex(il, i => ReferenceEquals(i.Operand, applyDefinition));
        var receiverStorage = body.LocalVariables[1];
        Assert.That(readIndex, Is.GreaterThanOrEqualTo(0).And.LessThan(prepareIndex));
        Assert.That(prepareIndex, Is.LessThan(applyIndex));
        Assert.That(il.Count(i => i.OpCode == CilOpCodes.Ldfld && ReferenceEquals(i.Operand, textField)), Is.EqualTo(1));
        Assert.That(il.Any(i => i.OpCode == CilOpCodes.Stloc && ReferenceEquals(i.Operand, receiverStorage)), Is.EqualTo(hasSecondUse));
        Assert.That(il.Any(i => i.OpCode == CilOpCodes.Ldloc && ReferenceEquals(i.Operand, receiverStorage)), Is.EqualTo(hasSecondUse));
        Assert.That(body.ComputeMaxStack(), Is.GreaterThan(0));
        return;

        MethodDefinition AddMethod(MethodAnalysisContext method, MethodAttributes attributes, MethodSignature signature)
        {
            var definition = new MethodDefinition(method.Name, attributes, signature);
            widget.Methods.Add(definition);
            method.PutExtraData("AsmResolverMethod", definition);
            return definition;
        }
    }

    [Test]
    public void DeadLocalCleanupKeepsStackInputWhenSourceLoadWasInlined()
    {
        var module = new ModuleDefinition("StackInputCleanup.dll");
        var type = new TypeDefinition("Tests", "StackInputCleanup", TypeAttributes.Public);
        module.TopLevelTypes.Add(type);
        var factory = module.CorLibTypeFactory;
        var method = new MethodDefinition("Recovered", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Void));
        type.Methods.Add(method);

        var body = new CilMethodBody();
        method.CilMethodBody = body;
        var deadLocal = new CilLocalVariable(factory.Int32);
        body.LocalVariables.Add(deadLocal);

        // The preceding producer has already placed its value on the stack.
        // Single-use inlining removed its original local store and this move's ldloc,
        // leaving only the destination stloc in the generated instruction sequence.
        body.Instructions.Add(CilOpCodes.Ldc_I4_1);
        var destinationStore = new CilInstruction(CilOpCodes.Stloc, deadLocal);
        body.Instructions.Add(destinationStore);
        body.Instructions.Add(CilOpCodes.Ret);
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));

        var destination = new LocalVariable("dead", new Register(null, "r0"));
        var inlinedSource = new LocalVariable("source", new Register(null, "r1"));
        var source = new Instruction(0, OpCode.Move, destination, inlinedSource);
        var instructionMap = new Dictionary<Instruction, List<CilInstruction>>
        {
            [source] = [destinationStore]
        };
        var locals = new Dictionary<LocalVariable, CilLocalVariable>
        {
            [destination] = deadLocal
        };

        IlGenerator.RemoveDeadLocalAssignments(body, instructionMap, locals);

        Assert.That(destinationStore.OpCode, Is.EqualTo(CilOpCodes.Stloc));
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));
    }

    [Test]
    public void DeadLocalCleanupKeepsAssignmentsWithInteriorBranchTargets()
    {
        var module = new ModuleDefinition("BranchTargetCleanup.dll");
        var type = new TypeDefinition("Tests", "BranchTargetCleanup", TypeAttributes.Public);
        module.TopLevelTypes.Add(type);
        var factory = module.CorLibTypeFactory;
        var method = new MethodDefinition("Recovered", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Void));
        type.Methods.Add(method);

        var body = new CilMethodBody();
        method.CilMethodBody = body;
        var deadLocal = new CilLocalVariable(factory.Int32);
        body.LocalVariables.Add(deadLocal);

        // The branch arrives at stloc with one value already on the stack.
        // Removing the complete producer sequence would also remove that pop.
        var branchInput = new CilInstruction(CilOpCodes.Ldc_I4_1);
        var branch = new CilInstruction(CilOpCodes.Br);
        var producerLoad = new CilInstruction(CilOpCodes.Ldc_I4_2);
        var producerStore = new CilInstruction(CilOpCodes.Stloc, deadLocal);
        branch.Operand = new CilInstructionLabel(producerStore);

        body.Instructions.Add(branchInput);
        body.Instructions.Add(branch);
        body.Instructions.Add(producerLoad);
        body.Instructions.Add(producerStore);
        body.Instructions.Add(CilOpCodes.Ret);

        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));

        var destination = new LocalVariable("dead", new Register(null, "r0"));
        var source = new Instruction(0, OpCode.Move, destination, Imm(2));
        var generated = new List<CilInstruction> { producerLoad, producerStore };
        var instructionMap = new Dictionary<Instruction, List<CilInstruction>>
        {
            [source] = generated
        };
        var locals = new Dictionary<LocalVariable, CilLocalVariable>
        {
            [destination] = deadLocal
        };

        IlGenerator.RemoveDeadLocalAssignments(body, instructionMap, locals);

        Assert.That(producerLoad.OpCode, Is.EqualTo(CilOpCodes.Ldc_I4_2));
        Assert.That(producerStore.OpCode, Is.EqualTo(CilOpCodes.Stloc));
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));
    }

    [Test]
    public void DeadLocalCleanupRejectsNonContiguousGeneratedSequences()
    {
        var module = new ModuleDefinition("NonContiguousCleanup.dll");
        var type = new TypeDefinition("Tests", "NonContiguousCleanup", TypeAttributes.Public);
        module.TopLevelTypes.Add(type);
        var factory = module.CorLibTypeFactory;
        var method = new MethodDefinition("Recovered", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Void));
        type.Methods.Add(method);

        var body = new CilMethodBody();
        method.CilMethodBody = body;
        var deadLocal = new CilLocalVariable(factory.Int32);
        body.LocalVariables.Add(deadLocal);

        // These two instructions are mapped to one source move, but another
        // stack operation separates them in the actual method body. Treating the
        // map entry as one contiguous expression would delete the value consumed
        // by the intervening pop and leave the method with an underflow.
        var mappedLoad = new CilInstruction(CilOpCodes.Ldc_I4_1);
        var interveningPop = new CilInstruction(CilOpCodes.Pop);
        var interveningLoad = new CilInstruction(CilOpCodes.Ldc_I4_2);
        var mappedStore = new CilInstruction(CilOpCodes.Stloc, deadLocal);
        body.Instructions.Add(mappedLoad);
        body.Instructions.Add(interveningPop);
        body.Instructions.Add(interveningLoad);
        body.Instructions.Add(mappedStore);
        body.Instructions.Add(CilOpCodes.Ret);

        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));

        var destination = new LocalVariable("dead", new Register(null, "r0"));
        var source = new Instruction(0, OpCode.Move, destination, Imm(1));
        var instructionMap = new Dictionary<Instruction, List<CilInstruction>>
        {
            [source] = [mappedLoad, mappedStore]
        };
        var locals = new Dictionary<LocalVariable, CilLocalVariable>
        {
            [destination] = deadLocal
        };

        IlGenerator.RemoveDeadLocalAssignments(body, instructionMap, locals);

        Assert.That(mappedLoad.OpCode, Is.EqualTo(CilOpCodes.Ldc_I4_1));
        Assert.That(mappedStore.OpCode, Is.EqualTo(CilOpCodes.Stloc));
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(1));
    }

    [Test]
    public void DeadNativeMemoryAssignmentWithCallBasedAddressKeepsTheEvaluationStackBalanced()
    {
        var module = new ModuleDefinition("NativeMemoryCleanup.dll");
        var type = new TypeDefinition("Tests", "NativeMemoryCleanup", TypeAttributes.Public);
        module.TopLevelTypes.Add(type);
        var factory = module.CorLibTypeFactory;
        var method = new MethodDefinition("Recovered", MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Void));
        type.Methods.Add(method);

        var body = new CilMethodBody();
        method.CilMethodBody = body;
        var addressBase = new CilLocalVariable(factory.Int32);
        var deadValue = new CilLocalVariable(factory.Int32);
        body.LocalVariables.Add(addressBase);
        body.LocalVariables.Add(deadValue);

        // Model a native address expression that calls a getter while constructing
        // its address: base + GetAddress(), followed by an indirect load and dead stloc.
        var addressGetter = new MethodDefinition("GetAddress", MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(factory.Int32));
        type.Methods.Add(addressGetter);

        var generated = new List<CilInstruction>
        {
            new(CilOpCodes.Ldloc, addressBase),
            new(CilOpCodes.Conv_U),
            new(CilOpCodes.Call, addressGetter),
            new(CilOpCodes.Conv_U),
            new(CilOpCodes.Add),
            new(CilOpCodes.Ldind_I4),
            new(CilOpCodes.Stloc, deadValue)
        };
        foreach (var instruction in generated)
            body.Instructions.Add(instruction);
        body.Instructions.Add(CilOpCodes.Ret);

        var destination = new LocalVariable("dead", new Register(null, "r1"));
        var memoryBase = new LocalVariable("base", new Register(null, "r0"));
        var source = new Instruction(0, OpCode.Move, destination,
            new MemoryOperand(memoryBase, addend: 4));
        var instructionMap = new Dictionary<Instruction, List<CilInstruction>>
        {
            [source] = generated
        };
        var locals = new Dictionary<LocalVariable, CilLocalVariable>
        {
            [destination] = deadValue
        };

        IlGenerator.RemoveDeadLocalAssignments(body, instructionMap, locals);

        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Call), Is.True);
        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Add), Is.True);
        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Ldind_I4), Is.True);
        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Stloc), Is.True);
        Assert.That(body.ComputeMaxStack(), Is.EqualTo(2));
    }
    [Test]
    public void TypeOperandPassedAsRuntimeTypeHandleEmitsRawLdtokenWithoutGetTypeFromHandle()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var mscorlib = app.GetAssemblyByName("mscorlib")!;
        var runtimeTypeHandle = mscorlib.GetTypeByFullName("System.RuntimeTypeHandle")!;
        var representedType = systemTypes.SystemObjectType;
        var systemType = systemTypes.SystemTypeType;
        var systemVoid = systemTypes.SystemVoidType;

        var module = new ModuleDefinition("RuntimeTypeHandleArgument.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object", TypeAttributes.Public | TypeAttributes.Class);
        var typeDefinition = new TypeDefinition("System", "Type",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        var runtimeTypeHandleDefinition = new TypeDefinition("System", "RuntimeTypeHandle",
            TypeAttributes.Public | TypeAttributes.Sealed,
            module.CorLibTypeFactory.CorLibScope.CreateTypeReference("System", "ValueType"));
        var callerTypeDefinition = new TypeDefinition("Tests", "RuntimeTypeHandleArgument",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(typeDefinition);
        module.TopLevelTypes.Add(runtimeTypeHandleDefinition);
        module.TopLevelTypes.Add(callerTypeDefinition);

        representedType.PutExtraData("AsmResolverType", objectDefinition);
        systemType.PutExtraData("AsmResolverType", typeDefinition);
        runtimeTypeHandle.PutExtraData("AsmResolverType", runtimeTypeHandleDefinition);

        var targetDefinition = new MethodDefinition(
            "GetTypeFromHandle",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(typeDefinition.ToTypeSignature(),
                [runtimeTypeHandleDefinition.ToTypeSignature()]));
        typeDefinition.Methods.Add(targetDefinition);

        var targetContext = new InjectedMethodAnalysisContext(
            systemType, "GetTypeFromHandle", systemType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [runtimeTypeHandle]);
        targetContext.PutExtraData("AsmResolverMethod", targetDefinition);

        var callerDefinition = new MethodDefinition(
            "Invoke",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(typeDefinition.ToTypeSignature()));
        callerTypeDefinition.Methods.Add(callerDefinition);
        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "Invoke", systemType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        var result = new LocalVariable("result", new Register(null, "r0"), systemType);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Call, targetContext, result, representedType),
            new Instruction(1, OpCode.Return, result)
        ]);
        caller.Locals = [result];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        IlGenerator.GenerateIl(caller, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Count(instruction => instruction.OpCode == CilOpCodes.Ldtoken), Is.EqualTo(1));
        Assert.That(il.Count(instruction => instruction.OpCode == CilOpCodes.Call), Is.EqualTo(1),
            "the operand is already a RuntimeTypeHandle; no inner GetTypeFromHandle call may be emitted");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && ReferenceEquals(instruction.Operand, targetDefinition)), Is.True);
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void RuntimeClassOperandPassedAsRuntimeTypeHandleEmitsLdtokenOfRepresentedType()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var mscorlib = app.GetAssemblyByName("mscorlib")!;
        var runtimeTypeHandle = mscorlib.GetTypeByFullName("System.RuntimeTypeHandle")!;
        var representedType = systemTypes.SystemObjectType;
        var systemType = systemTypes.SystemTypeType;
        var systemVoid = systemTypes.SystemVoidType;
        var runtimeClass = new RuntimeClassTypeAnalysisContext(representedType, app.Assemblies[0]);

        var module = new ModuleDefinition("RuntimeClassTypeHandleArgument.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object", TypeAttributes.Public | TypeAttributes.Class);
        var typeDefinition = new TypeDefinition("System", "Type",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        var runtimeTypeHandleDefinition = new TypeDefinition("System", "RuntimeTypeHandle",
            TypeAttributes.Public | TypeAttributes.Sealed,
            module.CorLibTypeFactory.CorLibScope.CreateTypeReference("System", "ValueType"));
        var callerTypeDefinition = new TypeDefinition("Tests", "RuntimeClassTypeHandleArgument",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(typeDefinition);
        module.TopLevelTypes.Add(runtimeTypeHandleDefinition);
        module.TopLevelTypes.Add(callerTypeDefinition);

        representedType.PutExtraData("AsmResolverType", objectDefinition);
        systemType.PutExtraData("AsmResolverType", typeDefinition);
        runtimeTypeHandle.PutExtraData("AsmResolverType", runtimeTypeHandleDefinition);

        var targetDefinition = new MethodDefinition(
            "GetTypeFromHandle",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(typeDefinition.ToTypeSignature(),
                [runtimeTypeHandleDefinition.ToTypeSignature()]));
        typeDefinition.Methods.Add(targetDefinition);

        var targetContext = new InjectedMethodAnalysisContext(
            systemType, "GetTypeFromHandle", systemType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [runtimeTypeHandle]);
        targetContext.PutExtraData("AsmResolverMethod", targetDefinition);

        var callerDefinition = new MethodDefinition(
            "Invoke",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(typeDefinition.ToTypeSignature()));
        callerTypeDefinition.Methods.Add(callerDefinition);
        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "Invoke", systemType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        var result = new LocalVariable("result", new Register(null, "r0"), systemType);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Call, targetContext, result, runtimeClass),
            new Instruction(1, OpCode.Return, result)
        ]);
        caller.Locals = [result];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        IlGenerator.GenerateIl(caller, callerDefinition);

        var generated = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(generated.Count(instruction => instruction.OpCode == CilOpCodes.Ldtoken), Is.EqualTo(1));
        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Ldc_I4_0), Is.False);
        Assert.That(generated.Count(instruction => instruction.OpCode == CilOpCodes.Call), Is.EqualTo(1));
        Assert.That(generated.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && ReferenceEquals(instruction.Operand, targetDefinition)), Is.True);
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void TypeOperandPassedAsSystemTypeStillMaterializesTypeObject()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var systemType = systemTypes.SystemTypeType;
        var representedType = systemTypes.SystemObjectType;
        var systemVoid = systemTypes.SystemVoidType;

        var module = new ModuleDefinition("SystemTypeArgument.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object", TypeAttributes.Public | TypeAttributes.Class);
        var typeDefinition = new TypeDefinition("System", "Type",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        var callerTypeDefinition = new TypeDefinition("Tests", "SystemTypeArgument",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(typeDefinition);
        module.TopLevelTypes.Add(callerTypeDefinition);
        representedType.PutExtraData("AsmResolverType", objectDefinition);
        systemType.PutExtraData("AsmResolverType", typeDefinition);

        var targetDefinition = new MethodDefinition(
            "AcceptType",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void,
                [typeDefinition.ToTypeSignature()]));
        callerTypeDefinition.Methods.Add(targetDefinition);
        var targetContext = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "AcceptType", systemVoid,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [systemType]);
        targetContext.PutExtraData("AsmResolverMethod", targetDefinition);

        var callerDefinition = new MethodDefinition(
            "Invoke",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        callerTypeDefinition.Methods.Add(callerDefinition);
        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "Invoke", systemVoid,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.CallVoid, targetContext, representedType),
            new Instruction(1, OpCode.Return)
        ]);
        caller.Locals = [];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        IlGenerator.GenerateIl(caller, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Count(instruction => instruction.OpCode == CilOpCodes.Ldtoken), Is.EqualTo(1));
        Assert.That(il.Count(instruction => instruction.OpCode == CilOpCodes.Call), Is.EqualTo(2),
            "ordinary Type consumers still require ldtoken followed by GetTypeFromHandle");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && instruction.Operand?.ToString()?.Contains("GetTypeFromHandle", StringComparison.Ordinal) == true), Is.True);
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && ReferenceEquals(instruction.Operand, targetDefinition)), Is.True);
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void AddressOfArrayValueTypeElementLoadsTheElementValue()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var valueTypeBase = app.AllTypes.Single(type => type.FullName == "System.ValueType");
        var resourceId = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "ResourceID", valueTypeBase,
            ReflectionTypeAttributes.Public | ReflectionTypeAttributes.Sealed);
        var resourceIdArray = resourceId.MakeSzArrayType();

        var module = new ModuleDefinition("ArrayValueTypeByValue.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var resourceIdDefinition = new TypeDefinition(
            "Tests", "ResourceID",
            TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.SequentialLayout,
            module.CorLibTypeFactory.CorLibScope.CreateTypeReference("System", "ValueType"));
        var callerTypeDefinition = new TypeDefinition(
            "Tests", "ArrayValueTypeReader",
            TypeAttributes.Public | TypeAttributes.Class);
        module.TopLevelTypes.Add(resourceIdDefinition);
        module.TopLevelTypes.Add(callerTypeDefinition);
        var int32Definition = new TypeDefinition(
            "System", "Int32", TypeAttributes.Public | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(int32Definition);
        systemTypes.SystemInt32Type.PutExtraData("AsmResolverType", int32Definition);
        resourceId.PutExtraData("AsmResolverType", resourceIdDefinition);

        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "ReadArrayElement", resourceId,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        var array = new LocalVariable("items", new Register(null, "r0"), resourceIdArray);
        var index = new LocalVariable("index", new Register(null, "r1"), systemTypes.SystemInt32Type);
        var result = new LocalVariable("result", new Register(null, "r2"), resourceId);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, result, new AddressOf(new ArrayAccess(array, index)))
                { OperandWidth = 32 },
            new Instruction(1, OpCode.Return, result)
        ]);
        caller.Locals = [array, index, result];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        var callerDefinition = new MethodDefinition(
            "ReadArrayElement",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(resourceIdDefinition.ToTypeSignature()));
        callerTypeDefinition.Methods.Add(callerDefinition);

        IlGenerator.GenerateIl(caller, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldelema), Is.True,
            "the array slot address is needed to read a value-type element");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldobj
            && ReferenceEquals(instruction.Operand, resourceIdDefinition)), Is.True,
            "a by-value ResourceID must be materialized from the element address");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Conv_U4), Is.False,
            "the element value must not be narrowed back to an integer pointer");
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void AddressOfArrayValueTypeElementRemainsAnAddressForByRefParameter()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var valueTypeBase = app.AllTypes.Single(type => type.FullName == "System.ValueType");
        var resourceId = new InjectedTypeAnalysisContext(
            systemTypes.SystemObjectType.DeclaringAssembly,
            "Tests", "ResourceIDByRef",
            valueTypeBase,
            ReflectionTypeAttributes.Public | ReflectionTypeAttributes.Sealed);
        var resourceIdArray = resourceId.MakeSzArrayType();
        var resourceIdByRef = resourceId.MakeByReferenceType();

        var module = new ModuleDefinition("ArrayValueTypeByRef.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var resourceIdDefinition = new TypeDefinition(
            "Tests", "ResourceIDByRef",
            TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.SequentialLayout,
            module.CorLibTypeFactory.CorLibScope.CreateTypeReference("System", "ValueType"));
        var callerTypeDefinition = new TypeDefinition(
            "Tests", "ArrayValueTypeByRefCaller",
            TypeAttributes.Public | TypeAttributes.Class);
        module.TopLevelTypes.Add(resourceIdDefinition);
        module.TopLevelTypes.Add(callerTypeDefinition);
        var int32Definition = new TypeDefinition(
            "System", "Int32", TypeAttributes.Public | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(int32Definition);
        systemTypes.SystemInt32Type.PutExtraData("AsmResolverType", int32Definition);
        resourceId.PutExtraData("AsmResolverType", resourceIdDefinition);

        var target = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "ConsumeByRef", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            [resourceIdByRef]);
        var targetDefinition = new MethodDefinition(
            "ConsumeByRef",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void,
                [new ByReferenceTypeSignature(resourceIdDefinition.ToTypeSignature())]));
        callerTypeDefinition.Methods.Add(targetDefinition);
        target.PutExtraData("AsmResolverMethod", targetDefinition);

        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType, "CallByRef", systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        var array = new LocalVariable("items", new Register(null, "r0"), resourceIdArray);
        var index = new LocalVariable("index", new Register(null, "r1"), systemTypes.SystemInt32Type);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.CallVoid, target, new AddressOf(new ArrayAccess(array, index))),
            new Instruction(1, OpCode.Return)
        ]);
        caller.Locals = [array, index];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        var callerDefinition = new MethodDefinition(
            "CallByRef",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        callerTypeDefinition.Methods.Add(callerDefinition);

        IlGenerator.GenerateIl(caller, callerDefinition);

        var il = callerDefinition.CilMethodBody!.Instructions;
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldelema), Is.True,
            "a ref ResourceID argument must receive the element address");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Ldobj), Is.False,
            "a ref ResourceID argument must not be dereferenced before the call");
        Assert.That(il.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && ReferenceEquals(instruction.Operand, targetDefinition)), Is.True);
        Assert.That(callerDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void ArmV7IteratorFieldAddressesSurviveStackSlotMoveAliases()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var systemObject = systemTypes.SystemObjectType;
        var systemVoid = systemTypes.SystemVoidType;
        var systemInt32 = systemTypes.SystemInt32Type;

        var caller = new InjectedMethodAnalysisContext(
            systemObject, "RecoverIteratorAddresses", systemVoid,
            ReflectionMethodAttributes.Public, []);
        var self = new LocalVariable("this", new Register(null, "r0"), systemObject) { IsThis = true };
        var firstAddress = new LocalVariable("firstAddress", new Register(null, "r1"));
        var secondAddress = new LocalVariable("secondAddress", new Register(null, "r2"));
        var stackSlot = new LocalVariable("stackSlot", new Register(null, "stack_-2C"));
        var mergedAddress = new LocalVariable("mergedAddress", new Register(null, "r3"));
        var derivedAddress = new LocalVariable("derivedAddress", new Register(null, "r4"));
        var firstValue = new LocalVariable("firstValue", new Register(null, "r5"), systemInt32);
        var secondValue = new LocalVariable("secondValue", new Register(null, "r6"), systemInt32);
        var unusedObjectOffset = new LocalVariable("unusedObjectOffset", new Register(null, "r7"));
        var externalObject = new LocalVariable("externalObject", new Register(null, "r8"), systemObject);
        var mixedAlias = new LocalVariable("mixedAlias", new Register(null, "r9"));
        var mixedValue = new LocalVariable("mixedValue", new Register(null, "r10"), systemInt32);

        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Add, firstAddress, self, Imm(52)),
            new Instruction(1, OpCode.Add, secondAddress, self, Imm(32)),
            new Instruction(2, OpCode.Move, stackSlot, firstAddress),
            new Instruction(3, OpCode.Move, stackSlot, secondAddress),
            new Instruction(4, OpCode.Move, firstAddress, stackSlot),
            new Instruction(5, OpCode.Move, secondAddress, stackSlot),
            new Instruction(6, OpCode.Move, mergedAddress, stackSlot),
            new Instruction(7, OpCode.Add, derivedAddress, mergedAddress, Imm(4)),
            new Instruction(8, OpCode.Move, firstValue, new MemoryOperand(mergedAddress)),
            new Instruction(9, OpCode.Move, secondValue, new MemoryOperand(derivedAddress)),
            new Instruction(10, OpCode.Add, unusedObjectOffset, self, Imm(16)),
            new Instruction(11, OpCode.Add, mixedAlias, self, Imm(24)),
            new Instruction(12, OpCode.Move, mixedAlias, externalObject),
            new Instruction(13, OpCode.Move, mixedValue, new MemoryOperand(mixedAlias)),
            new Instruction(14, OpCode.Return)
        ]);
        caller.Locals = [
            self, derivedAddress, firstAddress, secondAddress, stackSlot,
            mergedAddress, firstValue, secondValue, unusedObjectOffset,
            externalObject, mixedAlias, mixedValue
        ];
        caller.ParameterLocals = [self];
        caller.AnalysisWarnings = [];

        var module = new ModuleDefinition("ArmV7IteratorAliases.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object",
            TypeAttributes.Public | TypeAttributes.Class);
        var callerType = new TypeDefinition("Tests", "ArmV7IteratorAliases",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(callerType);
        systemObject.PutExtraData("AsmResolverType", objectDefinition);
        var int32Definition = new TypeDefinition("System", "Int32",
            TypeAttributes.Public | TypeAttributes.Sealed);
        var intPtrDefinition = new TypeDefinition("System", "IntPtr",
            TypeAttributes.Public | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(int32Definition);
        module.TopLevelTypes.Add(intPtrDefinition);
        systemInt32.PutExtraData("AsmResolverType", int32Definition);
        systemTypes.SystemIntPtrType.PutExtraData("AsmResolverType", intPtrDefinition);
        var methodDefinition = new MethodDefinition(
            "RecoverIteratorAddresses",
            MethodAttributes.Public,
            MethodSignature.CreateInstance(module.CorLibTypeFactory.Void));
        callerType.Methods.Add(methodDefinition);

        IlGenerator.GenerateIl(caller, methodDefinition);

        var locals = methodDefinition.CilMethodBody!.LocalVariables;
        Assert.That(locals[caller.Locals.IndexOf(firstAddress)].VariableType.FullName,
            Is.EqualTo("System.IntPtr"));
        Assert.That(locals[caller.Locals.IndexOf(secondAddress)].VariableType.FullName,
            Is.EqualTo("System.IntPtr"));
        Assert.That(locals[caller.Locals.IndexOf(stackSlot)].VariableType.FullName,
            Is.EqualTo("System.IntPtr"));
        Assert.That(locals[caller.Locals.IndexOf(mergedAddress)].VariableType.FullName,
            Is.EqualTo("System.IntPtr"));
        Assert.That(locals[caller.Locals.IndexOf(derivedAddress)].VariableType.FullName,
            Is.EqualTo("System.IntPtr"));
        Assert.That(locals[caller.Locals.IndexOf(unusedObjectOffset)].VariableType.FullName,
            Is.EqualTo("System.Object"),
            "object-plus-constant without a proven native-memory use must not be reclassified");
        Assert.That(locals[caller.Locals.IndexOf(mixedAlias)].VariableType.FullName,
            Is.EqualTo("System.Object"),
            "a candidate whose Move alias is also defined by an external managed-object value must not be reclassified");
        Assert.That(methodDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void UnknownIntegerArithmeticResultKeepsItsScalarStackCategory()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var systemObject = systemTypes.SystemObjectType;
        var systemUInt32 = systemTypes.SystemUInt32Type;

        var caller = new InjectedMethodAnalysisContext(
            systemObject, "IncrementNativeCounter", systemUInt32,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static, []);
        var source = new LocalVariable("counter", new Register(null, "r0"), systemUInt32);
        var result = new LocalVariable("nextCounter", new Register(null, "r1"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, result, Imm(0)),
            new Instruction(1, OpCode.Add, result, source, Imm(1)),
            new Instruction(2, OpCode.Return, result)
        ]);
        caller.Locals = [source, result];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        var module = new ModuleDefinition("ArmV7IntegerArithmetic.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object",
            TypeAttributes.Public | TypeAttributes.Class);
        var uint32Definition = new TypeDefinition("System", "UInt32",
            TypeAttributes.Public | TypeAttributes.Sealed);
        var callerType = new TypeDefinition("Tests", "ArmV7IntegerArithmetic",
            TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(uint32Definition);
        module.TopLevelTypes.Add(callerType);
        systemObject.PutExtraData("AsmResolverType", objectDefinition);
        systemUInt32.PutExtraData("AsmResolverType", uint32Definition);
        var methodDefinition = new MethodDefinition(
            "IncrementNativeCounter",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.UInt32));
        callerType.Methods.Add(methodDefinition);

        IlGenerator.GenerateIl(caller, methodDefinition);

        Assert.That(methodDefinition.CilMethodBody!.LocalVariables[1].VariableType.FullName,
            Is.EqualTo("System.UInt32"));
        Assert.That(methodDefinition.CilMethodBody.Instructions[^1].OpCode,
            Is.EqualTo(CilOpCodes.Ret));
        Assert.That(methodDefinition.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

    [Test]
    public void UnresolvedNativeDirectCallIsMarkedAsSemanticRecoveryWarning()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var systemTypes = app.SystemTypes;
        var caller = new InjectedMethodAnalysisContext(
            systemTypes.SystemObjectType,
            "UnknownNativeCall",
            systemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            []);

        var result = new LocalVariable("result", new Register(null, "r0"), systemTypes.SystemObjectType);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Call, new Immediate(0x007A3B9C), result, new Immediate(1)),
            new Instruction(1, OpCode.Return)
        ]);
        caller.Locals = [result];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        var module = new ModuleDefinition("UnknownNativeCall.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var objectDefinition = new TypeDefinition("System", "Object",
            TypeAttributes.Public | TypeAttributes.Class);
        var callerType = new TypeDefinition("Tests", "UnknownNativeCall",
            TypeAttributes.Public | TypeAttributes.Class, objectDefinition);
        module.TopLevelTypes.Add(objectDefinition);
        module.TopLevelTypes.Add(callerType);
        systemTypes.SystemObjectType.PutExtraData("AsmResolverType", objectDefinition);
        var methodDefinition = new MethodDefinition(
            "Invoke",
            MethodAttributes.Public | MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        callerType.Methods.Add(methodDefinition);

        IlGenerator.GenerateIl(caller, methodDefinition);

        Assert.That(caller.AnalysisWarnings,
            Has.Some.Contains("CALL_TARGET_UNRESOLVED"));
        Assert.That(caller.AnalysisWarnings,
            Has.Some.Contains("0x007A3B9C"));
        Assert.That(methodDefinition.CilMethodBody, Is.Not.Null);
        Assert.That(methodDefinition.CilMethodBody!.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

}
