using System;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7StackArgumentRecoveryTests
{
    private static ApplicationAnalysisContext CreateAppContext()
    {
        MC2ILApi.ResetInternalState();
        var app = TestGameLoader.LoadSimple2019Game();
        app.InstructionSet = new ArmV7InstructionSet();
        return app;
    }

    private static Register R(string name) => new(null, name);

    private static void AssertSameSsaValue(IOperand actual, IOperand expected)
    {
        Assert.That(actual, Is.TypeOf<LocalVariable>());
        Assert.That(expected, Is.TypeOf<LocalVariable>());
        var actualLocal = (LocalVariable)actual;
        var expectedLocal = (LocalVariable)expected;
        Assert.That(actualLocal.Register.Number, Is.EqualTo(expectedLocal.Register.Number));
        Assert.That(actualLocal.Register.Version, Is.EqualTo(expectedLocal.Register.Version));
    }

    [Test]
    public void ArmV7ResolvesKnownInstanceFieldOffsetsIntoManagedFieldReferences()
    {
        var app = CreateAppContext();
        // Reuse the compact metadata fixture while configuring its native pointer width
        // to the 32-bit ARM target exercised by this resolver test.
        app.Binary.is32Bit = true;
        Assert.That(app.Binary.PointerSizeBytes, Is.EqualTo(4));

        var field = app.Assemblies.SelectMany(assembly => assembly.Types)
            .Where(type => !type.IsValueType)
            .SelectMany(type => type.Fields)
            .FirstOrDefault(candidate => !candidate.IsStatic
                && candidate.BackingData?.FieldOffset is >= 8
                && candidate.FieldType != null);
        Assert.That(field, Is.Not.Null, "The 32-bit test fixture must expose a reference-type instance field.");

        var owner = field!.DeclaringType;
        var receiver = new LocalVariable("receiver", R("r0"), owner);
        var result = new LocalVariable("fieldValue", R("r1"), field.FieldType);
        var method = new InjectedMethodAnalysisContext(
            owner, "ReadRecoveredField", app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var load = new Instruction(0, OpCode.Move, result,
            new MemoryOperand(receiver, addend: field.BackingData!.FieldOffset));
        method.ControlFlowGraph = new ISILControlFlowGraph([
            load,
            new Instruction(1, OpCode.Return)
        ]);

        Assert.That(MetadataResolver.ResolveFieldOffsets(method), Is.True);
        Assert.That(load.Operands[1], Is.TypeOf<FieldReference>());
        Assert.That(((FieldReference)load.Operands[1]).Field, Is.SameAs(field));
        Assert.That(((FieldReference)load.Operands[1]).Local, Is.SameAs(receiver));
    }

    [Test]
    public void StackCaptureIncludesForwardedIncomingHiddenMethodInfo()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var forwardedMethod = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "ForwardHiddenMethodInfo", types.SystemVoidType,
            MethodAttributes.Public,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemInt32Type]);
        forwardedMethod.ParameterOperands = app.InstructionSet.GetParameterOperandsFromMethod(forwardedMethod);

        Assert.That(forwardedMethod.ParameterOperands, Has.Count.EqualTo(7));
        Assert.That(((Register)forwardedMethod.ParameterOperands[5]).Name, Is.EqualTo("stack_4"));
        Assert.That(((Register)forwardedMethod.ParameterOperands[6]).Name, Is.EqualTo("stack_8"),
            "The hidden MethodInfo* follows this and five managed word parameters on the stack.");

        var call = new Instruction(0, OpCode.CallVoid, new Immediate(0x4000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        forwardedMethod.ControlFlowGraph = new ISILControlFlowGraph([
            call,
            new Instruction(1, OpCode.Return)
        ]);

        StackAnalyzer.Analyze(forwardedMethod);

        Assert.That(call.CapturedStackArgumentOperandIndices.ContainsKey(0), Is.True);
        Assert.That(call.CapturedStackArgumentOperandIndices.ContainsKey(4), Is.True);
        Assert.That(call.CapturedStackArgumentOperandIndices.ContainsKey(8), Is.True,
            "Incoming stack-passed MethodInfo* must be captured even when the method does not store it again.");
        var methodInfoOperandIndex = call.CapturedStackArgumentOperandIndices[8];
        Assert.That(call.Operands[methodInfoOperandIndex], Is.TypeOf<Register>());
        Assert.That(((Register)call.Operands[methodInfoOperandIndex]).Name, Is.EqualTo("stack_8"),
            "StackAnalyzer normalizes the captured stack slot to its stable incoming-frame register.");
    }

    [Test]
    public void MethodInfoSlotUsesPhysicalAapcs32LayoutForRegisterAndStackArguments()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);

        var fiveWordMethod = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "FiveWords", types.SystemVoidType,
            MethodAttributes.Public,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemInt32Type]);
        var fiveWordCall = new Instruction(1, OpCode.Call, new Immediate(0x3000),
            new LocalVariable("ret", R("ret"), types.SystemVoidType),
            R("r0"), R("r1"), R("r2"), R("r3"),
            new LocalVariable("methodInfo", R("stack8"), types.SystemIntPtrType));
        fiveWordCall.CapturedStackArgumentOperandIndices[8] = 6;

        Assert.That(app.InstructionSet.CallingConventionResolver,
            Is.TypeOf<ArmV7CallingConventionResolver>());
        var resolver = (ArmV7CallingConventionResolver)app.InstructionSet.CallingConventionResolver!;
        Assert.That(resolver.TryGetMethodInfoOperandIndex(fiveWordMethod, caller, fiveWordCall, 2, out var fiveWordIndex), Is.True);
        Assert.That(fiveWordIndex, Is.EqualTo(6),
            "this + 3 integer parameters consume r0-r3; the last two parameters are stack-passed before MethodInfo* at stack_8.");

        var pairThenScalarMethod = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "PairThenScalar", types.SystemVoidType,
            MethodAttributes.Public,
            [types.SystemInt64Type, types.SystemInt32Type]);
        var pairThenScalarCall = new Instruction(1, OpCode.Call, new Immediate(0x3004),
            new LocalVariable("ret2", R("ret2"), types.SystemVoidType),
            R("r0"), R("r1"), R("r2"), R("r3"),
            new LocalVariable("methodInfo2", R("stack4"), types.SystemIntPtrType));
        pairThenScalarCall.CapturedStackArgumentOperandIndices[4] = 6;

        Assert.That(resolver.TryGetMethodInfoOperandIndex(
            pairThenScalarMethod, caller, pairThenScalarCall, 2, out var pairThenScalarIndex), Is.True);
        Assert.That(pairThenScalarIndex, Is.EqualTo(6),
            "The Int64 pair consumes aligned r2:r3; the following scalar spills at stack_0 and MethodInfo* follows at stack_4.");
    }

    [Test]
    public void MethodInfoSharedCallResolutionRejectsIncompatibleInstanceReceiver()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var dictionaryLike = new InjectedTypeAnalysisContext(
            types.SystemObjectType.DeclaringAssembly,
            "Tests", "DictionaryLike", types.SystemObjectType,
            TypeAttributes.Public);
        var representedMethod = new SyntheticNativeMethodAnalysisContext(
            dictionaryLike, "TryGetValue", types.SystemBooleanType,
            MethodAttributes.Public, 0x2000,
            types.SystemUInt32Type, types.SystemUInt32Type);
        var methodInfo = new RuntimeMethodInfoAnalysisContext(representedMethod, dictionaryLike.DeclaringAssembly);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var receiver = new LocalVariable("receiver", R("r0"), types.SystemObjectType);
        var result = new LocalVariable("result", R("ret"), types.SystemBooleanType);
        var methodInfoLocal = new LocalVariable("methodInfo", R("r3"), methodInfo);
        var call = new Instruction(1, OpCode.Call, new Immediate(0x2000),
            result, receiver, new Immediate(1), new Immediate(0), methodInfoLocal);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, methodInfoLocal, methodInfo),
            call,
            new Instruction(2, OpCode.Return)
        ]);

        var changed = MetadataResolver.ResolveCallsViaMethodInfo(caller, caller.ControlFlowGraph.Instructions);

        Assert.That(changed, Is.False);
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>(),
            "An unrelated MethodInfo in the ABI slot must not relabel a call whose receiver is System.Object.");
        Assert.That(((Immediate)call.Operands[0]).UnsignedValue, Is.EqualTo(0x2000UL));
        Assert.That(caller.AnalysisWarnings.Any(warning =>
            warning.Contains("CALL_METHODINFO_REJECTED_RECEIVER", StringComparison.Ordinal)), Is.True);
    }

    [Test]
    public void MethodInfoResolutionAcceptsUnknownReceiverWhenNativeMethodPointerMatches()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var dictionaryLike = new InjectedTypeAnalysisContext(
            types.SystemObjectType.DeclaringAssembly,
            "Tests", "DictionaryLike", types.SystemObjectType,
            TypeAttributes.Public);
        var representedMethod = new SyntheticNativeMethodAnalysisContext(
            dictionaryLike, "TryGetValue", types.SystemBooleanType,
            MethodAttributes.Public, 0x2000,
            types.SystemUInt32Type, types.SystemUInt32Type);
        var methodInfo = new RuntimeMethodInfoAnalysisContext(representedMethod, dictionaryLike.DeclaringAssembly);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var receiver = new LocalVariable("receiver", R("r0"), null);
        var result = new LocalVariable("result", R("ret"), types.SystemBooleanType);
        var methodInfoLocal = new LocalVariable("methodInfo", R("r3"), methodInfo);
        var call = new Instruction(1, OpCode.Call, new Immediate(0x2000),
            result, receiver, new Immediate(1), new Immediate(0), methodInfoLocal);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, methodInfoLocal, methodInfo),
            call,
            new Instruction(2, OpCode.Return)
        ]);

        var changed = MetadataResolver.ResolveCallsViaMethodInfo(caller, caller.ControlFlowGraph.Instructions);

        Assert.That(changed, Is.True);
        Assert.That(call.Operands[0], Is.SameAs(representedMethod),
            "An exact native MethodInfo pointer match may resolve an otherwise untyped receiver.");
        Assert.That(caller.AnalysisWarnings, Is.Empty);
    }

    private sealed class SyntheticNativeMethodAnalysisContext : InjectedMethodAnalysisContext
    {
        private readonly ulong _pointer;

        public override ulong UnderlyingPointer => _pointer;

        public SyntheticNativeMethodAnalysisContext(
            TypeAnalysisContext parent,
            string name,
            TypeAnalysisContext returnType,
            MethodAttributes attributes,
            ulong pointer,
            params TypeAnalysisContext[] parameters)
            : base(parent, name, returnType, attributes, parameters)
        {
            _pointer = pointer;
        }
    }

    [Test]
    public void MethodInfoInCoreRegisterSlotCanResolveSharedCallWithUnknownReceiverAndZeroMethodPointer()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            types.SystemObjectType.DeclaringAssembly,
            "Tests", "SharedInstanceOwner", types.SystemObjectType,
            TypeAttributes.Public);
        var representedMethod = new SyntheticNativeMethodAnalysisContext(
            owner, "GetValue", types.SystemBooleanType,
            MethodAttributes.Public, 0,
            types.SystemInt32Type);
        var methodInfo = new RuntimeMethodInfoAnalysisContext(representedMethod, owner.DeclaringAssembly);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "CallerWithSharedInstanceCall", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var receiver = new LocalVariable("unknownReceiver", R("r0"), null);
        var result = new LocalVariable("result", R("ret"), types.SystemBooleanType);
        var methodInfoLocal = new LocalVariable("methodInfo", R("r2"), methodInfo);
        var call = new Instruction(1, OpCode.Call, new Immediate(0x2000),
            result, receiver, R("r1"), methodInfoLocal, R("r3"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, methodInfoLocal, methodInfo),
            call,
            new Instruction(2, OpCode.Return)
        ]);

        var changed = MetadataResolver.ResolveCallsViaMethodInfo(caller, caller.ControlFlowGraph.Instructions);

        Assert.That(changed, Is.True,
            "A MethodInfo* in the AAPCS32 hidden final-parameter register must resolve a shared body even when its native method pointer is zero and the receiver is not typed.");
        Assert.That(call.Operands[0], Is.SameAs(representedMethod));
        Assert.That(call.Operands, Has.Count.EqualTo(4),
            "Successful resolution must consume the native hidden MethodInfo* argument before emitting the managed call.");
        Assert.That(caller.AnalysisWarnings, Is.Empty);
    }

    [Test]
    public void MethodInfoInStackSlotCanResolveSharedCallWithUnknownReceiverAndZeroMethodPointer()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var dictionaryLike = new InjectedTypeAnalysisContext(
            types.SystemObjectType.DeclaringAssembly,
            "Tests", "DictionaryLike", types.SystemObjectType,
            TypeAttributes.Public);
        var representedMethod = new SyntheticNativeMethodAnalysisContext(
            dictionaryLike, "GetByLongKey", types.SystemBooleanType,
            MethodAttributes.Public, 0,
            types.SystemInt64Type);
        var methodInfo = new RuntimeMethodInfoAnalysisContext(representedMethod, dictionaryLike.DeclaringAssembly);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var receiver = new LocalVariable("receiver", R("r0"), null);
        var result = new LocalVariable("result", R("ret"), types.SystemBooleanType);
        var methodInfoLocal = new LocalVariable("methodInfo", R("stack0"), methodInfo);
        var call = new Instruction(1, OpCode.Call, new Immediate(0x2000),
            result, receiver, R("r1"), R("r2"), R("r3"), methodInfoLocal);
        // For an instance method the receiver consumes r0; the Int64 parameter is
        // doubleword-aligned to r2:r3, so the trailing MethodInfo* is at stack_0.
        call.CapturedStackArgumentOperandIndices[0] = 6;
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, methodInfoLocal, methodInfo),
            call,
            new Instruction(2, OpCode.Return)
        ]);

        var changed = MetadataResolver.ResolveCallsViaMethodInfo(caller, caller.ControlFlowGraph.Instructions);

        Assert.That(changed, Is.True,
            "The exact AAPCS32 stack slot containing MethodInfo* is sufficient when the native shared method pointer is zero.");
        Assert.That(call.Operands[0], Is.SameAs(representedMethod));
    }

    [Test]
    public void UnrecoveredTrailingMethodInfoDoesNotCrashParameterLocalCreation()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;

        var staticMethod = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "StaticWithUnrecoveredMethodInfo", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, [types.SystemInt32Type]);
        staticMethod.ParameterOperands.Add(new Register(null, "r0"));
        staticMethod.ParameterOperands.Add(new UnrecoveredCallArgument(types.SystemIntPtrType));
        staticMethod.ControlFlowGraph = new ISILControlFlowGraph([new Instruction(0, OpCode.Return)]);

        Assert.DoesNotThrow(() => LocalVariables.CreateAll(staticMethod));
        Assert.That(staticMethod.ParameterLocals, Is.Empty);

        var instanceMethod = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "InstanceWithUnrecoveredReceiver", types.SystemVoidType,
            MethodAttributes.Public, [types.SystemInt32Type]);
        instanceMethod.ParameterOperands.Add(new UnrecoveredCallArgument(types.SystemObjectType));
        instanceMethod.ParameterOperands.Add(new Register(null, "r1"));
        instanceMethod.ParameterOperands.Add(new UnrecoveredCallArgument(types.SystemIntPtrType));
        instanceMethod.ControlFlowGraph = new ISILControlFlowGraph([new Instruction(0, OpCode.Return)]);

        Assert.DoesNotThrow(() => LocalVariables.CreateAll(instanceMethod));
        Assert.That(instanceMethod.ParameterLocals, Is.Empty);
    }

    [Test]
    public void ConstantReturnDoesNotRequireASourceLocalDuringLocalCreation()
    {
        var app = CreateAppContext();
        var method = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType, "ConstantGetter", app.SystemTypes.SystemInt32Type,
            MethodAttributes.Public | MethodAttributes.Static, []);
        method.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Return, new Immediate(0))
        ]);

        Assert.DoesNotThrow(() => LocalVariables.CreateAll(method));
        Assert.That(method.Locals, Is.Empty);
    }

    [Test]
    public void UniqueDirectCallCapturesStackArgumentsBeforeStackAnalysisAndSsa()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "SixIntegerArguments",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemSingleType, types.SystemInt32Type]);
        app.MethodsByAddress[0x2000] = [target];

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);

        var firstStackStore = new Instruction(1, OpCode.Move, new StackOffset(0), R("r4"));
        var secondStackStore = new Instruction(2, OpCode.Move, new StackOffset(4), R("r5"));
        var call = new Instruction(3, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-8)),
            firstStackStore,
            secondStackStore,
            call,
            new Instruction(4, OpCode.ShiftStack, new Immediate(8)),
            new Instruction(5, OpCode.Return)
        ]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        Assert.That(call.Operands[0], Is.SameAs(target));
        Assert.That(call.Operands.Count, Is.EqualTo(7));
        Assert.That(call.Operands[5], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[5]).Offset, Is.Zero);
        Assert.That(call.Operands[6], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[6]).Offset, Is.EqualTo(4));

        StackAnalyzer.Analyze(caller);
        caller.DominatorInfo = new DominatorInfo(caller.ControlFlowGraph!);
        SsaForm.Build(caller);
        LocalVariables.CreateAll(caller);

        Assert.That(call.Operands[5], Is.TypeOf<LocalVariable>());
        Assert.That(call.Operands[6], Is.TypeOf<LocalVariable>());
        AssertSameSsaValue(call.Operands[5], firstStackStore.Destination!);
        AssertSameSsaValue(call.Operands[6], secondStackStore.Destination!);
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void AmbiguousDirectCallRetainsStackValuesUntilMethodInfoResolutionAfterSsa()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "LateResolvedSixIntegerArguments",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type]);
        var otherCandidate = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "OtherSharedBodyCandidate",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type]);
        app.MethodsByAddress[0x2000] = [target, otherCandidate];

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);

        var firstStackStore = new Instruction(1, OpCode.Move, new StackOffset(0), R("r4"));
        var secondStackStore = new Instruction(2, OpCode.Move, new StackOffset(4), R("r5"));
        var call = new Instruction(3, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-8)),
            firstStackStore,
            secondStackStore,
            call,
            new Instruction(4, OpCode.ShiftStack, new Immediate(8)),
            new Instruction(5, OpCode.Return)
        ]);

        // The target is ambiguous at lift time, so early resolution must leave it untouched.
        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());

        // StackAnalyzer captures the values at the call's SP-relative offsets and the normal
        // SSA pipeline binds those operands to the exact stores that reach this call.
        StackAnalyzer.Analyze(caller);
        Assert.That(call.CapturedStackArgumentOperandIndices.Keys.OrderBy(value => value),
            Is.EqualTo(new[] { 0, 4 }));
        caller.DominatorInfo = new DominatorInfo(caller.ControlFlowGraph!);
        SsaForm.Build(caller);
        LocalVariables.CreateAll(caller);

        call.SetOperand(0, target);
        app.InstructionSet.CallingConventionResolver!.RemapRawArguments(call, target, caller);

        Assert.That(call.Operands.Count, Is.EqualTo(7));
        AssertSameSsaValue(call.Operands[5], firstStackStore.Destination!);
        AssertSameSsaValue(call.Operands[6], secondStackStore.Destination!);
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
        Assert.That(call.CapturedStackArgumentOperandIndices, Is.Empty);
    }

    [Test]
    public void TwoVector3ArgumentsUseWholeCoreRegisterAndStackAggregates()
    {
        var app = CreateAppContext();
        var vector3 = app.AllTypes.SingleOrDefault(type => type.FullName == "UnityEngine.Vector3");
        Assert.That(vector3, Is.Not.Null, "Simple2019Game fixture must include UnityEngine.Vector3 metadata.");

        var target = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "Vector3Pair",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [vector3!, vector3!]);
        app.MethodsByAddress[0x2000] = [target];

        var caller = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType, "Caller", app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var stores = new[]
        {
            new Instruction(1, OpCode.Move, new StackOffset(0), R("r4")),
            new Instruction(2, OpCode.Move, new StackOffset(4), R("r5")),
            new Instruction(3, OpCode.Move, new StackOffset(8), R("r6"))
        };
        var call = new Instruction(4, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-12)),
            .. stores,
            call,
            new Instruction(5, OpCode.ShiftStack, new Immediate(12)),
            new Instruction(6, OpCode.Return)
        ]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        var packs = caller.ControlFlowGraph!.Instructions
            .TakeWhile(instruction => instruction != call)
            .Where(instruction => instruction.OpCode == OpCode.PackFloatAggregate)
            .ToArray();
        Assert.That(packs, Has.Length.EqualTo(2));
        Assert.That(packs[0].Operands[1], Is.SameAs(vector3));
        Assert.That(packs[0].Operands.Skip(2).ToArray(), Is.EqualTo(new IOperand[] { R("r0"), R("r1"), R("r2") }));
        Assert.That(packs[1].Operands.Skip(2).ToArray(), Is.EqualTo(new IOperand[]
        {
            R("r3"), new StackOffset(0), new StackOffset(4)
        }));
        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands.Skip(1).All(operand => operand is Register), Is.True);

        StackAnalyzer.Analyze(caller);
        caller.DominatorInfo = new DominatorInfo(caller.ControlFlowGraph!);
        SsaForm.Build(caller);
        LocalVariables.CreateAll(caller);

        Assert.That(packs[1].Operands.Skip(2).All(operand => operand is LocalVariable), Is.True);
        Assert.That(call.Operands.Skip(1).All(operand => operand is LocalVariable), Is.True);
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void LateResolvedVector3CallReconstructsStackAggregateAfterSsa()
    {
        var app = CreateAppContext();
        var vector3 = app.AllTypes.SingleOrDefault(type => type.FullName == "UnityEngine.Vector3");
        Assert.That(vector3, Is.Not.Null, "Simple2019Game fixture must include UnityEngine.Vector3 metadata.");

        var target = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "Vector3Pair",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [vector3!, vector3!]);
        var otherCandidate = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "OtherSharedBodyCandidate",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [app.SystemTypes.SystemInt32Type]);
        app.MethodsByAddress[0x2000] = [target, otherCandidate];

        var caller = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType, "Caller", app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var stores = new[]
        {
            new Instruction(1, OpCode.Move, new StackOffset(0), R("r4")),
            new Instruction(2, OpCode.Move, new StackOffset(4), R("r5")),
            new Instruction(3, OpCode.Move, new StackOffset(8), R("r6"))
        };
        var call = new Instruction(4, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-12)),
            .. stores,
            call,
            new Instruction(5, OpCode.ShiftStack, new Immediate(12)),
            new Instruction(6, OpCode.Return)
        ]);

        // A shared address is ambiguous before stack analysis, so preserve the raw register
        // bank and capture the three outgoing stack lanes at their call-site values.
        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
        StackAnalyzer.Analyze(caller);
        Assert.That(call.CapturedStackArgumentOperandIndices.Keys.OrderBy(value => value),
            Is.EqualTo(new[] { 0, 4, 8 }));
        caller.DominatorInfo = new DominatorInfo(caller.ControlFlowGraph!);
        SsaForm.Build(caller);
        LocalVariables.CreateAll(caller);

        call.SetOperand(0, target);
        app.InstructionSet.CallingConventionResolver!.RemapRawArguments(call, target, caller);

        var packs = caller.ControlFlowGraph!.Instructions
            .TakeWhile(instruction => instruction != call)
            .Where(instruction => instruction.OpCode == OpCode.PackFloatAggregate)
            .ToArray();
        Assert.That(packs, Has.Length.EqualTo(2));
        Assert.That(packs[0].Operands.Skip(2).All(operand => operand is LocalVariable), Is.True);
        Assert.That(packs[1].Operands.Skip(2).All(operand => operand is LocalVariable), Is.True);
        Assert.That(call.Operands.Count, Is.EqualTo(3)); // two managed Vector3 values; native MethodInfo is omitted
        Assert.That(call.Operands.Skip(1).All(operand => operand is LocalVariable), Is.True);
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
        Assert.That(call.CapturedStackArgumentOperandIndices, Is.Empty);
    }

    [Test]
    public void IncomingVector3ArgumentUsesAStableManagedAggregateParameterSlot()
    {
        var app = CreateAppContext();
        var vector3 = app.AllTypes.SingleOrDefault(type => type.FullName == "UnityEngine.Vector3");
        Assert.That(vector3, Is.Not.Null, "Simple2019Game fixture must include UnityEngine.Vector3 metadata.");
        var target = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "UseVector3",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [vector3!]);

        var operands = app.InstructionSet.GetParameterOperandsFromMethod(target);
        Assert.That(operands, Has.Count.EqualTo(2));
        Assert.That(operands[0], Is.TypeOf<Register>());
        Assert.That(((Register)operands[0]).Name,
            Is.EqualTo("ARG_FLOAT_AGGREGATE0"));
        Assert.That(operands[1], Is.EqualTo(R("r3"))); // hidden MethodInfo*
        Assert.That(vector3!.Fields.Where(field => !field.IsStatic).OrderBy(field => field.Offset)
            .Select(field => (field.Name, field.Offset, field.FieldType.FullName)),
            Is.EqualTo(new[]
            {
                ("x", 0, "System.Single"),
                ("y", 4, "System.Single"),
                ("z", 8, "System.Single")
            }));

        var instructions = app.InstructionSet.GetIsilFromMethod(target);
        var pack = instructions.Single(instruction => instruction.OpCode == OpCode.PackFloatAggregate);
        Assert.That(pack.Operands[0], Is.EqualTo(operands[0]));
        Assert.That(pack.Operands[1], Is.SameAs(vector3));
        Assert.That(pack.Operands.Skip(2).ToArray(), Is.EqualTo(new IOperand[] { R("r0"), R("r1"), R("r2") }));
        Assert.That(instructions.Any(instruction => instruction.Operands.Any(operand => operand is MemoryOperand)),
            Is.False, "Register-passed structs must not be read through a fabricated pointer.");
    }

    [Test]
    public void IncomingScalarStackArgumentsAreMaterializedBeforeTheNativePrologue()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "FiveIntegerArguments", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemInt32Type]);

        var instructions = app.InstructionSet.GetIsilFromMethod(target);
        var operands = app.InstructionSet.GetParameterOperandsFromMethod(target);
        Assert.That(operands.Count, Is.EqualTo(6)); // five managed args plus MethodInfo*
        Assert.That(((Register)operands[4]).Name, Is.EqualTo("stack_0"));
        Assert.That(((Register)operands[5]).Name, Is.EqualTo("stack_4"));

        Assert.That(instructions.Select(instruction => instruction.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
        Assert.That(((Register)instructions[0].Operands[0]).Name, Is.EqualTo("stack_0"));
        Assert.That(((StackOffset)instructions[0].Operands[1]).Offset, Is.Zero);
        Assert.That(((Register)instructions[1].Operands[0]).Name, Is.EqualTo("stack_4"));
        Assert.That(((StackOffset)instructions[1].Operands[1]).Offset, Is.EqualTo(4));

        target.ParameterOperands = operands;
        target.ControlFlowGraph = new ISILControlFlowGraph(instructions);
        LocalVariables.CreateAll(target);

        Assert.That(target.ParameterLocals.Any(local => local.Register.Name == "stack_0"), Is.True);
        Assert.That(target.ParameterLocals.Any(local => local.Register.Name == "stack_4" && local.IsMethodInfo), Is.True);
    }

    [Test]
    public void Vector3ReturnUsesR0AsHiddenBufferAndConsumesTheFirstCoreArgumentSlot()
    {
        var app = CreateAppContext();
        var vector3 = app.AllTypes.SingleOrDefault(type => type.FullName == "UnityEngine.Vector3");
        Assert.That(vector3, Is.Not.Null, "Simple2019Game fixture must include UnityEngine.Vector3 metadata.");

        var target = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "TransformVector",
            vector3!,
            MethodAttributes.Public | MethodAttributes.Static,
            [vector3!]);

        var convention = app.InstructionSet.CallingConventionResolver!;
        Assert.That(convention.ReturnsViaHiddenBuffer(target), Is.True);
        Assert.That(convention.HiddenReturnBufferRegister(target)?.Name, Is.EqualTo("r0"));
        Assert.That(convention.ReturnValueSourceRegister(target).Name, Is.EqualTo("r0"));

        // r0 is the hidden structure-result pointer. The Vector3 parameter occupies r1-r3,
        // leaving the native MethodInfo pointer on the stack rather than reusing r0.
        var operands = app.InstructionSet.GetParameterOperandsFromMethod(target);
        Assert.That(operands, Has.Count.EqualTo(2));
        Assert.That(operands[0], Is.TypeOf<Register>());
        Assert.That(((Register)operands[0]).Name, Is.EqualTo("ARG_FLOAT_AGGREGATE0"));
        Assert.That(operands[1], Is.TypeOf<Register>());
        Assert.That(((Register)operands[1]).Name, Is.EqualTo("stack_0"));
    }

    [Test]
    public void Int64PassedInRegisterPairIsPackedFromBothCoreRegisters()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "IntThenLong",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt64Type]);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var call = new Instruction(0, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        app.MethodsByAddress[0x2000] = [target];
        caller.ControlFlowGraph = new ISILControlFlowGraph([call, new Instruction(1, OpCode.Return)]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[1], Is.EqualTo(R("r0")));
        Assert.That(call.Operands[2], Is.TypeOf<Register>());
        Assert.That(caller.ControlFlowGraph!.Instructions.Single(i => i.OpCode == OpCode.PackInt64).Operands.Skip(2),
            Is.EqualTo(new IOperand[] { R("r2"), R("r3") }));
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void StackArgumentPlacementRespectsAapcsEvenSlotAlignmentAfterInt64()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "IntThenLongThenStackInt",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt64Type, types.SystemInt32Type]);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var call = new Instruction(0, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));

        app.MethodsByAddress[0x2000] = [target];
        caller.ControlFlowGraph = new ISILControlFlowGraph([call, new Instruction(1, OpCode.Return)]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        Assert.That(call.Operands.Count, Is.EqualTo(4));
        Assert.That(call.Operands[1], Is.EqualTo(R("r0")));
        Assert.That(call.Operands[2], Is.TypeOf<Register>());
        Assert.That(caller.ControlFlowGraph!.Instructions.Single(i => i.OpCode == OpCode.PackInt64).Operands.Skip(2),
            Is.EqualTo(new IOperand[] { R("r2"), R("r3") }));
        Assert.That(call.Operands[3], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[3]).Offset, Is.Zero);
    }

    [Test]
    public void Int64ArgumentOnStackUsesAlignedLowAndHighStackSlots()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "ThreeIntsThenLong", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type, types.SystemInt64Type]);
        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var call = new Instruction(5, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));
        app.MethodsByAddress[0x2000] = [target];
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-8)),
            new Instruction(1, OpCode.Move, new StackOffset(0), R("r4")),
            new Instruction(2, OpCode.Move, new StackOffset(4), R("r5")),
            call,
            new Instruction(6, OpCode.ShiftStack, new Immediate(8)),
            new Instruction(7, OpCode.Return)
        ]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);
        var pack = caller.ControlFlowGraph!.Instructions.Single(i => i.OpCode == OpCode.PackInt64);
        Assert.That(pack.Operands.Skip(2).ToArray(), Is.EqualTo(new IOperand[] { new StackOffset(0), new StackOffset(4) }));
        Assert.That(call.Operands.Count, Is.EqualTo(5));
        Assert.That(call.Operands[4], Is.TypeOf<Register>());
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void IncomingInt64ParameterUsesSyntheticManagedPairValue()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "UseInt64", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, [types.SystemInt64Type]);

        var operands = app.InstructionSet.GetParameterOperandsFromMethod(target);
        Assert.That(operands, Has.Count.EqualTo(2)); // Int64 and native MethodInfo*
        Assert.That(operands[0], Is.TypeOf<Register>());
        Assert.That(((Register)operands[0]).Name, Is.EqualTo("ARG_ARMV7_PAIR_0"));
        Assert.That(operands[1], Is.EqualTo(R("r2")));

        var instructions = app.InstructionSet.GetIsilFromMethod(target);
        var pack = instructions.Single(instruction => instruction.OpCode == OpCode.PackInt64);
        Assert.That(pack.Operands[0], Is.EqualTo(R("ARG_ARMV7_PAIR_0")));
        Assert.That(pack.Operands[1], Is.SameAs(types.SystemInt64Type));
        Assert.That(pack.Operands[2], Is.EqualTo(R("r0")));
        Assert.That(pack.Operands[3], Is.EqualTo(R("r1")));

        target.ParameterOperands = operands;
        target.ControlFlowGraph = new ISILControlFlowGraph(instructions);
        LocalVariables.CreateAll(target);
        LocalVariables.ResolveTypesAndFields(target);
        var parameterLocalDiagnostics = string.Join(" | ", target.ParameterLocals.Select(local =>
            $"{local.Name}:{local.Register.Name}:{local.Type?.FullName ?? "<null>"}"));
        var allLocalDiagnostics = string.Join(" | ", target.Locals.Select(local =>
            $"{local.Name}:{local.Register.Name}:{local.Type?.FullName ?? "<null>"}"));
        Assert.That(target.ParameterLocals.Any(local =>
            local.Register.Name == "ARG_ARMV7_PAIR_0" && local.Type?.FullName == "System.Int64"),
            Is.True, $"Parameter locals: [{parameterLocalDiagnostics}]; all locals: [{allLocalDiagnostics}]");
    }

    [Test]
    public void UnsupportedDecimalAggregateConsumesAapcsSplitAndPreservesFollowingScalar()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var decimalType = app.AllTypes.SingleOrDefault(type => type.FullName == "System.Decimal");
        Assert.That(decimalType, Is.Not.Null, "Simple2019Game fixture must include System.Decimal metadata.");
        Assert.That(TypeSizes.UnboxedSize(decimalType!, app.Binary.PointerSizeBytes), Is.GreaterThan(4));

        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "ScalarDecimalScalar", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemInt32Type, decimalType!, types.SystemInt32Type]);
        app.MethodsByAddress[0x2000] = [target];

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.ShiftStack, new Immediate(-12)),
            new Instruction(1, OpCode.Move, new StackOffset(0), R("r4")),
            new Instruction(2, OpCode.Move, new StackOffset(4), R("r5")),
            new Instruction(3, OpCode.Move, new StackOffset(8), R("r6")),
            new Instruction(4, OpCode.CallVoid, new Immediate(0x2000),
                R("r0"), R("r1"), R("r2"), R("r3")),
            new Instruction(5, OpCode.ShiftStack, new Immediate(12)),
            new Instruction(6, OpCode.Return)
        ]);
        var call = caller.ControlFlowGraph.Instructions.Single(instruction => instruction.OpCode == OpCode.CallVoid);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        Assert.That(call.Operands.Count, Is.EqualTo(4));
        Assert.That(call.Operands[1], Is.EqualTo(R("r0")));
        Assert.That(call.Operands[2], Is.TypeOf<UnrecoveredCallArgument>());
        Assert.That(((UnrecoveredCallArgument)call.Operands[2]).ExpectedType, Is.SameAs(decimalType));
        Assert.That(call.Operands[3], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[3]).Offset, Is.EqualTo(4));
        Assert.That(call.Operands.Skip(1).OfType<UnrecoveredCallArgument>().ToArray(), Has.Length.EqualTo(1));
    }

    [Test]
    public void InstanceReceiverConsumesFirstCoreArgumentRegisterBeforeSpilling()
    {
        var app = CreateAppContext();
        var types = app.SystemTypes;
        var target = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "InstanceFiveIntegerArguments",
            types.SystemVoidType,
            MethodAttributes.Public,
            [types.SystemInt32Type, types.SystemInt32Type, types.SystemInt32Type,
             types.SystemInt32Type, types.SystemInt32Type]);

        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType, "Caller", types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, []);
        var call = new Instruction(0, OpCode.CallVoid, new Immediate(0x2000),
            R("r0"), R("r1"), R("r2"), R("r3"));

        app.MethodsByAddress[0x2000] = [target];
        caller.ControlFlowGraph = new ISILControlFlowGraph([call, new Instruction(1, OpCode.Return)]);

        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(caller);

        Assert.That(call.Operands.Count, Is.EqualTo(7));
        Assert.That(call.Operands[1], Is.EqualTo(R("r0"))); // this
        Assert.That(call.Operands[2], Is.EqualTo(R("r1"))); // parameter 0
        Assert.That(call.Operands[3], Is.EqualTo(R("r2"))); // parameter 1
        Assert.That(call.Operands[4], Is.EqualTo(R("r3"))); // parameter 2
        Assert.That(call.Operands[5], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[5]).Offset, Is.Zero);
        Assert.That(call.Operands[6], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[6]).Offset, Is.EqualTo(4));
    }
}
