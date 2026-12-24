using System;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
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
    public void Int64PassedInRegisterPairIsNotMisreadAsOneRegister()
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
        Assert.That(call.Operands[2], Is.TypeOf<UnrecoveredCallArgument>());
        Assert.That(((UnrecoveredCallArgument)call.Operands[2]).ExpectedType.FullName,
            Is.EqualTo("System.Int64"));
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
        Assert.That(call.Operands[2], Is.TypeOf<UnrecoveredCallArgument>());
        Assert.That(((UnrecoveredCallArgument)call.Operands[2]).ExpectedType.FullName,
            Is.EqualTo("System.Int64"));
        Assert.That(call.Operands[3], Is.TypeOf<StackOffset>());
        Assert.That(((StackOffset)call.Operands[3]).Offset, Is.Zero);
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
