using System;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using System.Linq;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7IsInstanceHelperRecoveryTests
{
    private static byte[] OriginalHelperBytes => Convert.FromHexString(
        "F0482DE910B08DE208D04DE20040A0E10150A0E10060A0E3000054E32500000A007094E50500A0E10710A0E135EEFEEB000050E31E00001ABF00D7E5080010E31C00000A0500A0E101EFFEEB010050E31200001A380095E5000050E314109015000051130D00000A080094E5002090E5003092E504208DE233FF2FE1000050E3060000BA04009DE5000050E30300000A001090E5081091E531FF2FE1040000EA1C009FE500009FE7040090E5050050E10040A0130460A0E10600A0E110D04BE2F088BDE8FC2B9403");

    [Test]
    public void AcceptsExactFreeFire1622ArmV7IsInstanceHelperFingerprint()
    {
        Assert.That(
            ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
                24.1f, true, true, 0x0079E0CCUL, OriginalHelperBytes),
            Is.True);
    }

    [Test]
    public void RejectsWrongMetadataVersionArchitectureEndianAddressOrBytes()
    {
        var bytes = OriginalHelperBytes;
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.0f, true, true, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, false, true, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, false, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, true, 0x0079E0CDUL, bytes), Is.False);
        bytes[0x48] ^= 0x01;
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, true, 0x0079E0CCUL, bytes), Is.False);
    }

    [Test]
    public void RewritesExactHelperCallToManagedIsInstance()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            7, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(call, targetType), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[0], Is.SameAs(destination));
        Assert.That(call.Operands[1], Is.SameAs(source));
        Assert.That(call.Operands[2], Is.SameAs(targetType));
        Assert.That(destination.Type, Is.SameAs(targetType));
    }

    [Test]
    public void RewritesVerifiedDirectArmV7HelperAddressCallToManagedIsInstance()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            11, OpCode.Call, new Immediate(0x0079E0CC), destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteVerifiedAddressCallShape(
            call, targetType), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[0], Is.SameAs(destination));
        Assert.That(call.Operands[1], Is.SameAs(source));
        Assert.That(call.Operands[2], Is.SameAs(targetType));
        Assert.That(destination.Type, Is.SameAs(targetType));
    }

    [Test]
    public void RejectsUnverifiedDirectAddressInVerifiedArmV7CallShape()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            12, OpCode.Call, new Immediate(0x0079E0D0), destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteVerifiedAddressCallShape(
            call, targetType), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void RecursivelyUnwrapsNestedRuntimeClassHandlesToManagedType()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var managedType = app.SystemTypes.SystemObjectType;
        var inner = new RuntimeClassTypeAnalysisContext(
            managedType, managedType.DeclaringAssembly);
        var outer = new RuntimeClassTypeAnalysisContext(
            inner, managedType.DeclaringAssembly);

        Assert.That(
            ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(outer),
            Is.SameAs(managedType));
    }

    [Test]
    public void RejectsVirtualDispatchOnlyRuntimeClassAsTypeToken()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var managedType = app.SystemTypes.SystemObjectType;
        var receiverClass = new RuntimeClassTypeAnalysisContext(
            managedType, managedType.DeclaringAssembly, isVirtualDispatchOnly: true);

        Assert.That(
            ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(receiverClass),
            Is.Null);
    }

    [Test]
    public void RejectsOtherInternalCallsAndValueTypeTargets()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var wrongName = new Instruction(
            8, OpCode.Call, new StringLiteral("some_other_internal_call"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            wrongName, app.SystemTypes.SystemObjectType), Is.False);

        var isInst = new Instruction(
            9, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            isInst, app.SystemTypes.SystemSingleType), Is.False);
        Assert.That(isInst.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void RejectsValueTypeSourceForReferenceIsInstanceHelper()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemSingleType);
        var call = new Instruction(
            10, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            call, app.SystemTypes.SystemObjectType), Is.False);
    }

    private static (ISILControlFlowGraph Graph, Block CandidateBlock,
        Instruction ClassLoad, Instruction Comparison, LocalVariable Receiver,
        TypeAnalysisContext TargetType) BuildSealedClassComparison(
            bool includeNonNullGuard, bool useUnsealedTarget = false)
    {
        MC2ILApi.ResetInternalState();
        var app = TestGameLoader.LoadSimple2022Game();
        var receiverType = app.SystemTypes.SystemObjectType;
        var targetType = useUnsealedTarget
            ? app.SystemTypes.SystemObjectType
            : app.Assemblies.SelectMany(assembly => assembly.Types)
                .First(type => type.IsSealed && !type.IsInterface && !type.IsValueType
                    && !type.IsDelegate && type.GenericParameters.Count == 0);
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), receiverType);
        var classPointer = new LocalVariable("classPointer", new Register(null, "r2"),
            new RuntimeClassTypeAnalysisContext(receiverType, receiverType.DeclaringAssembly));
        var nullCondition = new LocalVariable("notNull", new Register(null, "r1"));
        var classCondition = new LocalVariable("classMatches", new Register(null, "r3"));
        var not1 = new LocalVariable("not1", new Register(null, "r4"));
        var not2 = new LocalVariable("not2", new Register(null, "r5"));
        var checkLabel = new Instruction(0, OpCode.Nop);
        var matchedLabel = new Instruction(0, OpCode.Nop);
        var classLoad = new Instruction(0, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0)) { MemoryAccessSize = 4 };
        var comparison = new Instruction(0, OpCode.CheckEqual, classCondition,
            classPointer, targetType) { OperandWidth = 32 };
        var typeBranch = new Instruction(0, OpCode.ConditionalJump, matchedLabel, not2);
        var instructions = new System.Collections.Generic.List<Instruction>();
        if (includeNonNullGuard)
        {
            instructions.Add(new Instruction(0, OpCode.CheckNotEqual, nullCondition,
                receiver, new Immediate(0)));
            instructions.Add(new Instruction(0, OpCode.ConditionalJump, checkLabel, nullCondition));
            instructions.Add(new Instruction(0, OpCode.Return));
        }
        instructions.Add(checkLabel);
        instructions.Add(classLoad);
        instructions.Add(comparison);
        instructions.Add(new Instruction(0, OpCode.Not, not1, classCondition));
        instructions.Add(new Instruction(0, OpCode.Not, not2, not1));
        instructions.Add(typeBranch);
        instructions.Add(new Instruction(0, OpCode.Return));
        instructions.Add(matchedLabel);
        instructions.Add(new Instruction(0, OpCode.Return));

        var graph = new ISILControlFlowGraph(instructions);
        var candidate = graph.Blocks.Single(block => block.Instructions.Contains(classLoad));
        return (graph, candidate, classLoad, comparison, receiver, targetType);
    }

    [Test]
    public void RewritesExactSealedRuntimeClassComparisonToManagedIsInstance()
    {
        var (graph, block, classLoad, comparison, receiver, targetType) =
            BuildSealedClassComparison(includeNonNullGuard: true);

        Assert.That(ClassHierarchyTestRecovery.TryRewriteArmV7SealedRuntimeTypeComparison(
            graph, block), Is.True);
        Assert.That(classLoad.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(classLoad.Operands[1], Is.SameAs(receiver));
        Assert.That(classLoad.Operands[2], Is.SameAs(targetType));
        Assert.That(comparison.OpCode, Is.EqualTo(OpCode.CheckNotEqual));
        Assert.That(comparison.Operands[1], Is.SameAs(classLoad.Operands[0]));
        Assert.That(comparison.Operands[2], Is.TypeOf<Immediate>());
    }

    [Test]
    public void DoesNotRewriteUnsealedExactRuntimeClassComparison()
    {
        var (graph, block, classLoad, comparison, _, _) =
            BuildSealedClassComparison(includeNonNullGuard: true, useUnsealedTarget: true);

        Assert.That(ClassHierarchyTestRecovery.TryRewriteArmV7SealedRuntimeTypeComparison(
            graph, block), Is.False);
        Assert.That(classLoad.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(comparison.OpCode, Is.EqualTo(OpCode.CheckEqual));
    }

    [Test]
    public void DoesNotRewriteSealedExactRuntimeClassComparisonWithoutNonNullProof()
    {
        var (graph, block, classLoad, comparison, _, _) =
            BuildSealedClassComparison(includeNonNullGuard: false);

        Assert.That(ClassHierarchyTestRecovery.TryRewriteArmV7SealedRuntimeTypeComparison(
            graph, block), Is.False);
        Assert.That(classLoad.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(comparison.OpCode, Is.EqualTo(OpCode.CheckEqual));
    }

    private static (ISILControlFlowGraph Graph, Block DepthFailure, Block Miss, Block Join)
        BuildSharedFailureContinuation(bool addSideEffect = false, bool sameJoin = true)
    {
        var depthFailureLabel = new Instruction(0, OpCode.Nop);
        var missLabel = new Instruction(0, OpCode.Nop);
        var joinLabel = new Instruction(0, OpCode.Nop);
        var otherJoinLabel = new Instruction(0, OpCode.Nop);
        var firstCondition = new LocalVariable("firstCondition", new Register(null, "r1"));
        var secondCondition = new LocalVariable("secondCondition", new Register(null, "r2"));
        var local = new LocalVariable("sideEffect", new Register(null, "r0"));
        var instructions = new System.Collections.Generic.List<Instruction>
        {
            new(0, OpCode.ConditionalJump, depthFailureLabel, firstCondition),
            new(0, OpCode.ConditionalJump, missLabel, secondCondition),
            new(0, OpCode.Return),
            depthFailureLabel
        };
        if (addSideEffect)
            instructions.Add(new Instruction(0, OpCode.Move, local, new Immediate(1)));
        instructions.Add(new Instruction(0, OpCode.Jump, joinLabel));
        instructions.Add(missLabel);
        instructions.Add(new Instruction(0, OpCode.Jump, sameJoin ? joinLabel : otherJoinLabel));
        instructions.Add(joinLabel);
        instructions.Add(new Instruction(0, OpCode.Return));
        if (!sameJoin)
        {
            instructions.Add(otherJoinLabel);
            instructions.Add(new Instruction(0, OpCode.Return));
        }

        for (var i = 0; i < instructions.Count; i++)
            instructions[i].Index = i;
        var graph = new ISILControlFlowGraph(instructions);
        return (
            graph,
            graph.Blocks.Single(block => block.Instructions.Contains(depthFailureLabel)),
            graph.Blocks.Single(block => block.Instructions.Contains(missLabel)),
            graph.Blocks.Single(block => block.Instructions.Contains(joinLabel)));
    }

    [Test]
    public void AcceptsSeparateJumpOnlyHierarchyFailureEdgesToSameLoopContinuation()
    {
        var (graph, depthFailure, miss, join) = BuildSharedFailureContinuation();

        Assert.That(ClassHierarchyTestRecovery.TryFindEquivalentNullFailureJoin(
            depthFailure, miss, out var actualJoin, out var nullLocals), Is.True);
        Assert.That(actualJoin, Is.SameAs(join));
        Assert.That(nullLocals, Is.Empty);
    }

    [Test]
    public void RejectsSharedFailureContinuationWhenEitherEdgeHasExtraOperation()
    {
        var (_, depthFailure, miss, _) = BuildSharedFailureContinuation(addSideEffect: true);

        Assert.That(ClassHierarchyTestRecovery.TryFindEquivalentNullFailureJoin(
            depthFailure, miss, out _, out _), Is.False);
    }

    [Test]
    public void RejectsDifferentContinuationsForHierarchyFailureEdges()
    {
        var (_, depthFailure, miss, _) = BuildSharedFailureContinuation(sameJoin: false);

        Assert.That(ClassHierarchyTestRecovery.TryFindEquivalentNullFailureJoin(
            depthFailure, miss, out _, out _), Is.False);
    }
}
