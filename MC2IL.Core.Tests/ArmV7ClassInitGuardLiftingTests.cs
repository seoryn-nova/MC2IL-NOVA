using System;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ClassInitGuardLiftingTests
{
    private static LocalVariable Local(string name)
        => new(name, new Register(null, name));

    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }


    [TestCase(false)]
    [TestCase(true)]
    public void SelectsCorrectClassInitGuardEdgesForBothFlagPolarities(bool trueWhenSet)
    {
        var branchTarget = new Block { ID = 10 };
        var fallThrough = new Block { ID = 11 };
        var guard = new Block { ID = 9 };
        guard.Successors.Add(branchTarget);
        guard.Successors.Add(fallThrough);

        var selected = MetadataInitGuardRemover.TrySelectArmV7ClassInitGuardEdges(
            guard, branchTarget, trueWhenSet, out var merge, out var finishedCheck);

        Assert.That(selected, Is.True);
        Assert.That(merge, Is.SameAs(trueWhenSet ? fallThrough : branchTarget));
        Assert.That(finishedCheck, Is.SameAs(trueWhenSet ? branchTarget : fallThrough));
        Assert.That(merge, Is.Not.SameAs(finishedCheck));
    }

    [Test]
    public void KeepsDirectClassInitMergeLayout()
    {
        var guard = new Block { ID = 1 };
        var finished = new Block { ID = 2 };
        var slow = new Block { ID = 3 };
        var merge = new Block { ID = 4 };
        guard.Successors.Add(finished);
        guard.Successors.Add(merge);
        finished.Predecessors.Add(guard);
        finished.Successors.Add(slow);
        finished.Successors.Add(merge);

        var selected = MetadataInitGuardRemover.TryResolveArmV7ClassInitConvergence(
            guard, merge, finished, merge, out var resolvedMerge, out var continuation);

        Assert.That(selected, Is.True);
        Assert.That(resolvedMerge, Is.SameAs(merge));
        Assert.That(continuation, Is.Null);
    }

    [Test]
    public void AcceptsOnlyNopJumpFastPathTrampolineToFinishedReadyTarget()
    {
        var guard = new Block { ID = 1 };
        var finished = new Block { ID = 2 };
        var slow = new Block { ID = 3 };
        var fastPath = new Block { ID = 4 };
        var merge = new Block { ID = 5 };

        guard.Successors.Add(finished);
        guard.Successors.Add(fastPath);
        finished.Predecessors.Add(guard);
        finished.Successors.Add(slow);
        finished.Successors.Add(merge);
        fastPath.Predecessors.Add(guard);
        fastPath.Successors.Add(merge);
        fastPath.Instructions.Add(new Instruction(10, OpCode.Nop, []));
        fastPath.Instructions.Add(new Instruction(11, OpCode.Jump, [merge]));

        var selected = MetadataInitGuardRemover.TryResolveArmV7ClassInitConvergence(
            guard, fastPath, finished, merge, out var resolvedMerge, out var continuation);

        Assert.That(selected, Is.True);
        Assert.That(resolvedMerge, Is.SameAs(merge));
        Assert.That(continuation, Is.SameAs(fastPath));
    }

    [Test]
    public void RejectsFastPathTrampolineWithExtraOperationOrAmbiguousPredecessor()
    {
        var guard = new Block { ID = 1 };
        var otherPredecessor = new Block { ID = 6 };
        var finished = new Block { ID = 2 };
        var slow = new Block { ID = 3 };
        var fastPath = new Block { ID = 4 };
        var merge = new Block { ID = 5 };

        finished.Successors.Add(slow);
        finished.Successors.Add(merge);
        fastPath.Predecessors.Add(guard);
        fastPath.Successors.Add(merge);
        fastPath.Instructions.Add(new Instruction(10, OpCode.CallVoid, []));
        fastPath.Instructions.Add(new Instruction(11, OpCode.Jump, [merge]));

        Assert.That(
            MetadataInitGuardRemover.TryResolveArmV7ClassInitConvergence(
                guard, fastPath, finished, merge, out _, out _),
            Is.False);

        fastPath.Instructions.RemoveAt(0);
        fastPath.Predecessors.Add(otherPredecessor);
        Assert.That(
            MetadataInitGuardRemover.TryResolveArmV7ClassInitConvergence(
                guard, fastPath, finished, merge, out _, out _),
            Is.False);
    }

    [Test]
    public void RejectsClassInitGuardWithAmbiguousBranchTarget()
    {
        var branchTarget = new Block { ID = 10 };
        var other = new Block { ID = 11 };
        var unrelated = new Block { ID = 12 };
        var guard = new Block { ID = 9 };
        guard.Successors.Add(branchTarget);
        guard.Successors.Add(other);
        guard.Successors.Add(unrelated);

        var selected = MetadataInitGuardRemover.TrySelectArmV7ClassInitGuardEdges(
            guard, branchTarget, trueWhenSet: true, out _, out _);

        Assert.That(selected, Is.False);
    }

    [Test]
    public void CollapsesOuterHasCctorGuardAfterVerifiedFinishedOnlySlowPathWasRemoved()
    {
        var guard = new Block { ID = 1 };
        var finishedOnly = new Block { ID = 2 };
        var merge = new Block { ID = 3 };
        var classPointer = new LocalVariable(
            "classPointer", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);

        guard.Successors.AddRange([finishedOnly, merge]);
        finishedOnly.Predecessors.Add(guard);
        finishedOnly.Successors.Add(merge);
        finishedOnly.Instructions.Add(new Instruction(10, OpCode.Nop, []));
        finishedOnly.Instructions.Add(new Instruction(11, OpCode.Jump, [merge]));

        var accepted = MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, merge, classPointer, classPointer,
            new System.Collections.Generic.Dictionary<LocalVariable, Instruction>(),
            cctorFinishedOffset: 0x70, out var excisionMerge, out var continuation);

        Assert.That(excisionMerge, Is.SameAs(merge));
        Assert.That(continuation, Is.Null);
        Assert.That(accepted, Is.True,
            "A previously validated cctor_finished slow path can leave a one-way block to the outer guard's exact merge.");
    }

    [Test]
    public void CollapsesOuterGuardWhenFinishedOnlyAndFastPathTrampolinesConverge()
    {
        var guard = new Block { ID = 1 };
        var finishedOnly = new Block { ID = 2 };
        var fastPath = new Block { ID = 3 };
        var ready = new Block { ID = 4 };
        var classPointer = new LocalVariable(
            "classPointer", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);

        guard.Successors.AddRange([finishedOnly, fastPath]);
        finishedOnly.Predecessors.Add(guard);
        finishedOnly.Successors.Add(ready);
        fastPath.Predecessors.Add(guard);
        fastPath.Successors.Add(ready);
        finishedOnly.Instructions.Add(new Instruction(10, OpCode.Nop, []));
        fastPath.Instructions.Add(new Instruction(12, OpCode.Nop, []));
        fastPath.Instructions.Add(new Instruction(13, OpCode.Jump, [ready]));
        var finishedFlag = Local("finishedFlag");
        var copiedValue = Local("copiedValue");
        var compare = Local("compare");
        finishedOnly.Instructions.Add(new Instruction(14, OpCode.Move, finishedFlag,
            new MemoryOperand(classPointer, null, 0x70)) { MemoryAccessSize = 4 });
        finishedOnly.Instructions.Add(new Instruction(15, OpCode.Move, copiedValue, finishedFlag));
        finishedOnly.Instructions.Add(new Instruction(16, OpCode.CheckNotEqual, compare, copiedValue, new Immediate(0)));
        finishedOnly.Instructions.Add(new Instruction(17, OpCode.Jump, [ready]));

        var accepted = MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, fastPath, classPointer, classPointer,
            new System.Collections.Generic.Dictionary<LocalVariable, Instruction>(),
            cctorFinishedOffset: 0x70, out var excisionMerge, out var continuation);

        Assert.That(accepted, Is.True,
            "The finished-only block may keep one exact Il2CppClass+0x70 read and dead local computations before converging.");
        Assert.That(excisionMerge, Is.SameAs(ready),
            "Phi inputs must be repaired in the actual common ready block.");
        Assert.That(continuation, Is.SameAs(fastPath),
            "The guard must retain the original fast-path trampoline.");
    }

    [Test]
    public void PreservesExistingFastPathWorkAndRejectsUnsafeFinishedOnlyReads()
    {
        var guard = new Block { ID = 1 };
        var finishedOnly = new Block { ID = 2 };
        var fastPath = new Block { ID = 3 };
        var ready = new Block { ID = 4 };
        var differentReady = new Block { ID = 5 };
        var classPointer = new LocalVariable(
            "classPointer", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);
        var definitions = new System.Collections.Generic.Dictionary<LocalVariable, Instruction>();

        guard.Successors.AddRange([finishedOnly, fastPath]);
        finishedOnly.Predecessors.Add(guard);
        finishedOnly.Successors.Add(ready);
        fastPath.Predecessors.Add(guard);
        fastPath.Successors.Add(ready);
        fastPath.Instructions.Add(new Instruction(11, OpCode.Jump, [ready]));
        var finishedFlag = Local("finishedFlag");
        var copiedValue = Local("copiedValue");
        var compare = Local("compare");
        finishedOnly.Instructions.Add(new Instruction(10, OpCode.Move, finishedFlag,
            new MemoryOperand(classPointer, null, 0x70)) { MemoryAccessSize = 4 });
        finishedOnly.Instructions.Add(new Instruction(11, OpCode.Move, copiedValue, finishedFlag));
        finishedOnly.Instructions.Add(new Instruction(12, OpCode.CheckNotEqual, compare, copiedValue, new Immediate(0)));
        finishedOnly.Instructions.Add(new Instruction(13, OpCode.Jump, [ready]));

        // A call already present in the original fast path is preserved: the
        // rewritten outer guard still enters this block, so it must not be
        // rejected merely because the block does work before its final jump.
        fastPath.Instructions.Insert(0, new Instruction(12, OpCode.CallVoid, []));
        var alternatePredecessor = new Block { ID = 6 };
        alternatePredecessor.Successors.Add(fastPath);
        fastPath.Predecessors.Add(alternatePredecessor);
        var accepted = MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, fastPath, classPointer, classPointer, definitions,
            cctorFinishedOffset: 0x70, out var excisionMerge, out var continuation);
        Assert.That(accepted, Is.True);
        Assert.That(excisionMerge, Is.SameAs(ready));
        Assert.That(continuation, Is.SameAs(fastPath));
        fastPath.Predecessors.Remove(alternatePredecessor);
        alternatePredecessor.Successors.Clear();
        fastPath.Instructions.RemoveAt(0);

        // A read from an unrelated Il2CppClass must not be treated as the
        // finished flag that justified removing the original guard.
        var unrelatedClass = Local("unrelatedClass");
        finishedOnly.Instructions.Insert(0, new Instruction(13, OpCode.Move, Local("wrongFlag"),
            new MemoryOperand(unrelatedClass, null, 0x70)) { MemoryAccessSize = 4 });
        finishedOnly.Successors[0] = ready;
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, fastPath, classPointer, classPointer, definitions,
            cctorFinishedOffset: 0x70, out _, out _), Is.False);
        finishedOnly.Instructions.RemoveAt(0);

        // A second, unrelated memory read is outside the verified slow-path shape.
        finishedOnly.Instructions.Insert(0, new Instruction(14, OpCode.Move, Local("otherFlag"),
            new MemoryOperand(classPointer, null, 0x74)) { MemoryAccessSize = 4 });
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, fastPath, classPointer, classPointer, definitions,
            cctorFinishedOffset: 0x70, out _, out _), Is.False);
        finishedOnly.Instructions.RemoveAt(0);

        finishedOnly.Successors[0] = differentReady;
        finishedOnly.Instructions[^1].SetOperand(0, differentReady);
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
            guard, finishedOnly, fastPath, classPointer, classPointer, definitions,
            cctorFinishedOffset: 0x70, out _, out _), Is.False);
    }

    [Test]
    public void ExcisingFinishedOnlyPathRepairsOnlyItsReadyPhiInputAndKeepsFastPath()
    {
        var graph = new ISILControlFlowGraph(new System.Collections.Generic.List<Instruction>());
        var guard = new Block { ID = 10 };
        var finishedOnly = new Block { ID = 11 };
        var fastPath = new Block { ID = 12 };
        var ready = new Block { ID = 13 };
        var exit = new Block { ID = 14 };
        graph.Blocks.Clear();
        graph.EntryBlock = guard;
        graph.ExitBlock = exit;
        graph.Blocks.AddRange([guard, finishedOnly, fastPath, ready, exit]);

        var condition = Local("condition");
        var selected = Local("selected");
        var fastValue = Local("fastValue");
        var finishedValue = Local("finishedValue");
        var branch = new Instruction(1, OpCode.ConditionalJump, finishedOnly, condition);
        guard.Instructions.Add(branch);
        guard.Successors.AddRange([finishedOnly, fastPath]);
        finishedOnly.Predecessors.Add(guard);
        fastPath.Predecessors.Add(guard);

        var finishedJump = new Instruction(2, OpCode.Jump, ready);
        finishedOnly.Instructions.Add(finishedJump);
        finishedOnly.Successors.Add(ready);
        var fastJump = new Instruction(3, OpCode.Jump, ready);
        fastPath.Instructions.Add(fastJump);
        fastPath.Successors.Add(ready);

        ready.Predecessors.AddRange([fastPath, finishedOnly]);
        var phi = new Instruction(4, OpCode.Phi, selected, fastValue, finishedValue);
        ready.Instructions.Add(phi);
        ready.Instructions.Add(new Instruction(5, OpCode.Return, selected));
        ready.Successors.Add(exit);
        exit.Predecessors.Add(ready);

        MetadataInitGuardRemover.Excise(
            graph, guard, finishedOnly, ready,
            new System.Collections.Generic.HashSet<Block> { finishedOnly },
            continuation: fastPath);

        Assert.That(graph.Blocks, Does.Not.Contain(finishedOnly));
        Assert.That(guard.Successors, Is.EqualTo(new[] { fastPath }));
        Assert.That(branch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(branch.Operands[0], Is.SameAs(fastPath));
        Assert.That(finishedOnly.Predecessors, Is.Empty);
        Assert.That(finishedOnly.Successors, Is.Empty);
        Assert.That(ready.Predecessors, Is.EqualTo(new[] { fastPath }));
        Assert.That(phi.Operands.Count, Is.EqualTo(2));
        Assert.That(phi.Operands[0], Is.SameAs(selected));
        Assert.That(phi.Operands[1], Is.SameAs(fastValue));
        Assert.That(ready.Instructions[1].Operands[0], Is.SameAs(selected));
    }

    [Test]
    public void RejectsFinishedOnlyContinuationForDifferentClassOrDifferentMerge()
    {
        var guard = new Block { ID = 1 };
        var finishedOnly = new Block { ID = 2 };
        var merge = new Block { ID = 3 };
        var otherMerge = new Block { ID = 4 };
        var classPointer = new LocalVariable(
            "classPointer", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);
        var unrelatedClass = new LocalVariable(
            "unrelatedClass", new Register(1, "r1"), _appContext.SystemTypes.SystemObjectType);

        guard.Successors.AddRange([finishedOnly, merge]);
        finishedOnly.Predecessors.Add(guard);
        finishedOnly.Successors.Add(merge);
        finishedOnly.Instructions.Add(new Instruction(11, OpCode.Jump, [merge]));

        var definitions = new System.Collections.Generic.Dictionary<LocalVariable, Instruction>();
        Assert.That(
            MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
                guard, finishedOnly, merge, classPointer, unrelatedClass, definitions,
                cctorFinishedOffset: 0x70, out _, out _),
            Is.False);
        Assert.That(
            MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
                guard, finishedOnly, otherMerge, classPointer, classPointer, definitions,
                cctorFinishedOffset: 0x70, out _, out _),
            Is.False);

        finishedOnly.Successors.Add(otherMerge);
        Assert.That(
            MetadataInitGuardRemover.IsVerifiedArmV7FinishedOnlyContinuation(
                guard, finishedOnly, merge, classPointer, classPointer, definitions,
                cctorFinishedOffset: 0x70, out _, out _),
            Is.False);
    }

    private (
        ISILControlFlowGraph Graph,
        Block Guard,
        Block Slow,
        Block Continuation,
        Instruction Branch,
        Instruction Phi,
        LocalVariable FastValue,
        LocalVariable SlowValue,
        LocalVariable ClassPointer,
        Block ExtraPredecessor)
        BuildVerifiedInitializedFlagGuardGraph(
            long flagOffset = 0xBE,
            long mask = 1,
            bool addSlowSideEffect = false,
            bool addExtraSlowPredecessor = false,
            bool wrongBranchTarget = false)
    {
        var graph = new ISILControlFlowGraph(new System.Collections.Generic.List<Instruction>());
        graph.Blocks.Clear();

        var guard = new Block { ID = 101 };
        var slow = new Block { ID = 102 };
        var continuation = new Block { ID = 103 };
        var exit = new Block { ID = 104 };
        var extraPredecessor = new Block { ID = 105 };

        var classPointer = new LocalVariable(
            "runtimeClass", new Register(5, "r5"), _appContext.SystemTypes.SystemObjectType);
        var flag = Local("initializedFlag");
        var masked = Local("maskedFlag");
        var comparison = Local("zeroComparison");
        var predicate = Local("branchPredicate");

        guard.Instructions.Add(new Instruction(1, OpCode.Move, flag,
            new MemoryOperand(classPointer, null, flagOffset)) { MemoryAccessSize = 1 });
        guard.Instructions.Add(new Instruction(2, OpCode.And, masked, flag, new Immediate(mask)));
        guard.Instructions.Add(new Instruction(3, OpCode.CheckEqual,
            comparison, masked, new Immediate(0)));
        guard.Instructions.Add(new Instruction(4, OpCode.Not, predicate, comparison));
        var branchTarget = wrongBranchTarget ? extraPredecessor : continuation;
        var branch = new Instruction(5, OpCode.ConditionalJump, branchTarget, predicate);
        guard.Instructions.Add(branch);

        var classInitCall = new Instruction(
            6, OpCode.CallVoid,
            RuntimeHelpersRunClassConstructorReference.Instance,
            _appContext.SystemTypes.SystemObjectType);
        slow.Instructions.Add(classInitCall);
        if (addSlowSideEffect)
            slow.Instructions.Insert(0, new Instruction(7, OpCode.CallVoid, new Immediate(0x12345678)));

        var fastValue = Local("fastValue");
        var slowValue = Local("slowValue");
        var mergedValue = Local("mergedValue");
        var phi = new Instruction(8, OpCode.Phi, mergedValue, fastValue, slowValue);
        continuation.Instructions.Add(phi);
        continuation.Instructions.Add(new Instruction(9, OpCode.Return, mergedValue));
        
        guard.Successors.AddRange([continuation, slow]);
        continuation.Predecessors.Add(guard);
        slow.Predecessors.Add(guard);
        slow.Successors.Add(continuation);
        continuation.Predecessors.Add(slow);
        continuation.Successors.Add(exit);
        exit.Predecessors.Add(continuation);

        if (addExtraSlowPredecessor)
        {
            extraPredecessor.Successors.Add(slow);
            slow.Predecessors.Add(extraPredecessor);
        }
        if (wrongBranchTarget)
            extraPredecessor.Instructions.Add(new Instruction(10, OpCode.Return, new Immediate(0)));

        graph.EntryBlock = guard;
        graph.ExitBlock = exit;
        graph.Blocks.AddRange([guard, slow, continuation, exit]);
        if (addExtraSlowPredecessor || wrongBranchTarget)
            graph.Blocks.Add(extraPredecessor);

        return (graph, guard, slow, continuation, branch, phi, fastValue, slowValue, classPointer, extraPredecessor);
    }

    [Test]
    public void AlwaysRunsVerifiedGenericClassInitAndRepairsContinuationPhi()
    {
        var test = BuildVerifiedInitializedFlagGuardGraph();

        var changed = MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            test.Graph, test.Slow.Instructions[0]);

        Assert.That(changed, Is.True);
        Assert.That(test.Branch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(test.Branch.Operands, Is.EqualTo(new IOperand[] { test.Slow }));
        Assert.That(test.Guard.Successors, Is.EqualTo(new[] { test.Slow }));
        Assert.That(test.Slow.Predecessors, Is.EqualTo(new[] { test.Guard }));
        Assert.That(test.Slow.Successors, Is.EqualTo(new[] { test.Continuation }));
        Assert.That(test.Continuation.Predecessors, Is.EqualTo(new[] { test.Slow }));
        Assert.That(test.Phi.Operands.Count, Is.EqualTo(2));
        Assert.That(test.Phi.Operands[0], Is.SameAs(test.Phi.Destination));
        Assert.That(test.Phi.Operands[1], Is.SameAs(test.SlowValue));
    }

    [Test]
    public void RemovesOnlyDeadR0ClassPointerStagingMoveForVerifiedGenericInit()
    {
        var test = BuildVerifiedInitializedFlagGuardGraph();
        var stagedClass = new LocalVariable(
            "stagedClass", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);
        var nativeArgumentMove = new Instruction(20, OpCode.Move, stagedClass, test.ClassPointer);
        test.Slow.Instructions.Insert(0, nativeArgumentMove);
        var classInitCall = test.Slow.Instructions.Single(instruction =>
            instruction.Operands.FirstOrDefault() is RuntimeHelpersRunClassConstructorReference);

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            test.Graph, classInitCall), Is.True);
        Assert.That(test.Slow.Instructions, Does.Not.Contain(nativeArgumentMove));
        Assert.That(test.Branch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(test.Branch.Operands, Is.EqualTo(new IOperand[] { test.Slow }));
    }

    [Test]
    public void AcceptsNamedR0RegisterWhenNumericRegisterIdIsHashed()
    {
        var test = BuildVerifiedInitializedFlagGuardGraph();
        var r0 = new Register(null, "r0");
        Assert.That(r0.Name, Is.EqualTo("r0"));
        Assert.That(r0.Number, Is.Not.EqualTo(0),
            "The real ARM lifter may create named registers with a hash-based numeric identifier.");

        var stagedClass = new LocalVariable(
            "stagedClass", r0, _appContext.SystemTypes.SystemObjectType);
        var nativeArgumentMove = new Instruction(22, OpCode.Move, stagedClass, test.ClassPointer);
        test.Slow.Instructions.Insert(0, nativeArgumentMove);
        var classInitCall = test.Slow.Instructions.Single(instruction =>
            instruction.Operands.FirstOrDefault() is RuntimeHelpersRunClassConstructorReference);

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            test.Graph, classInitCall), Is.True);
        Assert.That(test.Slow.Instructions, Does.Not.Contain(nativeArgumentMove));
        Assert.That(test.Branch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(test.Branch.Operands, Is.EqualTo(new IOperand[] { test.Slow }));
    }

    [TestCase(false, true)]
    [TestCase(true, false)]
    public void RejectsStagingMoveUnlessItCopiesTheTestedClassIntoDeadR0(
        bool useDifferentSource, bool addLiveUse)
    {
        var test = BuildVerifiedInitializedFlagGuardGraph();
        var stagedClass = new LocalVariable(
            "stagedClass", new Register(0, "r0"), _appContext.SystemTypes.SystemObjectType);
        var source = useDifferentSource
            ? new LocalVariable("differentClass", new Register(5, "r5"), _appContext.SystemTypes.SystemObjectType)
            : test.ClassPointer;
        var nativeArgumentMove = new Instruction(20, OpCode.Move, stagedClass, source);
        test.Slow.Instructions.Insert(0, nativeArgumentMove);
        if (addLiveUse)
        {
            var escaped = Local("escaped");
            test.Continuation.Instructions.Insert(0, new Instruction(21, OpCode.Move, escaped, stagedClass));
        }
        var classInitCall = test.Slow.Instructions.Single(instruction =>
            instruction.Operands.FirstOrDefault() is RuntimeHelpersRunClassConstructorReference);

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            test.Graph, classInitCall), Is.False);
        Assert.That(test.Slow.Instructions, Does.Contain(nativeArgumentMove));
        Assert.That(test.Branch.OpCode, Is.EqualTo(OpCode.ConditionalJump));
    }

    [Test]
    public void RejectsInitializedFlagGuardWithWrongOffsetMaskOrBranchShape()
    {
        foreach (var test in new[]
        {
            BuildVerifiedInitializedFlagGuardGraph(flagOffset: 0xBF),
            BuildVerifiedInitializedFlagGuardGraph(mask: 2),
            BuildVerifiedInitializedFlagGuardGraph(wrongBranchTarget: true)
        })
        {
            Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
                test.Graph, test.Slow.Instructions.First(instruction =>
                    instruction.Operands.FirstOrDefault() is RuntimeHelpersRunClassConstructorReference)),
                Is.False);
        }
    }

    [Test]
    public void RejectsInitializedFlagGuardWithExtraSlowPathOperationOrPredecessor()
    {
        foreach (var test in new[]
        {
            BuildVerifiedInitializedFlagGuardGraph(addSlowSideEffect: true),
            BuildVerifiedInitializedFlagGuardGraph(addExtraSlowPredecessor: true)
        })
        {
            var classInitCall = test.Slow.Instructions.First(instruction =>
                instruction.Operands.FirstOrDefault() is RuntimeHelpersRunClassConstructorReference);
            Assert.That(
                MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(test.Graph, classInitCall),
                Is.False);
        }
    }

    private (
        ISILControlFlowGraph Graph,
        Block Preheader,
        Block EarlierNull,
        Block Guard,
        Block Finished,
        Block Slow,
        Block SlowNull,
        Block Merge,
        Instruction FlagLoad,
        Instruction Phi,
        LocalVariable EarlierValue,
        FieldAnalysisContext Field)
        BuildDominatedStaticFieldCctorGraph(bool useSameSlowField, bool includeClassInitCall = true, bool includeUnexpectedCall = false)
    {
        var assemblies = _appContext.Assemblies;
        var owner = assemblies.SelectMany(assembly => assembly.Types)
            .First(type => !type.IsValueType && type.Fields.Any(field => field.IsStatic));
        var field = owner.Fields.First(candidate => candidate.IsStatic);
        var otherField = assemblies.SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Fields)
            .FirstOrDefault(candidate => candidate.IsStatic && !ReferenceEquals(candidate, field));
        if (!useSameSlowField && otherField == null)
            throw new InvalidOperationException("The test metadata has no second static field.");

        var slowField = useSameSlowField ? new FieldAnalysisContext(field.BackingData, owner) : otherField!;
        var runtimeClass = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var classPointer = new LocalVariable("classPointer", new Register(0, "r0"), runtimeClass);
        var fieldOwner = new LocalVariable("fieldOwner", new Register(5, "r5"), owner);
        var earlierValue = new LocalVariable("earlierCurrentGame", new Register(2, "r2"), field.FieldType);
        var slowValue = new LocalVariable("slowCurrentGame", new Register(2, "r2"), field.FieldType);
        var earlierFieldLoad = new Instruction(1, OpCode.Move, earlierValue,
            new FieldReference(field, fieldOwner, field.Offset));
        var earlierNullTest = new LocalVariable("earlierNullTest", new Register(3, "r3"));
        var earlierCompare = new Instruction(2, OpCode.CheckEqual,
            earlierNullTest, earlierValue, new Immediate(0));

        var preheader = new Block { ID = 10 };
        var earlierNull = new Block { ID = 11 };
        var guard = new Block { ID = 12 };
        var finished = new Block { ID = 13 };
        var slow = new Block { ID = 14 };
        var slowNull = new Block { ID = 15 };
        var merge = new Block { ID = 16 };
        var exit = new Block { ID = 17 };

        var earlierNullBranch = new Instruction(3, OpCode.ConditionalJump, earlierNull, earlierNullTest);
        preheader.Instructions.AddRange([earlierFieldLoad, earlierCompare, earlierNullBranch]);
        earlierNull.Instructions.Add(new Instruction(4, OpCode.Return, new Immediate(0)));

        var hasCctorLoadValue = Local("hasCctorByte");
        var flagLoad = new Instruction(5, OpCode.Move, hasCctorLoadValue,
            new MemoryOperand(classPointer, null, 0xBF)) { MemoryAccessSize = 1 };
        var hasCctorMask = Local("hasCctorMask");
        guard.Instructions.Add(flagLoad);
        guard.Instructions.Add(new Instruction(6, OpCode.And,
            hasCctorMask, hasCctorLoadValue, new Immediate(2)));
        var hasCctorClear = Local("hasCctorClear");
        guard.Instructions.Add(new Instruction(7, OpCode.CheckEqual,
            hasCctorClear, hasCctorMask, new Immediate(0)));
        guard.Instructions.Add(new Instruction(8, OpCode.ConditionalJump, merge, hasCctorClear));

        var cctorFinishedValue = Local("cctorFinished");
        finished.Instructions.Add(new Instruction(9, OpCode.Move, cctorFinishedValue,
            new MemoryOperand(classPointer, null, 0x70)) { MemoryAccessSize = 4 });
        var cctorFinished = Local("cctorFinishedCondition");
        finished.Instructions.Add(new Instruction(10, OpCode.CheckNotEqual,
            cctorFinished, cctorFinishedValue, new Immediate(0)));
        finished.Instructions.Add(new Instruction(11, OpCode.ConditionalJump, merge, cctorFinished));

        if (includeClassInitCall)
            slow.Instructions.Add(new Instruction(12, OpCode.CallVoid,
                new Immediate(0x00775150), classPointer));
        if (includeUnexpectedCall)
            slow.Instructions.Add(new Instruction(12, OpCode.CallVoid,
                new Immediate(0x12345678), classPointer));
        var slowFieldLoad = new Instruction(13, OpCode.Move, slowValue,
            new FieldReference(slowField, fieldOwner, slowField.Offset));
        slow.Instructions.Add(slowFieldLoad);
        var slowNullTest = Local("slowNullTest");
        slow.Instructions.Add(new Instruction(14, OpCode.CheckEqual,
            slowNullTest, slowValue, new Immediate(0)));
        slow.Instructions.Add(new Instruction(15, OpCode.ConditionalJump, slowNull, slowNullTest));

        var nullReferenceType = assemblies.SelectMany(assembly => assembly.Types)
            .First(type => type.FullName == "System.NullReferenceException");
        slowNull.Instructions.Add(new Instruction(16, OpCode.Throw, nullReferenceType));

        var mergedCurrentGame = new LocalVariable("mergedCurrentGame", new Register(4, "r4"), field.FieldType);
        var phi = new Instruction(17, OpCode.Phi,
            mergedCurrentGame, earlierValue, earlierValue, slowValue);
        merge.Instructions.Add(phi);
        // A real memory store keeps the Phi live through DeadCodeEliminator.
        var sink = Local("sinkStorage");
        merge.Instructions.Add(new Instruction(18, OpCode.Move,
            new MemoryOperand(sink, null, 0x30), mergedCurrentGame) { MemoryAccessSize = 4 });
        merge.Instructions.Add(new Instruction(19, OpCode.Return, new Immediate(1)));

        // Explicitly keep predecessor order in lockstep with the Phi inputs:
        // [guard, finished-check, slow] -> [earlier value, earlier value, slow reload].
        preheader.Successors.AddRange([earlierNull, guard]);
        earlierNull.Predecessors.Add(preheader);
        guard.Predecessors.Add(preheader);
        earlierNull.Successors.Add(exit);
        exit.Predecessors.Add(earlierNull);

        guard.Successors.AddRange([merge, finished]);
        merge.Predecessors.Add(guard);
        finished.Predecessors.Add(guard);

        finished.Successors.AddRange([merge, slow]);
        merge.Predecessors.Add(finished);
        slow.Predecessors.Add(finished);

        slow.Successors.AddRange([slowNull, merge]);
        slowNull.Predecessors.Add(slow);
        merge.Predecessors.Add(slow);
        slowNull.Successors.Add(exit);
        exit.Predecessors.Add(slowNull);
        merge.Successors.Add(exit);
        exit.Predecessors.Add(merge);

        var graph = new ISILControlFlowGraph(new System.Collections.Generic.List<Instruction>());
        graph.Blocks.Clear();
        graph.EntryBlock = preheader;
        graph.ExitBlock = exit;
        graph.Blocks.AddRange([preheader, earlierNull, guard, finished, slow, slowNull, merge, exit]);

        return (graph, preheader, earlierNull, guard, finished, slow, slowNull, merge,
            flagLoad, phi, earlierValue, field);
    }

    [Test]
    public void RemovesDuplicateClassInitAndNullCheckOnlyAfterSameStaticFieldNullCheckDominates()
    {
        var test = BuildDominatedStaticFieldCctorGraph(useSameSlowField: true);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Slow));
        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.SlowNull),
            "Only the duplicate slow-path null throw is unreachable after the dominating same-field null check.");
        Assert.That(test.Graph.Blocks, Does.Contain(test.EarlierNull),
            "The original null return before the guard must remain intact.");
        Assert.That(test.Preheader.Instructions[^1].OpCode, Is.EqualTo(OpCode.ConditionalJump));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(test.Guard.Instructions[^1].Operands[0], Is.SameAs(test.Merge));
        Assert.That(test.Guard.Successors, Is.EqualTo(new[] { test.Merge }));
        Assert.That(test.FlagLoad.OpCode, Is.EqualTo(OpCode.Nop));
        Assert.That(test.Merge.Predecessors, Is.EqualTo(new[] { test.Guard }));
        Assert.That(test.Phi.Operands.Count, Is.EqualTo(2));
        Assert.That(test.Phi.Operands[1], Is.SameAs(test.EarlierValue));
    }

    [Test]
    public void RemovesDuplicateClassInitWhenEarlierNullReturnUsesArmV7RegisterRestoreEpilogue()
    {
        var test = BuildDominatedStaticFieldCctorGraph(useSameSlowField: true);
        var returnValue = new LocalVariable(
            "returnValue", new Register(0, "r0"), _appContext.SystemTypes.SystemInt32Type);
        var restoredR4 = new LocalVariable(
            "restoredR4", new Register(4, "r4"), _appContext.SystemTypes.SystemInt32Type);
        var restoredSl = new LocalVariable(
            "restoredSl", new Register(10, "sl"), _appContext.SystemTypes.SystemInt32Type);
        var restoredFp = new LocalVariable(
            "restoredFp", new Register(11, "fp"), _appContext.SystemTypes.SystemInt32Type);
        var savedR4 = new LocalVariable(
            "savedR4", new Register(-16, "stack_-10"), _appContext.SystemTypes.SystemInt32Type);
        var savedSl = new LocalVariable(
            "savedSl", new Register(-12, "stack_-C"), _appContext.SystemTypes.SystemInt32Type);
        var savedFp = new LocalVariable(
            "savedFp", new Register(-8, "stack_-8"), _appContext.SystemTypes.SystemInt32Type);

        test.EarlierNull.Instructions.Clear();
        test.EarlierNull.Instructions.Add(new Instruction(20, OpCode.Move, returnValue, new Immediate(0)));
        test.EarlierNull.Instructions.Add(new Instruction(21, OpCode.Move, restoredR4, savedR4));
        test.EarlierNull.Instructions.Add(new Instruction(22, OpCode.Move, restoredSl, savedSl));
        test.EarlierNull.Instructions.Add(new Instruction(23, OpCode.Move, restoredFp, savedFp));
        test.EarlierNull.Instructions.Add(new Instruction(24, OpCode.Return, returnValue));

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Slow));
        Assert.That(test.Graph.Blocks, Does.Contain(test.EarlierNull),
            "The original ARMv7 false-return path and its register restores must remain intact.");
        Assert.That(test.EarlierNull.Instructions, Has.Count.EqualTo(5));
        Assert.That(test.EarlierNull.Instructions[^1].OpCode, Is.EqualTo(OpCode.Return));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.Jump));
    }

    [Test]
    public void KeepsDuplicateClassInitWhenEarlierNullReturnEpilogueContainsAnUnrelatedCall()
    {
        var test = BuildDominatedStaticFieldCctorGraph(useSameSlowField: true);
        var returnValue = new LocalVariable(
            "returnValue", new Register(0, "r0"), _appContext.SystemTypes.SystemInt32Type);
        test.EarlierNull.Instructions.Clear();
        test.EarlierNull.Instructions.Add(new Instruction(20, OpCode.Move, returnValue, new Immediate(0)));
        test.EarlierNull.Instructions.Add(new Instruction(21, OpCode.CallVoid, new Immediate(0x12345678)));
        test.EarlierNull.Instructions.Add(new Instruction(22, OpCode.Return, returnValue));

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Contain(test.Slow));
        Assert.That(test.FlagLoad.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.ConditionalJump));
    }

    [Test]
    public void RemovesDuplicateClassInitPathWhenHelperWasAlreadyElidedButSameFieldProofRemains()
    {
        var test = BuildDominatedStaticFieldCctorGraph(
            useSameSlowField: true, includeClassInitCall: false);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.Slow));
        Assert.That(test.Graph.Blocks, Does.Not.Contain(test.SlowNull));
        Assert.That(test.Graph.Blocks, Does.Contain(test.EarlierNull),
            "The earlier null-return edge is retained.");
        Assert.That(test.Preheader.Instructions[^1].OpCode, Is.EqualTo(OpCode.ConditionalJump));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(test.Guard.Instructions[^1].Operands[0], Is.SameAs(test.Merge));
        Assert.That(test.Phi.Operands.Count, Is.EqualTo(2));
        Assert.That(test.Phi.Operands[1], Is.SameAs(test.EarlierValue));
    }

    [Test]
    public void DoesNotRemoveAlreadyElidedSlowPathWhenAnUnrelatedCallRemains()
    {
        var test = BuildDominatedStaticFieldCctorGraph(
            useSameSlowField: true, includeClassInitCall: false, includeUnexpectedCall: true);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Contain(test.Slow));
        Assert.That(test.Graph.Blocks, Does.Contain(test.SlowNull));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.ConditionalJump));
        Assert.That(test.FlagLoad.OpCode, Is.EqualTo(OpCode.Move));
    }

    [Test]
    public void KeepsDuplicateClassInitGuardWhenSlowPathReloadsDifferentStaticField()
    {
        var test = BuildDominatedStaticFieldCctorGraph(useSameSlowField: false);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            test.Graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(test.Graph.Blocks, Does.Contain(test.Finished));
        Assert.That(test.Graph.Blocks, Does.Contain(test.Slow));
        Assert.That(test.Graph.Blocks, Does.Contain(test.SlowNull));
        Assert.That(test.Guard.Instructions[^1].OpCode, Is.EqualTo(OpCode.ConditionalJump));
        Assert.That(test.FlagLoad.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(test.Phi.Operands.Count, Is.EqualTo(4));
    }

    [Test]
    public void PreservesTstBeqAndCmpBneInUnity2018ClassInitGuard()
    {
        // Exact ARMv7 sequence from Free Fire 1.62.2 COW.COWGameEntry::RefreshConfigData:
        //   ldrb r1, [r0, #0xBF]
        //   tst  r1, #2
        //   beq  skip
        //   ldr  r1, [r0, #0x70]
        //   cmp  r1, #0
        //   bne  skip
        //   bl   0x775150  ; verified Il2CppClass initializer
        // skip:
        //   nop
        var bytes = Convert.FromHexString(
            "BF10D0E5020011E30300000A701090E5000051E30000001A598BF5EB0000A0E1");
        var method = new InjectedMethodAnalysisContext(
            _appContext.SystemTypes.SystemObjectType,
            "FreeFire1622ClassInitGuard",
            _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);
        method.RawBytes = new MC2IL.Core.BinarySlice(bytes);

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x00A123CC).ToList();

        Assert.That(native, Has.Count.EqualTo(8));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRB));
        Assert.That(native[1].Id, Is.EqualTo(ArmInstructionId.ARM_INS_TST));
        Assert.That(native[2].Id, Is.EqualTo(ArmInstructionId.ARM_INS_B));
        Assert.That(native[2].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_EQ));
        Assert.That(native[3].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDR));
        Assert.That(native[4].Id, Is.EqualTo(ArmInstructionId.ARM_INS_CMP));
        Assert.That(native[5].Id, Is.EqualTo(ArmInstructionId.ARM_INS_B));
        Assert.That(native[5].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_NE));

        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift();

        Assert.That(lifted.Count(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(2),
            "Both BEQ and BNE in the class-init guard must remain conditional.");
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
