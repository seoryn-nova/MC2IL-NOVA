using System.Collections.Generic;
using System.Linq;
using System;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;

namespace MC2IL.Core.Tests.Analysis;

public class GuardRemovalSafetyTests
{
    private static LocalVariable Local(string name) => new(name, new Register(null, name));

    private static ISILControlFlowGraph Build(List<Instruction> instructions)
    {
        for (var i = 0; i < instructions.Count; i++)
            instructions[i].Index = i;
        return new ISILControlFlowGraph(instructions);
    }

    private static ISILControlFlowGraph ArmV7CctorGuard(long flagOffset, long finishedOffset)
    {
        var klass = Local("klass");
        var flag = Local("hasCctor");
        var masked = Local("masked");
        var flagIsZero = Local("flagIsZero");
        var finished = Local("finished");
        var isFinished = Local("isFinished");
        var merge = new Instruction(0, OpCode.Return);
        var instructions = new List<Instruction>
        {
            new(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x5000)),
            new(0, OpCode.Move, flag, new MemoryOperand(klass, null, flagOffset)) { MemoryAccessSize = 1 },
            new(0, OpCode.And, masked, flag, Imm(2)),
            new(0, OpCode.CheckEqual, flagIsZero, masked, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, flagIsZero),
            new(0, OpCode.Move, finished, new MemoryOperand(klass, null, finishedOffset)) { MemoryAccessSize = 4 },
            new(0, OpCode.CheckNotEqual, isFinished, finished, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, isFinished),
            new(0, OpCode.CallVoid, Str("il2cpp_runtime_class_init_export"), klass),
            new(0, OpCode.Jump, merge),
            merge,
        };

        return Build(instructions);
    }

    private static ISILControlFlowGraph ArmV7RawCctorGuards(
        ulong firstTarget, ulong secondTarget = 0, bool secondUsesWrongClass = false,
        bool secondUsesWrongFinishedValue = false, bool includeSecond = true)
    {
        var instructions = new List<Instruction>();

        void AppendGuard(string prefix, ulong target, bool wrongClass = false, bool wrongFinished = false)
        {
            var klass = Local(prefix + "_klass");
            var otherClass = Local(prefix + "_otherClass");
            var flag = Local(prefix + "_flag");
            var masked = Local(prefix + "_masked");
            var flagIsZero = Local(prefix + "_flagIsZero");
            var finished = Local(prefix + "_finished");
            var otherFinished = Local(prefix + "_otherFinished");
            var isFinished = Local(prefix + "_isFinished");
            var result = Local(prefix + "_result");
            var merge = new Instruction(0, OpCode.Nop);

            instructions.Add(new Instruction(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x5000)));
            instructions.Add(new Instruction(0, OpCode.Move, otherClass, new MemoryOperand(null, null, 0x6000)));
            instructions.Add(new Instruction(0, OpCode.Move, otherFinished, Imm(1)));
            instructions.Add(new Instruction(0, OpCode.Move, flag, new MemoryOperand(klass, null, 0xBF)) { MemoryAccessSize = 1 });
            instructions.Add(new Instruction(0, OpCode.And, masked, flag, Imm(2)));
            instructions.Add(new Instruction(0, OpCode.CheckEqual, flagIsZero, masked, Imm(0)));
            instructions.Add(new Instruction(0, OpCode.ConditionalJump, merge, flagIsZero));
            instructions.Add(new Instruction(0, OpCode.Move, finished, new MemoryOperand(klass, null, 0x70)) { MemoryAccessSize = 4 });
            instructions.Add(new Instruction(0, OpCode.CheckNotEqual, isFinished, finished, Imm(0)));
            instructions.Add(new Instruction(0, OpCode.ConditionalJump, merge, isFinished));
            instructions.Add(new Instruction(0, OpCode.Call, new Immediate((long)target), result,
                wrongClass ? otherClass : klass,
                wrongFinished ? otherFinished : finished,
                Imm(0), Imm(0), Imm(0)));
            instructions.Add(merge);
        }

        AppendGuard("first", firstTarget);
        if (includeSecond)
            AppendGuard("second", secondTarget, secondUsesWrongClass, secondUsesWrongFinishedValue);
        instructions.Add(new Instruction(0, OpCode.Return));
        return Build(instructions);
    }

    private static ISILControlFlowGraph ClassGuard(List<Instruction> body, Instruction merge,
        out LocalVariable klass)
    {
        klass = Local("klass");
        var flag = Local("flag");
        var condition = Local("condition");
        var instructions = new List<Instruction>
        {
            new(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x1000)),
            new(0, OpCode.Move, flag, new MemoryOperand(klass, null, 0xE0)),
            new(0, OpCode.CheckEqual, condition, flag, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, condition),
            new(0, OpCode.CallVoid, Str("il2cpp_codegen_runtime_class_init"), klass),
        };
        instructions.AddRange(body);
        instructions.Add(new Instruction(0, OpCode.Jump, merge));
        instructions.Add(merge);
        return Build(instructions);
    }

    [Test]
    public void RemovesUnity2018ArmV7CctorGuardUsingMetadata241Offsets()
    {
        var graph = ArmV7CctorGuard(flagOffset: 0xBF, finishedOffset: 0x70);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.False);
        Assert.That(graph.Instructions.Any(i => i is { OpCode: OpCode.Move, Operands: [_, MemoryOperand] }), Is.False);
    }

    [Test]
    public void DoesNotApplyUnity2018OffsetsToLaterArmV7Layout()
    {
        var graph = ArmV7CctorGuard(flagOffset: 0xBF, finishedOffset: 0x70);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBB, cctorFinishedOffset: 0x74);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.True);
    }

    [Test]
    public void FindsRawArmV7ClassInitTargetOnlyFromMatchingGuardArguments()
    {
        var graph = ArmV7RawCctorGuards(0x775150, 0x775150);
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in graph.Instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        var targets = MetadataInitGuardRemover.FindArmV7ClassInitTargets(
            graph, definitions, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(targets, Does.Contain(0x775150ul));
    }

    [Test]
    public void RemovesRepeatedRawArmV7ClassInitCallsWithMatchingClassAndCctorArguments()
    {
        var graph = ArmV7RawCctorGuards(0x775150, 0x775150);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.False);
    }

    [Test]
    public void RemovesSingleRawArmV7ClassInitCallWhenGuardArgumentsMatchExactly()
    {
        var graph = ArmV7RawCctorGuards(0x775150, includeSecond: false);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.False);
    }

    [Test]
    public void KeepsRepeatedRawArmV7CallWithMismatchedClassArgument()
    {
        var graph = ArmV7RawCctorGuards(0x775150, 0x775150, secondUsesWrongClass: true);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.True);
    }

    [Test]
    public void KeepsRepeatedRawArmV7CallWithMismatchedCctorFinishedArgument()
    {
        var graph = ArmV7RawCctorGuards(0x775150, 0x775150, secondUsesWrongFinishedValue: true);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.True);
    }

    [Test]
    public void RemovesRecognizedClassInitializerAndDeadFlagReads()
    {
        var graph = ClassGuard([], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Any(i => i.OpCode is OpCode.CallVoid or OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.Move), Is.False);
    }

    [Test]
    public void KeepsValueUsedAfterInitializerRegion()
    {
        var value = Local("value");
        var definition = new Instruction(0, OpCode.Move, value, Imm(42));
        var graph = ClassGuard([definition], new Instruction(0, OpCode.Return, value), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(definition), Is.True);
        Assert.That(definition.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
    }

    [Test]
    public void KeepsValueUsedInsideSurvivingArrayOperand()
    {
        var index = Local("index");
        var definition = new Instruction(0, OpCode.Move, index, Imm(42));
        var array = Local("array");
        var graph = ClassGuard([definition],
            new Instruction(0, OpCode.Return, new ArrayAccess(array, index)), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(definition), Is.True);
        Assert.That(definition.OpCode, Is.EqualTo(OpCode.Move));
    }

    [Test]
    public void RemovesOnlyPhiInputFromDiscardedPredecessor()
    {
        var fromRegion = Local("fromRegion");
        var fallback = Local("fallback");
        var selected = Local("selected");
        var definition = new Instruction(0, OpCode.Move, fromRegion, Imm(42));
        var phi = new Instruction(0, OpCode.Phi, selected);
        var graph = ClassGuard([definition], phi, out _);
        var merge = graph.Blocks.Single(block => block.Instructions.Contains(phi));
        phi.AddOperands(merge.Predecessors.Select(predecessor => (IOperand)
            (predecessor.Instructions.Contains(definition) ? fromRegion : fallback)));
        merge.Instructions.Add(new Instruction(100, OpCode.Return, selected));

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(phi.Operands.Count, Is.EqualTo(2));
        Assert.That(phi.Operands[1], Is.SameAs(fallback));
        Assert.That(merge.Predecessors.Count, Is.EqualTo(1));
    }

    [Test]
    public void KeepsUnrelatedGlobalWriteInsideInitializerRegion()
    {
        var store = new Instruction(0, OpCode.Move, new MemoryOperand(null, null, 0x2000), Imm(7));
        var graph = ClassGuard([store], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(store), Is.True);
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
    }

    [Test]
    public void KeepsPotentiallyThrowingDivisionInsideInitializerRegion()
    {
        var divide = new Instruction(0, OpCode.Divide, Local("quotient"), Imm(1), Local("divisor"));
        var graph = ClassGuard([divide], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(divide), Is.True);
        Assert.That(divide.OpCode, Is.EqualTo(OpCode.Divide));
    }

    [Test]
    public void KeepsPotentialNullExceptionFromUnusedArrayLengthInInitializerRegion()
    {
        var read = new Instruction(0, OpCode.Move, Local("length"), new ArrayLength(Local("array")));
        var graph = ClassGuard([read], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(read), Is.True);
        Assert.That(read.OpCode, Is.EqualTo(OpCode.Move));
    }

    [Test]
    public void KeepsUnrelatedDynamicMemoryReadInsideInitializerRegion()
    {
        var read = new Instruction(0, OpCode.Move, Local("unused"), new MemoryOperand(Local("object"), null, 0x10));
        var graph = ClassGuard([read], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(read), Is.True);
        Assert.That(read.OpCode, Is.EqualTo(OpCode.Move));
    }

    [Test]
    public void RemovesProvenMetadataSlotIndirectionInsideInitializerRegion()
    {
        var slot = Local("slot");
        var runtimeClass = Local("runtimeClass");
        var graph = ClassGuard([
            new Instruction(0, OpCode.Move, slot, new MemoryOperand(null, null, 0x5000)),
            new Instruction(0, OpCode.Move, runtimeClass, new MemoryOperand(slot, null, 0)),
            new Instruction(0, OpCode.CallVoid, Str("il2cpp_codegen_runtime_class_init"), runtimeClass),
        ], new Instruction(0, OpCode.Return), out _);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Any(i => i.OpCode is OpCode.Move or OpCode.ConditionalJump), Is.False);
    }

    [TestCase(0x3000, 1, true)]
    [TestCase(0x4000, 1, false)]
    [TestCase(0x3000, 7, false)]
    public void RemovesOnlyMatchingMetadataInitializedFlagStore(long storeAddress, long storedValue, bool remove)
    {
        var flag = Local("flag");
        var condition = Local("condition");
        var merge = new Instruction(0, OpCode.Return);
        var metadataInit = new Instruction(0, OpCode.CallVoid,
            Str("il2cpp_codegen_initialize_runtime_metadata"), Imm(0x5000));
        var store = new Instruction(0, OpCode.Move, new MemoryOperand(null, null, storeAddress), Imm(storedValue));
        var graph = Build([
            new(0, OpCode.Move, flag, new MemoryOperand(null, null, 0x3000)),
            new(0, OpCode.And, condition, flag, Imm(1)),
            new(0, OpCode.ConditionalJump, merge, condition),
            metadataInit,
            store,
            new(0, OpCode.Jump, merge),
            merge,
        ]);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(store), Is.EqualTo(!remove));
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(!remove));
    }

    [TestCase(1, true, true)]
    [TestCase(7, true, false)]
    [TestCase(1, false, false)]
    public void TracesMetadataFlagValueLoadedBeforeGuard(long initializedValue, bool includeInitializer, bool remove)
    {
        var flag = Local("flag");
        var value = Local("value");
        var condition = Local("condition");
        var merge = new Instruction(0, OpCode.Return);
        var store = new Instruction(0, OpCode.Move, new MemoryOperand(null, null, 0x3000), value);
        var initializer = new Instruction(0, OpCode.CallVoid,
            Str("il2cpp_codegen_initialize_runtime_metadata"), Imm(0x5000));
        var ordinaryCall = new Instruction(0, OpCode.CallVoid, Str("ordinary_call"));
        var graph = Build([
            new(0, OpCode.Move, value, Imm(initializedValue)),
            ordinaryCall,
            new(0, OpCode.Move, flag, new MemoryOperand(null, null, 0x3000)),
            new(0, OpCode.CheckNotEqual, condition, flag, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, condition),
            includeInitializer ? initializer : new Instruction(0, OpCode.Nop),
            store,
            new(0, OpCode.Jump, merge),
            merge,
        ]);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(ordinaryCall), Is.True);
        Assert.That(graph.Instructions.Contains(store), Is.EqualTo(!remove));
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(!remove));
    }

    [TestCase(true)]
    [TestCase(false)]
    public void RequiresMetadataFlagValueToDominateStoreAcrossControlFlowJoin(bool dominatesStore)
    {
        var flag = Local("flag");
        var value = Local("value");
        var condition = Local("condition");
        var definition = new Instruction(0, OpCode.Move, value, Imm(1));
        var merge = new Instruction(0, OpCode.Return);
        var flagLoad = new Instruction(0, OpCode.Move, flag, new MemoryOperand(null, null, 0x3000));
        var split = new Instruction(0, OpCode.ConditionalJump, flagLoad, Local("takeFastPath"));
        var store = new Instruction(0, OpCode.Move, new MemoryOperand(null, null, 0x3000), value);
        var ordinaryCall = new Instruction(0, OpCode.CallVoid, Str("ordinary_call"));
        var graph = Build([
            dominatesStore ? definition : split,
            dominatesStore ? split : definition,
            ordinaryCall,
            flagLoad,
            new(0, OpCode.CheckNotEqual, condition, flag, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, condition),
            new(0, OpCode.CallVoid, Str("il2cpp_codegen_initialize_runtime_metadata"), Imm(0x5000)),
            store,
            new(0, OpCode.Jump, merge),
            merge,
        ]);

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(ordinaryCall), Is.True);
        Assert.That(graph.Instructions.Contains(store), Is.EqualTo(!dominatesStore));
        Assert.That(graph.Instructions.Count(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(dominatesStore ? 1 : 2));
    }

    [TestCase(true, true, false, true)]
    [TestCase(true, false, false, false)]
    [TestCase(false, true, false, false)]
    [TestCase(true, true, true, false)]
    public void RemovesMetadataGuardOnlyForMatchingStaticFieldReload(bool verifiedLayout, bool sameOwner,
        bool conflictingMerge, bool remove)
    {
        MC2ILApi.ResetInternalState();
        TestGameLoader.LoadSimple2019Game();
        var types = MC2ILApi.CurrentAppContext!.SystemTypes;
        var flag = Local("flag");
        var fastClass = Local("fastClass");
        var slowClass = Local("slowClass");
        var fastStorage = Local("fastStorage");
        var slowStorage = Local("slowStorage");
        var storage = Local("storage");
        var condition = Local("condition");
        var merge = new Instruction(0, OpCode.Return, storage);
        var branch = new Instruction(0, OpCode.ConditionalJump, merge, condition);
        const long flagAddress = 0x3000;
        var reload = new Instruction(0, OpCode.Move, slowStorage, new MemoryOperand(slowClass, addend: 0xB8))
            { MemoryAccessSize = 8 };
        var graph = Build([
            new(0, OpCode.Move, fastClass, types.SystemObjectType),
            new(0, OpCode.Move, fastStorage, new MemoryOperand(fastClass, addend: 0xB8)) { MemoryAccessSize = 8 },
            new(0, OpCode.Move, flag, new MemoryOperand(null, addend: flagAddress)) { MemoryAccessSize = 1 },
            new(0, OpCode.CheckNotEqual, condition, flag, Imm(0)),
            branch,
            new(0, OpCode.CallVoid, Str("il2cpp_codegen_initialize_runtime_metadata"), Imm(0x5000)),
            new(0, OpCode.Move, new MemoryOperand(null, addend: flagAddress), Imm(1)) { MemoryAccessSize = 1 },
            new(0, OpCode.Move, slowClass, sameOwner ? types.SystemObjectType : types.SystemStringType),
            reload,
            new(0, OpCode.Jump, merge),
            merge,
        ]);
        var join = graph.FindBlockByInstruction(merge)!;
        var phi = new Instruction(-1, OpCode.Phi, storage);
        phi.AddOperands(join.Predecessors.Select(p => p.Instructions.Contains(branch) ? fastStorage : slowStorage));
        join.Instructions.Insert(0, phi);
        if (conflictingMerge)
        {
            var other = new Instruction(-1, OpCode.Phi, Local("otherStorage"));
            other.AddOperands(join.Predecessors.Select(p => p.Instructions.Contains(branch) ? (IOperand)Imm(0) : slowStorage));
            join.Instructions.Insert(1, other);
        }

        MetadataInitGuardRemover.Run(graph, [0xE0], allowStaticFieldReloads: verifiedLayout);

        Assert.That(graph.Instructions.Contains(reload), Is.EqualTo(!remove));
        Assert.That(branch.OpCode, Is.EqualTo(remove ? OpCode.Jump : OpCode.ConditionalJump));
        Assert.That(phi.Operands.Count, Is.EqualTo(remove ? 2 : 3));
    }
    [Test]
    public void RecognizesOnlyThePinnedFreeFire2018ArmV7MetadataInitializerFingerprint()
    {
        const string encoded =
            "D1My9hevkv0Pz1L9fw+A+n8/gPoeD4D4HT+A+N8PjvoeD53/Hz+//J8ervgbD476Fz+S+hs/kvoTP5L6Gz+S/YXg4PQfH7/8+nEe9BfPVP0Pk6L3H1+//h8fv/z/cR70Gx+//hD/v/5/e+f1EP+//mrq5PWPFoEclxaBHA==";
        var bytes = Convert.FromBase64String(encoded);

        Assert.That(bytes, Has.Length.EqualTo(124));
        Assert.That(
            MetadataInitGuardRemover.MatchesArmV7RuntimeMetadataInitializerFingerprint(bytes),
            Is.True);

        bytes[40] ^= 0x01;
        Assert.That(
            MetadataInitGuardRemover.MatchesArmV7RuntimeMetadataInitializerFingerprint(bytes),
            Is.False);
        Assert.That(
            MetadataInitGuardRemover.MatchesArmV7RuntimeMetadataInitializerFingerprint(bytes.AsSpan(1)),
            Is.False);
    }

    [TestCase(true, true)]
    [TestCase(false, false)]
    public void RemovesOnlyFingerprintVerifiedArmV7MetadataInitializerGuard(
        bool helperFingerprintVerified, bool remove)
    {
        const long methodInitFlagAddress = 0x0413711A;
        var flag = Local("metadataInitFlag");
        var condition = Local("metadataInitCondition");
        var result = Local("metadataInitResult");
        var merge = new Instruction(0, OpCode.Return);
        var call = new Instruction(0, OpCode.Call,
            Imm(0x00765E50), result, Imm(0x1FFC));
        var flagLoad = new Instruction(0, OpCode.Move, flag,
            new MemoryOperand(null, null, methodInitFlagAddress)) { MemoryAccessSize = 1 };
        var flagStore = new Instruction(0, OpCode.Move,
            new MemoryOperand(null, null, methodInitFlagAddress), Imm(1)) { MemoryAccessSize = 1 };
        var graph = Build([
            flagLoad,
            new(0, OpCode.CheckNotEqual, condition, flag, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, condition),
            call,
            flagStore,
            new(0, OpCode.Jump, merge),
            merge,
        ]);

        var rewritten = MetadataInitGuardRemover.RewriteArmV7RuntimeMetadataInitializerCalls(
            graph, helperFingerprintVerified);
        Assert.That(rewritten, Is.EqualTo(helperFingerprintVerified ? 1 : 0));
        Assert.That(call.Operands[0] is StringLiteral, Is.EqualTo(helperFingerprintVerified));

        MetadataInitGuardRemover.Run(graph, 0xE0);

        Assert.That(graph.Instructions.Contains(call), Is.EqualTo(!remove));
        Assert.That(flagLoad.OpCode, Is.EqualTo(remove ? OpCode.Nop : OpCode.Move),
            "The proven guard-only native flag read must become a dead-code NOP; unrelated reads stay intact.");
        Assert.That(graph.Instructions.Contains(flagStore), Is.EqualTo(!remove));
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(!remove));
    }

}
