using System.Collections.Generic;
using System.Linq;
using System;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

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

    private static ISILControlFlowGraph ArmV7CctorGuard(
        long flagOffset, long finishedOffset, int flagWidth = 1, long flagMask = 2)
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
            new(0, OpCode.Move, flag, new MemoryOperand(klass, null, flagOffset)) { MemoryAccessSize = flagWidth },
            new(0, OpCode.And, masked, flag, Imm(flagMask)),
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
    public void RemovesUnity2018ArmV7HalfwordCctorGuardOnlyWithVerifiedHelperFingerprint()
    {
        var graph = ArmV7CctorGuard(flagOffset: 0xBE, finishedOffset: 0x70,
            flagWidth: 2, flagMask: 0x200);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.False);
        Assert.That(graph.Instructions.Any(i => i is { OpCode: OpCode.Move, Operands: [_, MemoryOperand] }), Is.False);
    }

    [Test]
    public void KeepsUnity2018ArmV7HalfwordCctorGuardWithoutVerifiedHelperFingerprint()
    {
        var graph = ArmV7CctorGuard(flagOffset: 0xBE, finishedOffset: 0x70,
            flagWidth: 2, flagMask: 0x200);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.True);
    }

    [Test]
    public void KeepsUnity2018ArmV7HalfwordCctorGuardWithWrongMask()
    {
        var graph = ArmV7CctorGuard(flagOffset: 0xBE, finishedOffset: 0x70,
            flagWidth: 2, flagMask: 2);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.True);
        Assert.That(graph.Instructions.Any(i => i.IsCall), Is.True);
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

    [Test]
    public void RecognizesOnlyThePinnedFreeFire2018ArmV7ClassInitHelperFingerprint()
    {
        const string encoded =
            "71Ay9gOvkv0Lz1L9H1+//qAfy/odHw/8wh8fFW+/m/2AEIX+Hh9P/BgfHwUeH7/8RO9g6o8Alf4fH078zB8fFYAAhf4eH0785uDgFWMcgPoA72DqRO9g6h8fkP/rXh70gBCF/h4fT/wYHx8FHh+//ETvYOqPAJX+Hx9O/JofHxWAAIX+Hh9O/Obg4BUA72Dqc2+b/UTvYOqAEIj+Hh9P/BgfHwUeH7/8RO9g6o8AmP4fH078Yh8fFYAAiP4eH0785uDgFQDvYOpnf5v9RO9g6htfkvoa3x/0H/+J+hsvifqAkKn+HN82/xFfN/8TX4v+Fx8fBUTvYOqPULn+Hx9L/BgfHxWAUKn+ET87/xxPOv8aP43+6ODgFQDvYOpE72Dq8+Dg9UTvYOoeH7/8G5+C+h8PiPqAMIj+Hh9N/hkfHwVE72DqjzCY/h8fTfwaHx8VgDCI/h4fTf7m4OAVAO9g6kTvYOru4OD1ex2A+kTvYOofH5D/r14e9B8fv/wPH5L6Fx+//qOG4PQfH0/8HB8fFQ8vkv0fD7/8Hz+//Krh4PQeH7/8Hw+F+oAwhf4eH03+GR8fBUTvYOqPMJX+Hx9N/BofHxWAMIX+Hh9N/ubg4BUA72DqRO9g6u7g4PUfH7/8RO9g6h8/ifobL4n6gFCp/hxvOv8dTzv/GG+K/hYfHwVE72DqHw+//o9guf4fH0j8GB8fFYBQqf4dbzv/HE86/xpviP7p4OAVAO9g6kTvYOr04OD1RO9g6g8fgvofH0/8TB8fFRcfv/5Mh+D0Hw+//hcfkv0fP7/8KVAf9Bc/gvoTH5L9RACQ/R3CH/QXH5L9iEYe5Q8PgvoTH4L6m3Mf9B8Pv/wfP7/8u3cf9BMfkv2QRh7lIR8f9W8egPpE72DqHx+Q/wPPVP3vUKL3fV4e9UsegPpE72DqHx+Q/0FeHvRnX5v9lqAf9IAwq/4ebzz/Hz89/xg/jf4XHx8FRO9g6o8wu/4fH038Nx8fFYAwq/4fbz3/Hj88/x0/iP7o4OAVAO9g6kTvYOqAEIX+Hh9P/BgfHwUeD7/8RO9g6o4wlf4fH038HB8fFYAQhf4eH0/85uDgFQDvYOofH0/8RO9g6gwfHwUeX7/8Hh+//B8Pv/x6oB/0gBCF/h4fT/wZHx8FRO9g6osAlf4fH078HB8fFYAQhf4eH0/85uDgFQDvYOofH0/8RO9g6vHg4BUfHx/1RO9g6gPPVP3vkKL34ODg9R9fv/4TH5L9VkYe5R0fH/UfX7/+Fx+S/VpGHuUbH7/+EP+//tY55/UQ/7/+wajk9ccHghzfCIIcS3d6P2tmb3o/dnF2a3Z+c3Zlem0/eXBtPzg6bDg/a3dtemg/fnE/emd8em9rdnBxMR8fH2cJghyPCYIc";
        var bytes = Convert.FromBase64String(encoded);

        Assert.That(bytes, Has.Length.EqualTo(1044));
        Assert.That(MetadataInitGuardRemover.MatchesArmV7ClassInitHelperFingerprint(bytes), Is.True);

        bytes[512] ^= 0x01;
        Assert.That(MetadataInitGuardRemover.MatchesArmV7ClassInitHelperFingerprint(bytes), Is.False);
        Assert.That(MetadataInitGuardRemover.MatchesArmV7ClassInitHelperFingerprint(bytes.AsSpan(1)), Is.False);
    }

    [Test]
    public void RecognizesR0OnlyClassInitCallOnlyForExactHelperAndSameIl2CppClass()
    {
        var klass = Local("klass");
        var result = Local("classInitResult");
        var staticFields = Local("staticFields");
        var cctorFinished = Local("cctorFinished");
        var otherClass = Local("otherClass");
        var definitions = new Dictionary<LocalVariable, Instruction>();

        var actual = new Instruction(0, OpCode.Call,
            Imm(0x00775150), result, klass, staticFields, cctorFinished);
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(
            actual, klass, definitions), Is.True,
            "The verified helper uses r0 only; native r1/r2 scratch values are not helper arguments.");

        var wrongClass = new Instruction(0, OpCode.Call,
            Imm(0x00775150), result, otherClass, staticFields, cctorFinished);
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(
            wrongClass, klass, definitions), Is.False);

        var wrongTarget = new Instruction(0, OpCode.Call,
            Imm(0x00775154), result, klass, staticFields, cctorFinished);
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(
            wrongTarget, klass, definitions), Is.False);

        var voidCall = new Instruction(0, OpCode.CallVoid,
            Imm(0x00775150), klass, staticFields, cctorFinished);
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(
            voidCall, klass, definitions), Is.True);
    }

    [TestCase(true, true)]
    [TestCase(false, false)]
    public void FingerprintedR0OnlyClassInitMayConsumeItsOwnFinishedFlagRead(
        bool helperFingerprintVerified, bool removeGuard)
    {
        var klass = Local("class");
        var flag = Local("hasCctor");
        var masked = Local("masked");
        var flagIsZero = Local("flagIsZero");
        var finished = Local("cctorFinished");
        var isFinished = Local("isFinished");
        var helperResult = Local("classInitResult");
        var staticFields = Local("staticFields");
        var merge = new Instruction(0, OpCode.Nop);

        var flagLoad = new Instruction(0, OpCode.Move, flag,
            new MemoryOperand(klass, null, 0xBF)) { MemoryAccessSize = 1 };
        var finishedLoad = new Instruction(0, OpCode.Move, finished,
            new MemoryOperand(klass, null, 0x70)) { MemoryAccessSize = 4 };
        var helperCall = new Instruction(0, OpCode.Call,
            Imm(0x00775150), helperResult, klass,
            Str("non-argument-r1-scratch"), finished);
        var postGuardStaticFieldRead = new Instruction(0, OpCode.Move, staticFields,
            new MemoryOperand(klass, null, 0x5C)) { MemoryAccessSize = 4 };

        var graph = Build([
            new(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x5000)),
            flagLoad,
            new(0, OpCode.And, masked, flag, Imm(2)),
            new(0, OpCode.CheckEqual, flagIsZero, masked, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, flagIsZero),
            finishedLoad,
            new(0, OpCode.CheckNotEqual, isFinished, finished, Imm(0)),
            new(0, OpCode.ConditionalJump, merge, isFinished),
            helperCall,
            new(0, OpCode.Jump, merge),
            merge,
            postGuardStaticFieldRead,
            new(0, OpCode.Return, staticFields),
        ]);

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: helperFingerprintVerified);

        Assert.That(graph.Instructions.Contains(helperCall), Is.EqualTo(!removeGuard));
        Assert.That(graph.Instructions.Contains(finishedLoad), Is.EqualTo(!removeGuard));
        Assert.That(graph.Instructions.Any(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(!removeGuard));
        Assert.That(flagLoad.OpCode, Is.EqualTo(removeGuard ? OpCode.Nop : OpCode.Move),
            "The proven guard-only has_cctor byte load must become a NOP; unrelated loads are not discarded.");
        Assert.That(graph.Instructions.Contains(postGuardStaticFieldRead), Is.True,
            "The class pointer is still required to access static_fields after the guard.");
    }

    [Test]
    public void FingerprintedArmV7ClassInitMayDiscardOnlyEquivalentStaticFieldsReload()
    {
        var appContext = TestGameLoader.LoadSimple2019Game();
        var ownerType = appContext.AllTypes.First();
        var klass = Local("klass");
        var flag = Local("hasCctor");
        var masked = Local("masked");
        var flagIsZero = Local("flagIsZero");
        var finished = Local("cctorFinished");
        var isFinished = Local("isFinished");
        var helperResult = Local("classInitResult");
        var slowClassMetadata = Local("slowClassMetadata");
        var fastStaticFields = Local("fastStaticFields");
        var slowStaticFields = Local("slowStaticFields");
        var selectedStaticFields = Local("selectedStaticFields");
        var selectedValue = Local("selectedValue");
        var merge = new Instruction(0, OpCode.Nop);

        var fastLoad = new Instruction(0, OpCode.Move, fastStaticFields,
            new MemoryOperand(klass, null, 0x5C)) { MemoryAccessSize = 4 };
        var flagLoad = new Instruction(0, OpCode.Move, flag,
            new MemoryOperand(klass, null, 0xBF)) { MemoryAccessSize = 1 };
        var finishedLoad = new Instruction(0, OpCode.Move, finished,
            new MemoryOperand(klass, null, 0x70)) { MemoryAccessSize = 4 };
        var helperCall = new Instruction(0, OpCode.Call,
            Imm(0x00775150), helperResult, klass, finished);
        var slowClassLoad = new Instruction(0, OpCode.Move, slowClassMetadata, ownerType);
        var slowLoad = new Instruction(0, OpCode.Move, slowStaticFields,
            new MemoryOperand(slowClassMetadata, null, 0x5C)) { MemoryAccessSize = 4 };
        var flagBranch = new Instruction(0, OpCode.ConditionalJump, merge, flagIsZero);
        var finishedBranch = new Instruction(0, OpCode.ConditionalJump, merge, isFinished);

        var graph = Build([
            new(0, OpCode.Move, klass, ownerType),
            fastLoad,
            flagLoad,
            new(0, OpCode.And, masked, flag, Imm(2)),
            new(0, OpCode.CheckEqual, flagIsZero, masked, Imm(0)),
            flagBranch,
            finishedLoad,
            new(0, OpCode.CheckNotEqual, isFinished, finished, Imm(0)),
            finishedBranch,
            helperCall,
            slowClassLoad,
            slowLoad,
            new(0, OpCode.Jump, merge),
            merge,
            new(0, OpCode.Return, selectedValue),
        ]);

        // Production analysis merges a non-terminating call block with its
        // single-predecessor fallthrough block before class-init guard removal.
        graph.MergeCallBlocks();

        var mergeBlock = graph.Blocks.Single(block => block.Instructions.Contains(merge));
        var guardBlock = graph.Blocks.Single(block => block.Instructions.Contains(flagBranch));
        var slowBlock = graph.Blocks.Single(block => block.Instructions.Contains(slowLoad));
        var phi = new Instruction(0, OpCode.Phi, selectedStaticFields);
        phi.AddOperands(mergeBlock.Predecessors.Select(predecessor =>
            (IOperand)(predecessor.Instructions.Contains(slowLoad) ? slowStaticFields : fastStaticFields)));
        mergeBlock.Instructions.Insert(0, phi);
        var selectedLoad = new Instruction(0, OpCode.Move, selectedValue,
            new MemoryOperand(selectedStaticFields, null, 8)) { MemoryAccessSize = 4 };
        mergeBlock.Instructions.Insert(1, selectedLoad);

        var definitions = graph.Instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .ToDictionary(instruction => (LocalVariable)instruction.Destination, instruction => instruction);
        Assert.That(MetadataInitGuardRemover.IsEquivalentStaticFieldReload(
            slowLoad, guardBlock, mergeBlock, new HashSet<Block> { slowBlock }, definitions, klass), Is.True,
            $"The two static_fields reads should resolve to the same class owner. Preds={string.Join(",", mergeBlock.Predecessors.Select(block => block.ID))}; guard={guardBlock.ID}; slow={slowBlock.ID}; phi={string.Join(" | ", phi.Operands)}");
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(
            helperCall, klass, definitions), Is.True,
            "The slow-path call must match the fingerprinted R0-only Class::Init helper and exact class pointer.");

        var finishedCheckBlock = graph.Blocks.Single(block => block.Instructions.Contains(finishedBranch));
        var collectedRegion = new HashSet<Block>();
        var regionDiagnostics = new List<string>();
        var regionCollected = MetadataInitGuardRemover.TryCollectRegion(
            graph, finishedCheckBlock, slowBlock, mergeBlock, false, null, null, out collectedRegion,
            additionalClassInitCall: candidate =>
                MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperCall(candidate, klass, definitions),
            additionalRuntimeMemoryLoad: candidate =>
                MetadataInitGuardRemover.IsEquivalentStaticFieldReload(
                    candidate, guardBlock, mergeBlock, new HashSet<Block> { slowBlock }, definitions, klass),
            diagnostic: regionDiagnostics.Add);
        Assert.That(regionCollected, Is.True,
            $"The initializer slow path should be a removable region. Diagnostics={string.Join(" || ", regionDiagnostics)}; Region blocks={string.Join(",", collectedRegion.Select(block => block.ID))}; successors={string.Join(",", slowBlock.Successors.Select(block => block.ID))}; predecessors={string.Join(",", slowBlock.Predecessors.Select(block => block.ID))}");

        collectedRegion.Add(finishedCheckBlock);
        Assert.That(MetadataInitGuardRemover.HasEscapingValues(graph, collectedRegion, mergeBlock), Is.False,
            $"No locals defined by the class-init guard may escape. Region blocks={string.Join(",", collectedRegion.Select(block => block.ID))}; merge predecessors={string.Join(",", mergeBlock.Predecessors.Select(block => block.ID))}");

        MetadataInitGuardRemover.RemoveArmV7CctorGuards(
            graph, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);

        Assert.That(graph.Instructions.Any(instruction => instruction.OpCode == OpCode.ConditionalJump), Is.False);
        Assert.That(graph.Instructions.Contains(helperCall), Is.False);
        Assert.That(graph.Instructions.Contains(finishedLoad), Is.False);
        Assert.That(graph.Instructions.Contains(slowLoad), Is.False);
        Assert.That(graph.Instructions.Contains(fastLoad), Is.True);
        Assert.That(graph.Instructions.Contains(selectedLoad), Is.True);
        Assert.That(phi.Operands.Count, Is.EqualTo(2),
            "The slow-edge phi input must be removed while the equivalent fast-edge static_fields pointer remains.");
        Assert.That(mergeBlock.Predecessors.Count, Is.EqualTo(1));
    }

    [Test]
    public void RemovesOnlyUnusedArmV7ClassInitByteLoadsFromRuntimeClassPointers()
    {
        var appContext = TestGameLoader.LoadSimple2019Game();
        var representedType = appContext.Assemblies.SelectMany(assembly => assembly.Types).First();
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            representedType, representedType.DeclaringAssembly);

        var runtimeClassLocal = new LocalVariable(
            "runtimeClass", new Register(null, "runtimeClass"), runtimeClass);
        var ordinaryObjectLocal = new LocalVariable(
            "ordinaryObject", new Register(null, "ordinaryObject"), representedType);

        var deadFlag = Local("deadFlag");
        var liveFlag = Local("liveFlag");
        var otherOffsetFlag = Local("otherOffsetFlag");
        var ordinaryObjectFlag = Local("ordinaryObjectFlag");

        var deadLoad = new Instruction(0, OpCode.Move, deadFlag,
            new MemoryOperand(runtimeClassLocal, null, 0xBF)) { MemoryAccessSize = 1 };
        var liveLoad = new Instruction(0, OpCode.Move, liveFlag,
            new MemoryOperand(runtimeClassLocal, null, 0xBF)) { MemoryAccessSize = 1 };
        var otherOffsetLoad = new Instruction(0, OpCode.Move, otherOffsetFlag,
            new MemoryOperand(runtimeClassLocal, null, 0x70)) { MemoryAccessSize = 1 };
        var ordinaryObjectLoad = new Instruction(0, OpCode.Move, ordinaryObjectFlag,
            new MemoryOperand(ordinaryObjectLocal, null, 0xBF)) { MemoryAccessSize = 1 };

        var graph = Build([
            deadLoad,
            liveLoad,
            otherOffsetLoad,
            ordinaryObjectLoad,
            new(0, OpCode.Return, liveFlag),
        ]);

        var discardable = MetadataResolver.FindDeadArmV7ClassInitFlagLoads(graph);

        Assert.That(discardable, Does.Contain(deadLoad));
        Assert.That(discardable, Does.Not.Contain(liveLoad));
        Assert.That(discardable, Does.Not.Contain(otherOffsetLoad));
        Assert.That(discardable, Does.Not.Contain(ordinaryObjectLoad));
    }


    [Test]
    public void RemovesDeadGenericClassInitByteReadAfterVerifiedGuardRewrite()
    {
        var appContext = TestGameLoader.LoadSimple2019Game();
        var representedType = appContext.Assemblies.SelectMany(assembly => assembly.Types).First();
        var klass = Local("klass");
        var flag = Local("hasCctor");
        var masked = Local("masked");
        var predicate = Local("hasCctorSet");
        var nativeR0 = new LocalVariable("nativeR0", new Register(null, "r0"));
        var merge = new Instruction(0, OpCode.Nop);
        var flagLoad = new Instruction(0, OpCode.Move, flag,
            new MemoryOperand(klass, null, 0xBE)) { MemoryAccessSize = 1 };
        var mask = new Instruction(0, OpCode.And, masked, flag, new Immediate(1));
        var compare = new Instruction(0, OpCode.CheckNotEqual, predicate, masked, new Immediate(0));
        var branch = new Instruction(0, OpCode.ConditionalJump, merge, predicate);
        var nativeArgumentMove = new Instruction(0, OpCode.Move, nativeR0, klass);
        var classInitCall = new Instruction(0, OpCode.CallVoid,
            RuntimeHelpersRunClassConstructorReference.Instance, representedType);

        var graph = Build([
            new Instruction(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x5000)),
            flagLoad,
            mask,
            compare,
            branch,
            nativeArgumentMove,
            classInitCall,
            merge,
            new Instruction(0, OpCode.Return),
        ]);

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            graph, classInitCall), Is.True);

        Assert.That(graph.Instructions.Contains(classInitCall), Is.True,
            "The managed RunClassConstructor call must remain reachable.");
        Assert.That(classInitCall.OpCode, Is.EqualTo(OpCode.CallVoid));
        Assert.That(graph.Instructions.Any(instruction =>
            instruction.OpCode != OpCode.Nop
            && instruction.Operands.Any(operand => operand is MemoryOperand
                { Base: LocalVariable, Addend: 0xBE })), Is.False,
            "The proven-dead native Il2CppClass +0xBE flag read must not survive the rewrite.");
        Assert.That(graph.Instructions.Any(instruction =>
            instruction.OpCode == OpCode.And && instruction.Destination is LocalVariable
                { Name: "masked" }), Is.False,
            "The old has_cctor mask computation is dead after both states enter the managed initializer.");
        Assert.That(graph.Instructions.Any(instruction =>
            instruction.OpCode == OpCode.Move && instruction.Destination is LocalVariable
                { Register.Name: "r0" }), Is.False,
            "The native R0 argument staging move must be removed after its original helper is lowered.");
        Assert.That(graph.Instructions.Any(instruction =>
            instruction.OpCode == OpCode.ConditionalJump), Is.False);
    }

    [TestCase(0xBF, 1, 1)]
    [TestCase(0xBE, 1, 2)]
    public void KeepsGenericClassInitGuardWhenFlagLayoutOrMaskDoesNotMatch(
        long flagOffset, int flagWidth, long maskValue)
    {
        var appContext = TestGameLoader.LoadSimple2019Game();
        var representedType = appContext.Assemblies.SelectMany(assembly => assembly.Types).First();
        var klass = Local("klass");
        var flag = Local("hasCctor");
        var masked = Local("masked");
        var predicate = Local("hasCctorSet");
        var nativeR0 = new LocalVariable("nativeR0", new Register(null, "r0"));
        var merge = new Instruction(0, OpCode.Nop);
        var flagLoad = new Instruction(0, OpCode.Move, flag,
            new MemoryOperand(klass, null, flagOffset)) { MemoryAccessSize = flagWidth };
        var classInitCall = new Instruction(0, OpCode.CallVoid,
            RuntimeHelpersRunClassConstructorReference.Instance, representedType);
        var graph = Build([
            new Instruction(0, OpCode.Move, klass, new MemoryOperand(null, null, 0x5000)),
            flagLoad,
            new Instruction(0, OpCode.And, masked, flag, new Immediate(maskValue)),
            new Instruction(0, OpCode.CheckNotEqual, predicate, masked, new Immediate(0)),
            new Instruction(0, OpCode.ConditionalJump, merge, predicate),
            new Instruction(0, OpCode.Move, nativeR0, klass),
            classInitCall,
            merge,
            new Instruction(0, OpCode.Return),
        ]);

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            graph, classInitCall), Is.False);
        Assert.That(graph.Instructions.Contains(flagLoad), Is.True);
        Assert.That(graph.Instructions.Contains(classInitCall), Is.True);
        Assert.That(graph.Instructions.Any(instruction =>
            instruction.OpCode == OpCode.ConditionalJump), Is.True);
    }

}
