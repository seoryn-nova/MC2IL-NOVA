using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7FieldAddressPhiTests
{
    private ApplicationAnalysisContext _appContext = null!;
    private AssemblyAnalysisContext _assembly = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
        _assembly = new AssemblyAnalysisContext(null, _appContext);
    }

    private (InjectedTypeAnalysisContext Owner, InjectedMethodAnalysisContext Method,
        LocalVariable Receiver, Instruction Load, Block Merge) CreateMethod(
            bool includeSecondField = true, bool mismatchedFieldType = false,
            int secondOffset = 36, string secondFieldName = "m_DropListConfigListCS",
            bool receiverIsThis = true)
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "RoomCreateRuleDataManager", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        owner.InjectFieldContext("m_DropListConfigList", types.SystemStringType,
            FieldAttributes.Public).Offset = 32;
        if (includeSecondField)
            owner.InjectFieldContext(secondFieldName,
                mismatchedFieldType ? types.SystemObjectType : types.SystemStringType,
                FieldAttributes.Public).Offset = secondOffset;

        var method = new InjectedMethodAnalysisContext(owner, "GetDropListConfigList",
            types.SystemStringType, MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);

        var receiver = new LocalVariable("this", new Register(0, "R0"), owner)
        {
            IsThis = receiverIsThis
        };
        var addressA1 = new LocalVariable("fieldAddressA1", new Register(4, "R4", 1));
        var addressA2 = new LocalVariable("fieldAddressA2", new Register(4, "R4", 2));
        var addressB1 = new LocalVariable("fieldAddressB1", new Register(5, "R5", 1));
        var addressB2 = new LocalVariable("fieldAddressB2", new Register(5, "R5", 2));
        var addressA = new LocalVariable("fieldAddressA", new Register(4, "R4", 3));
        var addressB = new LocalVariable("fieldAddressB", new Register(5, "R5", 3));
        var selectedAddress = new LocalVariable("selectedFieldAddress", new Register(4, "R4", 4));
        var result = new LocalVariable("selectedList", new Register(0, "R0", 5), types.SystemStringType);

        var addA1 = new Instruction(0, OpCode.Add, addressA1, receiver, new Immediate(32)) { OperandWidth = 32 };
        var addA2 = new Instruction(1, OpCode.Add, addressA2, receiver, new Immediate(32)) { OperandWidth = 32 };
        var addB1 = new Instruction(2, OpCode.Add, addressB1, receiver, new Immediate(secondOffset)) { OperandWidth = 32 };
        var addB2 = new Instruction(3, OpCode.Add, addressB2, receiver, new Immediate(secondOffset)) { OperandWidth = 32 };
        var phiA = new Instruction(4, OpCode.Phi, addressA, addressA1, addressA2);
        var phiB = new Instruction(5, OpCode.Phi, addressB, addressB1, addressB2);
        var outerPhi = new Instruction(6, OpCode.Phi, selectedAddress, addressA, addressB);
        var load = new Instruction(7, OpCode.Move, result,
            new MemoryOperand(selectedAddress, null, 0, 0))
        {
            MemoryAccessSize = _appContext.Binary.PointerSizeBytes,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var a1Block = new Block { ID = graph.Blocks.Count };
        var a2Block = new Block { ID = graph.Blocks.Count + 1 };
        var b1Block = new Block { ID = graph.Blocks.Count + 2 };
        var b2Block = new Block { ID = graph.Blocks.Count + 3 };
        var aMerge = new Block { ID = graph.Blocks.Count + 4 };
        var bMerge = new Block { ID = graph.Blocks.Count + 5 };
        var merge = new Block { ID = graph.Blocks.Count + 6 };
        graph.Blocks.AddRange([a1Block, a2Block, b1Block, b2Block, aMerge, bMerge, merge]);

        foreach (var predecessor in new[] { a1Block, a2Block, b1Block, b2Block })
        {
            graph.EntryBlock.Successors.Add(predecessor);
            predecessor.Predecessors.Add(graph.EntryBlock);
        }

        a1Block.Successors.Add(aMerge);
        a2Block.Successors.Add(aMerge);
        aMerge.Predecessors.AddRange([a1Block, a2Block]);
        b1Block.Successors.Add(bMerge);
        b2Block.Successors.Add(bMerge);
        bMerge.Predecessors.AddRange([b1Block, b2Block]);
        aMerge.Successors.Add(merge);
        bMerge.Successors.Add(merge);
        merge.Predecessors.AddRange([aMerge, bMerge]);
        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);

        a1Block.Instructions.Add(addA1);
        a2Block.Instructions.Add(addA2);
        b1Block.Instructions.Add(addB1);
        b2Block.Instructions.Add(addB2);
        aMerge.Instructions.Add(phiA);
        bMerge.Instructions.Add(phiB);
        merge.Instructions.Add(outerPhi);
        merge.Instructions.Add(load);

        method.ControlFlowGraph = graph;
        method.Locals.AddRange([
            receiver, addressA1, addressA2, addressB1, addressB2,
            addressA, addressB, selectedAddress, result
        ]);
        return (owner, method, receiver, load, merge);
    }

    [TestCase(52, true)]
    [TestCase(56, false)]
    public void FoldsLoopBackPhiFieldLoadAfterEdgeFailureOnlyWhenGlobalConsensusAgrees(
        int alternateOffset, bool expected)
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            types.SystemObjectType, TypeAttributes.Public | TypeAttributes.Class);
        var arrayField = owner.InjectFieldContext(
            "$locvar2", types.SystemStringType, FieldAttributes.Public);
        arrayField.Offset = 52;

        var method = new InjectedMethodAnalysisContext(
            owner, "MoveNext", types.SystemBooleanType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var receiver = new LocalVariable("this", new Register(0, "r0"), owner)
        {
            IsThis = true
        };
        var firstAddress = new LocalVariable("firstAddress", new Register(1, "r1"));
        var alternateAddress = new LocalVariable("alternateAddress", new Register(2, "r2"));
        var selectedAddress = new LocalVariable("selectedAddress", new Register(3, "r3"));
        var loopStackAlias = new LocalVariable("loopStackAlias", new Register(4, "stack_-2C"));
        var loaded = new LocalVariable("loaded", new Register(5, "r5"), types.SystemStringType);

        var firstAdd = new Instruction(
            0, OpCode.Add, firstAddress, receiver, new Immediate(52))
        {
            OperandWidth = 32
        };
        var alternateAdd = new Instruction(
            1, OpCode.Add, alternateAddress, receiver, new Immediate(alternateOffset))
        {
            OperandWidth = 32
        };
        var selectedPhi = new Instruction(
            -1, OpCode.Phi, selectedAddress, firstAddress, loopStackAlias, alternateAddress);
        var loopCopy = new Instruction(2, OpCode.Move, loopStackAlias, selectedAddress);
        var load = new Instruction(3, OpCode.Move, loaded,
            new MemoryOperand(selectedAddress, null, 0, 0))
        {
            MemoryAccessSize = _appContext.Binary.PointerSizeBytes,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var firstPredecessor = new Block { ID = graph.Blocks.Count };
        var loopPredecessor = new Block { ID = graph.Blocks.Count + 1 };
        var alternatePredecessor = new Block { ID = graph.Blocks.Count + 2 };
        var merge = new Block { ID = graph.Blocks.Count + 3 };
        graph.Blocks.AddRange([
            firstPredecessor, loopPredecessor, alternatePredecessor, merge
        ]);

        graph.EntryBlock.Successors.Add(firstPredecessor);
        firstPredecessor.Predecessors.Add(graph.EntryBlock);
        graph.EntryBlock.Successors.Add(alternatePredecessor);
        alternatePredecessor.Predecessors.Add(graph.EntryBlock);

        foreach (var predecessor in new[] {
            firstPredecessor, loopPredecessor, alternatePredecessor
        })
        {
            predecessor.Successors.Add(merge);
            merge.Predecessors.Add(predecessor);
        }

        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);

        firstPredecessor.Instructions.Add(firstAdd);
        alternatePredecessor.Instructions.Add(alternateAdd);
        merge.Instructions.Add(selectedPhi);
        // Model both loop-latch copies in the merged block. The back-edge value
        // remains present in the Phi, but it is not a definition reaching the
        // loop predecessor under the simplified CFG edge list.
        merge.Instructions.Add(new Instruction(
            4, OpCode.Add, firstAddress, receiver, new Immediate(52))
        {
            OperandWidth = 32
        });
        merge.Instructions.Add(loopCopy);
        merge.Instructions.Add(load);

        method.ControlFlowGraph = graph;
        method.Locals.AddRange([
            receiver, firstAddress, alternateAddress, selectedAddress,
            loopStackAlias, loaded
        ]);

        var instructions = graph.Instructions;
        var definitions = instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .GroupBy(instruction => (LocalVariable)instruction.Destination!)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var locations = new Dictionary<Instruction, (Block Block, int Index)>();
        foreach (var block in graph.Blocks)
            for (var index = 0; index < block.Instructions.Count; index++)
                locations[block.Instructions[index]] = (block, index);

        var changed = MetadataResolver.ResolveArmV7IteratorPhiFieldLoads(
            method, instructions, definitions, locations);

        Assert.That(changed, Is.EqualTo(expected));
        if (expected)
        {
            Assert.That(load.Operands[1], Is.TypeOf<LocalVariable>());
            var resolvedValue = (LocalVariable)load.Operands[1];
            var valuePhi = merge.Instructions.Single(instruction =>
                instruction is { OpCode: OpCode.Phi, Operands: [LocalVariable destination, ..] }
                && ReferenceEquals(destination, resolvedValue));

            Assert.That(valuePhi.Operands.Count, Is.EqualTo(merge.Predecessors.Count + 1));
            Assert.That(valuePhi.Operands.Skip(1).All(operand => operand is FieldReference), Is.True);
            Assert.That(
                valuePhi.Operands.Skip(1).Cast<FieldReference>().Select(field => field.Field.Name),
                Is.All.EqualTo("$locvar2"));
            Assert.That(load.MemoryAccessSize, Is.Null);
            Assert.That(load.OperandWidth, Is.Null);
        }
        else
        {
            Assert.That(load.Operands[1], Is.TypeOf<MemoryOperand>());
            Assert.That(load.MemoryAccessSize, Is.Not.Null);
        }
    }

    [TestCase(52, true)]
    [TestCase(56, false)]
    public void ResolvesStaleAddressPhiThroughMoveOnlyLoopAliasesWhenRedefinitionsAgree(
        int secondDefinitionOffset, bool expected)
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            types.SystemObjectType, TypeAttributes.Public | TypeAttributes.Class);
        var receiver = new LocalVariable("this", new Register(0, "r0"), owner)
        {
            IsThis = true
        };
        var repeatedAddress = new LocalVariable("repeatedAddress", new Register(1, "r1"));
        var selectedAddress = new LocalVariable("selectedAddress", new Register(2, "r2"));
        var loopStackAlias = new LocalVariable("loopStackAlias", new Register(3, "stack_-2C"));

        var firstDefinition = new Instruction(
            0, OpCode.Add, repeatedAddress, receiver, new Immediate(52))
        {
            OperandWidth = 32
        };
        var secondDefinition = new Instruction(
            1, OpCode.Add, repeatedAddress, receiver, new Immediate(secondDefinitionOffset))
        {
            OperandWidth = 32
        };
        var stalePhi = new Instruction(
            -1, OpCode.Phi, selectedAddress, repeatedAddress, loopStackAlias);
        var loopCopy = new Instruction(
            2, OpCode.Move, loopStackAlias, selectedAddress);

        // This models a stale ARMv7 Phi whose loop-back input was copied through
        // an outgoing stack slot. Equivalent repeated Add definitions are safe;
        // conflicting address arithmetic must remain unresolved.
        var definitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [repeatedAddress] = [firstDefinition, secondDefinition],
            [selectedAddress] = [stalePhi],
            [loopStackAlias] = [loopCopy]
        };

        var resolved = MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
            selectedAddress, definitions, owner, out var resolvedReceiver, out var offset);

        Assert.That(resolved, Is.EqualTo(expected));
        if (expected)
        {
            Assert.That(resolvedReceiver, Is.SameAs(receiver));
            Assert.That(offset, Is.EqualTo(52));
        }
        else
        {
            Assert.That(resolvedReceiver, Is.Null);
        }
    }

    [TestCase(52, true)]
    [TestCase(56, false)]
    public void ResolvesStaleLoopBackPhiInputByWholeDefinitionConsensusOnlyWhenOffsetsAgree(
        int alternateOffset, bool expected)
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            types.SystemObjectType, TypeAttributes.Public | TypeAttributes.Class);
        var receiver = new LocalVariable("this", new Register(0, "r0"), owner)
        {
            IsThis = true
        };
        var firstAddress = new LocalVariable("firstAddress", new Register(1, "r1"));
        var alternateAddress = new LocalVariable("alternateAddress", new Register(2, "r2"));
        var selectedAddress = new LocalVariable("selectedAddress", new Register(3, "r3"));
        var loopStackAlias = new LocalVariable("loopStackAlias", new Register(4, "stack_-2C"));

        var firstAdd = new Instruction(
            0, OpCode.Add, firstAddress, receiver, new Immediate(52))
        {
            OperandWidth = 32
        };
        var alternateAdd = new Instruction(
            1, OpCode.Add, alternateAddress, receiver, new Immediate(alternateOffset))
        {
            OperandWidth = 32
        };
        var selectedPhi = new Instruction(
            -1, OpCode.Phi, selectedAddress, firstAddress, loopStackAlias, alternateAddress);
        var loopCopy = new Instruction(2, OpCode.Move, loopStackAlias, selectedAddress);

        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var firstPredecessor = new Block { ID = graph.Blocks.Count };
        var loopPredecessor = new Block { ID = graph.Blocks.Count + 1 };
        var alternatePredecessor = new Block { ID = graph.Blocks.Count + 2 };
        var merge = new Block { ID = graph.Blocks.Count + 3 };
        graph.Blocks.AddRange([
            firstPredecessor, loopPredecessor, alternatePredecessor, merge
        ]);

        graph.EntryBlock.Successors.Add(firstPredecessor);
        firstPredecessor.Predecessors.Add(graph.EntryBlock);
        graph.EntryBlock.Successors.Add(alternatePredecessor);
        alternatePredecessor.Predecessors.Add(graph.EntryBlock);

        foreach (var predecessor in new[] {
            firstPredecessor, loopPredecessor, alternatePredecessor
        })
        {
            predecessor.Successors.Add(merge);
            merge.Predecessors.Add(predecessor);
        }

        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);

        firstPredecessor.Instructions.Add(firstAdd);
        alternatePredecessor.Instructions.Add(alternateAdd);
        merge.Instructions.Add(selectedPhi);
        merge.Instructions.Add(loopCopy);

        var method = new InjectedMethodAnalysisContext(
            owner, "MoveNext", types.SystemBooleanType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty)
        {
            ControlFlowGraph = graph
        };
        method.Locals.AddRange([
            receiver, firstAddress, alternateAddress, selectedAddress, loopStackAlias
        ]);

        var instructions = graph.Instructions;
        var definitions = instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .GroupBy(instruction => (LocalVariable)instruction.Destination!)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var locations = new Dictionary<Instruction, (Block Block, int Index)>();
        foreach (var block in graph.Blocks)
            for (var index = 0; index < block.Instructions.Count; index++)
                locations[block.Instructions[index]] = (block, index);

        // The loop predecessor has no surviving reaching definition for the
        // stack alias, so per-edge analysis must reject it. Whole-definition
        // consensus may recover it only when both concrete field addresses agree.
        var resolved = MetadataResolver.TryResolveArmV7IteratorPhiInputAddress(
            loopStackAlias, loopPredecessor, loopPredecessor.Instructions.Count,
            locations, definitions, owner, out var resolvedReceiver, out var offset);

        Assert.That(resolved, Is.EqualTo(expected));
        if (expected)
        {
            Assert.That(resolvedReceiver, Is.SameAs(receiver));
            Assert.That(offset, Is.EqualTo(52));
        }
        else
        {
            Assert.That(resolvedReceiver, Is.Null);
        }
    }


    [Test]
    public void ResolvesIteratorPhiOfDifferentSameTypedFieldAddressesToManagedValuePhi()
    {
        MC2ILApi.ResetInternalState();
        var app = TestGameLoader.LoadSimple2019Game();
        // CI runs on x64. The native address arithmetic below is still explicitly
        // 32-bit (OperandWidth = 32), while metadata-backed field storage uses the
        // current test host's pointer width.
        var pointerSize = app.Binary.PointerSizeBytes;

        var types = app.SystemTypes;
        var assembly = new AssemblyAnalysisContext(null, app);
        var owner = new InjectedTypeAnalysisContext(
            assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            types.SystemObjectType, TypeAttributes.Public | TypeAttributes.Class);
        var firstField = owner.InjectFieldContext(
            "$locvar0", types.SystemStringType, FieldAttributes.Public);
        firstField.Offset = 32;
        var secondField = owner.InjectFieldContext(
            "$locvar2", types.SystemStringType, FieldAttributes.Public);
        secondField.Offset = 52;

        var method = new InjectedMethodAnalysisContext(
            owner, "MoveNext", types.SystemBooleanType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var receiver = new LocalVariable("this", new Register(0, "r0"), owner) { IsThis = true };
        var addressA = new LocalVariable("addressA", new Register(1, "r1"));
        var addressB = new LocalVariable("addressB", new Register(2, "r2"));
        var selectedAddress = new LocalVariable("selectedAddress", new Register(3, "r3"));
        var loaded = new LocalVariable("loaded", new Register(4, "r4"), types.SystemStringType);

        var addA = new Instruction(0, OpCode.Add, addressA, receiver, new Immediate(32))
            { OperandWidth = 32 };
        var addB = new Instruction(1, OpCode.Add, addressB, receiver, new Immediate(52))
            { OperandWidth = 32 };
        var addressPhi = new Instruction(-1, OpCode.Phi, selectedAddress, addressA, addressB);
        var load = new Instruction(2, OpCode.Move, loaded,
            new MemoryOperand(selectedAddress, null, 0, 0))
        {
            MemoryAccessSize = pointerSize,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var firstPredecessor = new Block { ID = graph.Blocks.Count };
        var secondPredecessor = new Block { ID = graph.Blocks.Count + 1 };
        var merge = new Block { ID = graph.Blocks.Count + 2 };
        graph.Blocks.AddRange([firstPredecessor, secondPredecessor, merge]);

        graph.EntryBlock.Successors.AddRange([firstPredecessor, secondPredecessor]);
        firstPredecessor.Predecessors.Add(graph.EntryBlock);
        secondPredecessor.Predecessors.Add(graph.EntryBlock);
        firstPredecessor.Successors.Add(merge);
        secondPredecessor.Successors.Add(merge);
        merge.Predecessors.AddRange([firstPredecessor, secondPredecessor]);
        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);

        firstPredecessor.Instructions.Add(addA);
        secondPredecessor.Instructions.Add(addB);
        merge.Instructions.Add(addressPhi);
        merge.Instructions.Add(load);

        method.ControlFlowGraph = graph;
        method.Locals.AddRange([receiver, addressA, addressB, selectedAddress, loaded]);

        var instructions = graph.Instructions;
        var definitions = instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .GroupBy(instruction => (LocalVariable)instruction.Destination!)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var locations = new Dictionary<Instruction, (Block Block, int Index)>();
        foreach (var block in graph.Blocks)
            for (var index = 0; index < block.Instructions.Count; index++)
                locations[block.Instructions[index]] = (block, index);

        var changed = MetadataResolver.ResolveArmV7IteratorPhiFieldLoads(
            method, instructions, definitions, locations);

        Assert.That(changed, Is.True);
        Assert.That(load.Operands.Count, Is.EqualTo(2));
        Assert.That(load.Operands[0], Is.SameAs(loaded));
        Assert.That(load.Operands[1], Is.SameAs(method.Locals.Last()));
        Assert.That(load.MemoryAccessSize, Is.Null);
        Assert.That(load.OperandWidth, Is.Null);

        var valuePhi = merge.Instructions.Single(instruction =>
            instruction.OpCode == OpCode.Phi
            && !ReferenceEquals(instruction, addressPhi)
            && instruction.Destination is LocalVariable destination
            && ReferenceEquals(destination, load.Operands[1]));
        Assert.That(valuePhi.Operands.Count, Is.EqualTo(3));
        Assert.That(valuePhi.Operands[1], Is.TypeOf<FieldReference>());
        Assert.That(valuePhi.Operands[2], Is.TypeOf<FieldReference>());
        Assert.That(((FieldReference)valuePhi.Operands[1]).Field.Name, Is.EqualTo("$locvar0"));
        Assert.That(((FieldReference)valuePhi.Operands[2]).Field.Name, Is.EqualTo("$locvar2"));
    }

    [Test]
    public void ResolvesPhiOfThisPlusTwoVerifiedDropListFieldOffsetsToFieldValuePhi()
    {
        var (_, method, receiver, load, merge) = CreateMethod();

        var changed = MetadataResolver.ResolveArmV7PhiFieldAddressLoads(
            method, method.ControlFlowGraph!.Instructions);

        Assert.That(changed, Is.True);
        Assert.That(load.Operands[1], Is.TypeOf<LocalVariable>());
        Assert.That(load.Operands[1], Is.SameAs(method.Locals.Last()));
        Assert.That(load.MemoryAccessSize, Is.Null);
        Assert.That(load.OperandWidth, Is.Null);

        var selectedValue = (LocalVariable)load.Operands[1];
        var valuePhi = merge.Instructions.Single(i =>
            i.OpCode == OpCode.Phi && ReferenceEquals(i.Destination, selectedValue));

        Assert.That(valuePhi.Operands.Count, Is.EqualTo(3));
        Assert.That(valuePhi.Operands[1], Is.TypeOf<FieldReference>());
        Assert.That(valuePhi.Operands[2], Is.TypeOf<FieldReference>());

        var first = (FieldReference)valuePhi.Operands[1];
        var second = (FieldReference)valuePhi.Operands[2];
        Assert.That(first.Field.Name, Is.EqualTo("m_DropListConfigList"));
        Assert.That(second.Field.Name, Is.EqualTo("m_DropListConfigListCS"));
        Assert.That(first.Local, Is.SameAs(receiver));
        Assert.That(second.Local, Is.SameAs(receiver));
        Assert.That(first.Field.FieldType.FullName, Is.EqualTo("System.String"));
        Assert.That(second.Field.FieldType.FullName, Is.EqualTo("System.String"));
    }

    [TestCase(false, false, 36)]
    [TestCase(true, true, 36)]
    [TestCase(true, false, 32)]
    [TestCase(true, false, 40, "m_RoundNumConfigList")]
    [TestCase(true, false, 36, "m_DropListConfigListCS", false)]
    public void KeepsUnverifiedOrIncompatibleFieldAddressPhisAsRawMemory(
        bool includeSecondField, bool mismatchedFieldType, int secondOffset,
        string secondFieldName = "m_DropListConfigListCS", bool receiverIsThis = true)
    {
        var (_, method, _, load, _) = CreateMethod(
            includeSecondField, mismatchedFieldType, secondOffset, secondFieldName, receiverIsThis);

        var changed = MetadataResolver.ResolveArmV7PhiFieldAddressLoads(
            method, method.ControlFlowGraph!.Instructions);

        Assert.That(changed, Is.False);
        Assert.That(load.Operands[1], Is.TypeOf<MemoryOperand>());
        Assert.That(load.MemoryAccessSize, Is.EqualTo(_appContext.Binary.PointerSizeBytes));
        Assert.That(load.OperandWidth, Is.EqualTo(32));
    }
    [Test]
    public void ResolvesExactThisRelativeFieldWhenStorageWidthMatches()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIEasyList", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var field = owner.InjectFieldContext(
            "m_ItemRenderers", types.SystemStringType, FieldAttributes.Public);
        field.Offset = 84;

        var resolved = MetadataResolver.TryResolveArmV7ThisRelativeField(
            owner, baseOffset: 80, memoryAddend: 4, accessSize: 4, pointerSize: 4,
            out var actualField, out var actualOffset);

        Assert.That(resolved, Is.True);
        Assert.That(actualField, Is.SameAs(field));
        Assert.That(actualOffset, Is.EqualTo(84));
    }

    [Test]
    public void RejectsThisRelativeFieldWhenNativeAccessWidthDoesNotMatch()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIEasyList", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var field = owner.InjectFieldContext(
            "m_ItemRenderers", types.SystemStringType, FieldAttributes.Public);
        field.Offset = 84;

        Assert.That(
            MetadataResolver.TryResolveArmV7ThisRelativeField(
                owner, 80, 4, accessSize: 8, pointerSize: 4, out _, out _),
            Is.False);
    }

    [Test]
    public void RejectsAmbiguousThisRelativeFieldOffsets()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIEasyList", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        owner.InjectFieldContext("m_First", types.SystemStringType, FieldAttributes.Public).Offset = 84;
        owner.InjectFieldContext("m_Second", types.SystemStringType, FieldAttributes.Public).Offset = 84;

        Assert.That(
            MetadataResolver.TryResolveArmV7ThisRelativeField(
                owner, 0, 84, accessSize: 4, pointerSize: 4, out _, out _),
            Is.False);
    }

    [Test]
    public void ResolvesThisRelativeFieldAtTheActualMemoryUse()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIEasyList", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var field = owner.InjectFieldContext(
            "m_ItemRenderers", types.SystemStringType, FieldAttributes.Public);
        field.Offset = 84;
        var method = new InjectedMethodAnalysisContext(
            owner, "PrepareChildControllers", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);

        var receiver = new LocalVariable("this", new Register(0, "r0"), owner) { IsThis = true };
        var address = new LocalVariable("fieldAddress", new Register(4, "r4"));
        var loaded = new LocalVariable("loaded", new Register(1, "r1"), types.SystemStringType);
        var add = new Instruction(0, OpCode.Add, address, receiver, new Immediate(80))
            { OperandWidth = 32 };
        var load = new Instruction(1, OpCode.Move, loaded,
            new MemoryOperand(address, null, 4, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction> { add, load });
        var block = new Block { ID = graph.Blocks.Count };
        graph.Blocks.Add(block);
        graph.EntryBlock.Successors.Add(block);
        block.Predecessors.Add(graph.EntryBlock);
        block.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(block);
        block.Instructions.Add(add);
        block.Instructions.Add(load);
        method.ControlFlowGraph = graph;
        method.Locals.AddRange([receiver, address, loaded]);

        var resolvedAddress = MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
            address,
            new Dictionary<LocalVariable, Instruction[]> { [address] = [add] },
            owner,
            out var addressReceiver,
            out var baseOffset);
        Assert.That(resolvedAddress, Is.True);
        Assert.That(addressReceiver, Is.SameAs(receiver));
        Assert.That(baseOffset, Is.EqualTo(80));

        var resolvedDirectField = MetadataResolver.TryResolveArmV7ThisRelativeField(
            owner, 80, 4, 4, 4, out var directField, out var directOffset);
        Assert.That(resolvedDirectField, Is.True);
        Assert.That(directField, Is.SameAs(field));
        Assert.That(directOffset, Is.EqualTo(84));

        var resolved = MetadataResolver.TryResolveArmV7ThisRelativeFieldAtUse(
            method, load, address, (MemoryOperand)load.Operands[1],
            out var actualReceiver, out var actualField, out var actualOffset);

        Assert.That(resolved, Is.True);
        Assert.That(actualReceiver, Is.SameAs(receiver));
        Assert.That(actualField, Is.SameAs(field));
        Assert.That(actualOffset, Is.EqualTo(84));
    }

    [Test]
    public void ResolvesFieldsFromNonThisManagedReferenceReceivers()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "GCommon", "UIWrapContentExtend", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var scrollField = owner.InjectFieldContext(
            "mScroll", owner, FieldAttributes.Public);
        scrollField.Offset = 12;
        var customField = owner.InjectFieldContext(
            "mCustomField", types.SystemStringType, FieldAttributes.Public);
        customField.Offset = 84;

        var method = new InjectedMethodAnalysisContext(
            owner, "GetRealIndex", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var thisReceiver = new LocalVariable("this", new Register(0, "r0"), owner)
            { IsThis = true };
        var objectReceiver = new LocalVariable("scrollView", new Register(1, "r1"), owner);
        var fieldAddress = new LocalVariable("fieldAddress", new Register(4, "r4"));
        var loadedComputed = new LocalVariable("loadedComputed", new Register(2, "r2"), types.SystemStringType);
        var loadedDirect = new LocalVariable("loadedDirect", new Register(3, "r3"), types.SystemStringType);

        var loadReceiver = new Instruction(0, OpCode.Move, objectReceiver,
            new MemoryOperand(thisReceiver, null, 12, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };
        var add = new Instruction(1, OpCode.Add, fieldAddress, objectReceiver, new Immediate(80))
            { OperandWidth = 32 };
        var computedLoad = new Instruction(2, OpCode.Move, loadedComputed,
            new MemoryOperand(fieldAddress, null, 4, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };
        var directLoad = new Instruction(3, OpCode.Move, loadedDirect,
            new MemoryOperand(objectReceiver, null, 84, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var instructions = new List<Instruction> { loadReceiver, add, computedLoad, directLoad };
        var graph = new ISILControlFlowGraph(instructions);
        var block = new Block { ID = graph.Blocks.Count };
        graph.Blocks.Add(block);
        graph.EntryBlock.Successors.Add(block);
        block.Predecessors.Add(graph.EntryBlock);
        block.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(block);
        block.Instructions.AddRange(instructions);
        method.ControlFlowGraph = graph;
        method.Locals.AddRange([thisReceiver, objectReceiver, fieldAddress, loadedComputed, loadedDirect]);

        var resolvedAddress = MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
            fieldAddress,
            new Dictionary<LocalVariable, Instruction[]>
            {
                [objectReceiver] = [loadReceiver],
                [fieldAddress] = [add]
            },
            owner,
            out var addressReceiver,
            out var baseOffset);
        Assert.That(resolvedAddress, Is.True);
        Assert.That(addressReceiver, Is.SameAs(objectReceiver));
        Assert.That(baseOffset, Is.EqualTo(80));

        var computedResolved = MetadataResolver.TryResolveArmV7ThisRelativeFieldAtUse(
            method, computedLoad, fieldAddress, (MemoryOperand)computedLoad.Operands[1],
            out var computedReceiver, out var computedField, out var computedOffset);
        Assert.That(computedResolved, Is.True);
        Assert.That(computedReceiver, Is.SameAs(objectReceiver));
        Assert.That(computedField, Is.SameAs(customField));
        Assert.That(computedOffset, Is.EqualTo(84));

        var directResolved = MetadataResolver.TryResolveArmV7ThisRelativeFieldAtUse(
            method, directLoad, objectReceiver, (MemoryOperand)directLoad.Operands[1],
            out var directReceiver, out var directField, out var directOffset);
        Assert.That(directResolved, Is.True);
        Assert.That(directReceiver, Is.SameAs(objectReceiver));
        Assert.That(directField, Is.SameAs(customField));
        Assert.That(directOffset, Is.EqualTo(84));
    }

    [Test]
    public void KeepsAmbiguousPhiAddressesUnresolvedAtMemoryUse()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIEasyList", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var firstField = owner.InjectFieldContext(
            "m_First", types.SystemStringType, FieldAttributes.Public);
        firstField.Offset = 84;
        var secondField = owner.InjectFieldContext(
            "m_Second", types.SystemStringType, FieldAttributes.Public);
        secondField.Offset = 88;
        var method = new InjectedMethodAnalysisContext(
            owner, "PrepareChildControllers", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);

        var receiver = new LocalVariable("this", new Register(0, "r0"), owner) { IsThis = true };
        var firstAddress = new LocalVariable("firstAddress", new Register(4, "r4"));
        var secondAddress = new LocalVariable("secondAddress", new Register(5, "r5"));
        var mergedAddress = new LocalVariable("mergedAddress", new Register(6, "r6"));
        var loaded = new LocalVariable("loaded", new Register(1, "r1"), types.SystemStringType);
        var firstAdd = new Instruction(0, OpCode.Add, firstAddress, receiver, new Immediate(84))
            { OperandWidth = 32 };
        var secondAdd = new Instruction(1, OpCode.Add, secondAddress, receiver, new Immediate(88))
            { OperandWidth = 32 };
        var phi = new Instruction(2, OpCode.Phi, mergedAddress, firstAddress, secondAddress);
        var load = new Instruction(3, OpCode.Move, loaded,
            new MemoryOperand(mergedAddress, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction> { firstAdd, secondAdd, phi, load });
        var firstBlock = new Block { ID = graph.Blocks.Count };
        var secondBlock = new Block { ID = graph.Blocks.Count + 1 };
        var merge = new Block { ID = graph.Blocks.Count + 2 };
        graph.Blocks.AddRange([firstBlock, secondBlock, merge]);
        graph.EntryBlock.Successors.AddRange([firstBlock, secondBlock]);
        firstBlock.Predecessors.Add(graph.EntryBlock);
        secondBlock.Predecessors.Add(graph.EntryBlock);
        firstBlock.Successors.Add(merge);
        secondBlock.Successors.Add(merge);
        merge.Predecessors.AddRange([firstBlock, secondBlock]);
        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);
        firstBlock.Instructions.Add(firstAdd);
        secondBlock.Instructions.Add(secondAdd);
        merge.Instructions.Add(phi);
        merge.Instructions.Add(load);
        method.ControlFlowGraph = graph;
        method.Locals.AddRange([receiver, firstAddress, secondAddress, mergedAddress, loaded]);

        var resolved = MetadataResolver.TryResolveArmV7ThisRelativeFieldAtUse(
            method, load, mergedAddress, (MemoryOperand)load.Operands[1],
            out _, out _, out _);

        Assert.That(resolved, Is.False);
    }

    [Test]
    public void ResolvesIl2CppClassHeaderForAManagedThisAliasAsVirtualDispatchOnly()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIPopupWindowController", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var method = new InjectedMethodAnalysisContext(
            owner, "AddTweenByConfig", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var receiver = new LocalVariable("this", new Register(0, "r0"), owner) { IsThis = true };
        var alias = new LocalVariable("receiverAlias", new Register(4, "r4"), types.SystemObjectType);
        var klass = new LocalVariable("klass", new Register(1, "r1"));
        var copy = new Instruction(0, OpCode.Move, alias, receiver);
        var read = new Instruction(1, OpCode.Move, klass,
            new MemoryOperand(alias, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };
        var graph = new ISILControlFlowGraph(new List<Instruction> { copy, read });
        var block = new Block { ID = graph.Blocks.Count };
        graph.Blocks.Add(block);
        graph.EntryBlock.Successors.Add(block);
        block.Predecessors.Add(graph.EntryBlock);
        block.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(block);
        block.Instructions.Add(copy);
        block.Instructions.Add(read);
        method.ControlFlowGraph = graph;
        method.Locals.AddRange([receiver, alias, klass]);

        var resolved = MetadataResolver.TryCreateArmV7ManagedObjectHeaderClassType(
            method, read, alias, 4, out var classPointerType);

        Assert.That(resolved, Is.True);
        Assert.That(classPointerType.IsVirtualDispatchOnly, Is.True);
        Assert.That(classPointerType.RepresentedType, Is.SameAs(owner));
    }

    [Test]
    public void ResolvesIl2CppClassHeaderForAnyTypedManagedReference()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIPopupWindowController", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var method = new InjectedMethodAnalysisContext(
            owner, "AddTweenByConfig", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var managedReference = new LocalVariable("observer", new Register(2, "r2"), types.SystemObjectType);
        var klass = new LocalVariable("klass", new Register(1, "r1"));
        var read = new Instruction(0, OpCode.Move, klass,
            new MemoryOperand(managedReference, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var resolved = MetadataResolver.TryCreateArmV7ManagedObjectHeaderClassType(
            method, read, managedReference, 4, out var classPointerType);

        Assert.That(resolved, Is.True);
        Assert.That(classPointerType.IsVirtualDispatchOnly, Is.True);
        Assert.That(classPointerType.RepresentedType, Is.SameAs(types.SystemObjectType));
    }

    [Test]
    public void RejectsObjectHeaderReadsWithWrongAccessSizeOrNonzeroOffset()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIPopupWindowController", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var method = new InjectedMethodAnalysisContext(
            owner, "AddTweenByConfig", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var managedReference = new LocalVariable("observer", new Register(2, "r2"), types.SystemObjectType);
        var klass = new LocalVariable("klass", new Register(1, "r1"));
        var read = new Instruction(0, OpCode.Move, klass,
            new MemoryOperand(managedReference, null, 0, 4))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        Assert.That(
            MetadataResolver.TryCreateArmV7ManagedObjectHeaderClassType(
                method, read, managedReference, 4, out _),
            Is.False);

        read.SetOperand(1, new MemoryOperand(managedReference, null, 0, 0));
        read.MemoryAccessSize = 8;
        Assert.That(
            MetadataResolver.TryCreateArmV7ManagedObjectHeaderClassType(
                method, read, managedReference, 4, out _),
            Is.False);
    }

    [Test]
    public void RejectsNativePointerAsManagedObjectHeaderReceiver()
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "UIPopupWindowController", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        var method = new InjectedMethodAnalysisContext(
            owner, "AddTweenByConfig", types.SystemVoidType,
            MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var nativePointer = new LocalVariable("nativePointer", new Register(2, "r2"), types.SystemIntPtrType);
        var klass = new LocalVariable("klass", new Register(1, "r1"));
        var read = new Instruction(0, OpCode.Move, klass,
            new MemoryOperand(nativePointer, null, 0, 0))
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        Assert.That(
            MetadataResolver.TryCreateArmV7ManagedObjectHeaderClassType(
                method, read, nativePointer, 4, out _),
            Is.False);
    }

}
