using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7InterfaceDispatchRecoveryTests
{
    private static LocalVariable Local(string name)
        => new(name, new Register(null, name));

    private static Immediate Imm(long value) => new(value);

    private static (ISILControlFlowGraph Graph, LocalVariable InvokeData,
        Instruction SlowCall, Instruction FastEntry, Block DispatchBlock,
        Dictionary<Instruction, Block> HomeBlocks,
        Dictionary<LocalVariable, List<Instruction>> AllDefinitions)
        BuildSplitPathGraph(bool mutuallyExclusive, bool loopAfterDispatch = false)
    {
        var condition = Local("condition");
        var invokeData = Local("invokeData");
        var receiver = Local("receiver");
        var interfaceType = Local("interfaceType");
        var classAndOffset = Local("classAndOffset");
        var slowLabel = new Instruction(3, OpCode.Nop);
        var fastLabel = new Instruction(6, OpCode.Nop);
        var dispatchLabel = new Instruction(9, OpCode.Nop);
        var slowCall = new Instruction(4, OpCode.Call, Imm(0x0075BDEC),
            invokeData, receiver, interfaceType, Imm(2));
        var fastEntry = new Instruction(7, OpCode.Add,
            invokeData, classAndOffset, Imm(0xD0));

        var instructions = mutuallyExclusive
            ? new List<Instruction>
            {
                new(0, OpCode.Move, condition, Imm(1)),
                new(1, OpCode.ConditionalJump, slowLabel, condition),
                new(2, OpCode.Jump, fastLabel),
                slowLabel,
                slowCall,
                new(5, OpCode.Jump, dispatchLabel),
                fastLabel,
                fastEntry,
                new(8, OpCode.Jump, dispatchLabel),
                dispatchLabel
            }
            : new List<Instruction>
            {
                slowLabel,
                slowCall,
                new(5, OpCode.Jump, fastLabel),
                fastLabel,
                fastEntry,
                new(8, OpCode.Jump, dispatchLabel),
                dispatchLabel
            };

        if (loopAfterDispatch)
        {
            // The merged dispatch may loop back to either branch on a later
            // iteration. Those later visits must not invalidate current-iteration
            // branch exclusivity.
            instructions.Add(new Instruction(10, OpCode.ConditionalJump, slowLabel, condition));
            instructions.Add(new Instruction(11, OpCode.Jump, fastLabel));
        }
        else
        {
            instructions.Add(new Instruction(10, OpCode.Nop));
        }

        var graph = new ISILControlFlowGraph(instructions);
        var homeBlocks = graph.Blocks
            .SelectMany(block => block.Instructions.Select(instruction => (instruction, block)))
            .ToDictionary(pair => pair.instruction, pair => pair.block);
        var dispatchBlock = graph.Blocks.Single(block => block.Instructions.Contains(dispatchLabel));
        var allDefinitions = new Dictionary<LocalVariable, List<Instruction>>
        {
            [invokeData] = [slowCall, fastEntry]
        };

        return (graph, invokeData, slowCall, fastEntry, dispatchBlock,
            homeBlocks, allDefinitions);
    }

    [Test]
    public void RecognizesSlowHelperAndFastVTableDefinitionsOnExclusivePaths()
    {
        var (_, invokeData, expectedSlowCall, expectedFastEntry, dispatchBlock,
            homeBlocks, definitions) = BuildSplitPathGraph(mutuallyExclusive: true);

        Assert.That(InterfaceDispatchRecovery.TryMatchArmV7SplitPathDefinitions(
            invokeData, definitions, homeBlocks, dispatchBlock,
            out var slowCall, out var vtableEntry), Is.True);
        Assert.That(slowCall, Is.SameAs(expectedSlowCall));
        Assert.That(vtableEntry, Is.SameAs(expectedFastEntry));
    }

    [Test]
    public void AcceptsExclusiveDefinitionsWhenTheMergeLoopsBackToEitherBranch()
    {
        var (_, invokeData, expectedSlowCall, expectedFastEntry, dispatchBlock,
            homeBlocks, definitions) =
            BuildSplitPathGraph(mutuallyExclusive: true, loopAfterDispatch: true);

        Assert.That(InterfaceDispatchRecovery.TryMatchArmV7SplitPathDefinitions(
            invokeData, definitions, homeBlocks, dispatchBlock,
            out var slowCall, out var vtableEntry), Is.True);
        Assert.That(slowCall, Is.SameAs(expectedSlowCall));
        Assert.That(vtableEntry, Is.SameAs(expectedFastEntry));
    }

    [Test]
    public void RejectsWhenAnyPreMergePathCrossesTheAlternateDefinition()
    {
        var condition = Local("condition");
        var invokeData = Local("invokeData");
        var receiver = Local("receiver");
        var interfaceType = Local("interfaceType");
        var classAndOffset = Local("classAndOffset");
        var slowLabel = new Instruction(1, OpCode.Nop);
        var fastLabel = new Instruction(5, OpCode.Nop);
        var dispatchLabel = new Instruction(8, OpCode.Nop);
        var slowCall = new Instruction(2, OpCode.Call, Imm(0x0075BDEC),
            invokeData, receiver, interfaceType, Imm(2));
        var fastEntry = new Instruction(6, OpCode.Add,
            invokeData, classAndOffset, Imm(0xD0));

        var graph = new ISILControlFlowGraph(new List<Instruction>
        {
            new(0, OpCode.Move, condition, Imm(1)),
            slowLabel,
            slowCall,
            new(3, OpCode.ConditionalJump, dispatchLabel, condition),
            new(4, OpCode.Jump, fastLabel),
            fastLabel,
            fastEntry,
            new(7, OpCode.Jump, dispatchLabel),
            dispatchLabel,
            new(9, OpCode.Nop)
        });
        var homeBlocks = graph.Blocks
            .SelectMany(block => block.Instructions.Select(instruction => (instruction, block)))
            .ToDictionary(pair => pair.instruction, pair => pair.block);
        var dispatchBlock = graph.Blocks.Single(block => block.Instructions.Contains(dispatchLabel));
        var allDefinitions = new Dictionary<LocalVariable, List<Instruction>>
        {
            [invokeData] = [slowCall, fastEntry]
        };

        Assert.That(InterfaceDispatchRecovery.TryMatchArmV7SplitPathDefinitions(
            invokeData, allDefinitions, homeBlocks, dispatchBlock,
            out _, out _), Is.False);
    }

    [Test]
    public void RejectsSequentialDefinitionsThatCanReachOneAnother()
    {
        var (_, invokeData, _, _, dispatchBlock, homeBlocks, definitions) =
            BuildSplitPathGraph(mutuallyExclusive: false);

        Assert.That(InterfaceDispatchRecovery.TryMatchArmV7SplitPathDefinitions(
            invokeData, definitions, homeBlocks, dispatchBlock,
            out _, out _), Is.False);
    }

    [Test]
    public void RejectsUnrecognizedOrAdditionalDefinitionsOfTheSharedLocal()
    {
        var (_, invokeData, _, _, dispatchBlock, homeBlocks, definitions) =
            BuildSplitPathGraph(mutuallyExclusive: true);
        definitions[invokeData].Add(new Instruction(11, OpCode.Move, invokeData, Imm(0)));

        Assert.That(InterfaceDispatchRecovery.TryMatchArmV7SplitPathDefinitions(
            invokeData, definitions, homeBlocks, dispatchBlock,
            out _, out _), Is.False);
    }


    [Test]
    public void AllowsVirtualInvokeDataMoveAliasesAndTheTwoVerifiedPointerFields()
    {
        var root = Local("invokeDataPhi");
        var copy = Local("invokeDataCopy");
        var methodPointer = Local("methodPointer");
        var methodInfo = Local("methodInfo");
        var copyMove = new Instruction(10, OpCode.Move, copy, root);
        var methodPointerLoad = new Instruction(
            11, OpCode.Move, methodPointer, new MemoryOperand(copy, null, 0, 0))
        {
            MemoryAccessSize = 4
        };
        var methodInfoLoad = new Instruction(
            12, OpCode.Move, methodInfo, new MemoryOperand(copy, null, 4, 0))
        {
            MemoryAccessSize = 4
        };
        var uses = new Dictionary<LocalVariable, List<Instruction>>
        {
            [root] = [copyMove],
            [copy] = [methodPointerLoad, methodInfoLoad],
            [methodPointer] = [],
            [methodInfo] = []
        };

        Assert.That(
            InterfaceDispatchRecovery.TryCollectDeadVirtualInvokeDataMoveChain(
                root, uses, methodPointerOffset: 0, methodInfoOffset: 4,
                pointerSize: 4, out var removable),
            Is.True);
        Assert.That(removable, Is.EquivalentTo(new[]
        {
            copyMove, methodPointerLoad, methodInfoLoad
        }));
    }

    [Test]
    public void RejectsVirtualInvokeDataMoveChainsThatEscapeToAnotherOperation()
    {
        var root = Local("invokeDataPhi");
        var copy = Local("invokeDataCopy");
        var methodPointer = Local("methodPointer");
        var copyMove = new Instruction(20, OpCode.Move, copy, root);
        var methodPointerLoad = new Instruction(
            21, OpCode.Move, methodPointer, new MemoryOperand(copy, null, 0, 0))
        {
            MemoryAccessSize = 4
        };
        var escapingCall = new Instruction(22, OpCode.Call, Imm(0x1234), Local("result"), methodPointer);
        var uses = new Dictionary<LocalVariable, List<Instruction>>
        {
            [root] = [copyMove],
            [copy] = [methodPointerLoad],
            [methodPointer] = [escapingCall]
        };

        Assert.That(
            InterfaceDispatchRecovery.TryCollectDeadVirtualInvokeDataMoveChain(
                root, uses, methodPointerOffset: 0, methodInfoOffset: 4,
                pointerSize: 4, out _),
            Is.False);
    }

    [Test]
    public void RejectsOtherVirtualInvokeDataOffsetsAndWrongMemoryWidths()
    {
        var root = Local("invokeDataPhi");
        var badOffset = Local("badOffset");
        var wrongWidth = Local("wrongWidth");
        var badOffsetLoad = new Instruction(
            30, OpCode.Move, badOffset, new MemoryOperand(root, null, 8, 0))
        {
            MemoryAccessSize = 4
        };
        var wrongWidthLoad = new Instruction(
            31, OpCode.Move, wrongWidth, new MemoryOperand(root, null, 0, 0))
        {
            MemoryAccessSize = 2
        };
        var badOffsetUses = new Dictionary<LocalVariable, List<Instruction>>
        {
            [root] = [badOffsetLoad]
        };
        var wrongWidthUses = new Dictionary<LocalVariable, List<Instruction>>
        {
            [root] = [wrongWidthLoad]
        };

        Assert.That(
            InterfaceDispatchRecovery.TryCollectDeadVirtualInvokeDataMoveChain(
                root, badOffsetUses, methodPointerOffset: 0, methodInfoOffset: 4,
                pointerSize: 4, out _),
            Is.False);
        Assert.That(
            InterfaceDispatchRecovery.TryCollectDeadVirtualInvokeDataMoveChain(
                root, wrongWidthUses, methodPointerOffset: 0, methodInfoOffset: 4,
                pointerSize: 4, out _),
            Is.False);
    }
}
