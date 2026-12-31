using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;

namespace MC2IL.Core.Tests.Graphing;

public class ControlFlowGraphPhiEdgeTests
{
    private static ISILControlFlowGraph CreateDiamondWithReturn()
    {
        var instructions = new List<Instruction>
        {
            new(0, OpCode.ConditionalJump, new Immediate(2), new Register(null, "condition")),
            new(1, OpCode.Jump, new Immediate(2)),
            new(2, OpCode.Return)
        };

        foreach (var instruction in instructions)
            if (instruction.OpCode is OpCode.Jump or OpCode.ConditionalJump)
                instruction.SetOperand(0, instructions[(int)((Immediate)instruction.Operands[0]).Value]);

        return new ISILControlFlowGraph(instructions);
    }

    [TestCase(0)]
    [TestCase(1)]
    public void RemoveEdgeUpdatesPhiAfterNop(int removedPredecessorIndex)
    {
        var graph = CreateDiamondWithReturn();
        var join = graph.Blocks.Single(block =>
            block.Instructions.Any(instruction => instruction.OpCode == OpCode.Return));
        Assert.That(join.Predecessors, Has.Count.EqualTo(2));

        var firstPhiDestination = new Register(null, "firstPhi");
        var secondPhiDestination = new Register(null, "secondPhi");
        var firstIncoming = new Immediate(10);
        var firstRemaining = new Immediate(11);
        var secondIncoming = new Immediate(20);
        var secondRemaining = new Immediate(21);
        var firstPhi = new Instruction(-1, OpCode.Phi,
            firstPhiDestination, firstIncoming, firstRemaining);
        var secondPhi = new Instruction(-1, OpCode.Phi,
            secondPhiDestination, secondIncoming, secondRemaining);

        join.Instructions.Insert(0, firstPhi);
        join.Instructions.Insert(1, new Instruction(-1, OpCode.Nop));
        join.Instructions.Insert(2, secondPhi);

        var removedPredecessor = join.Predecessors[removedPredecessorIndex];
        var expectedPredecessor = join.Predecessors[1 - removedPredecessorIndex];
        var expectedFirst = removedPredecessorIndex == 0 ? firstRemaining : firstIncoming;
        var expectedSecond = removedPredecessorIndex == 0 ? secondRemaining : secondIncoming;

        graph.RemoveEdge(removedPredecessor, join);

        Assert.That(join.Predecessors, Has.Count.EqualTo(1));
        Assert.That(join.Predecessors[0], Is.SameAs(expectedPredecessor));
        Assert.That(firstPhi.Operands, Has.Count.EqualTo(2));
        Assert.That(firstPhi.Operands[0], Is.EqualTo(firstPhiDestination));
        Assert.That(firstPhi.Operands[1], Is.EqualTo(expectedFirst));
        Assert.That(secondPhi.Operands, Has.Count.EqualTo(2));
        Assert.That(secondPhi.Operands[0], Is.EqualTo(secondPhiDestination));
        Assert.That(secondPhi.Operands[1], Is.EqualTo(expectedSecond));
    }

    [Test]
    public void RemoveEmptyBlockForwardsPhiAfterNop()
    {
        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var empty = new Block { ID = graph.Blocks.Count };
        var otherPredecessor = new Block { ID = graph.Blocks.Count + 1 };
        var successor = new Block { ID = graph.Blocks.Count + 2 };
        graph.Blocks.AddRange([empty, otherPredecessor, successor]);

        graph.EntryBlock.Successors.AddRange([empty, otherPredecessor]);
        empty.Predecessors.Add(graph.EntryBlock);
        otherPredecessor.Predecessors.Add(graph.EntryBlock);

        empty.Successors.Add(successor);
        successor.Predecessors.Add(empty);
        otherPredecessor.Successors.Add(successor);
        successor.Predecessors.Add(otherPredecessor);

        successor.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(successor);

        otherPredecessor.Instructions.Add(new Instruction(-1, OpCode.Nop));
        var firstPhiDestination = new Register(null, "forwardedFirst");
        var secondPhiDestination = new Register(null, "forwardedSecond");
        var firstForwarded = new Immediate(31);
        var firstOther = new Immediate(32);
        var secondForwarded = new Immediate(41);
        var secondOther = new Immediate(42);
        var firstPhi = new Instruction(-1, OpCode.Phi,
            firstPhiDestination, firstForwarded, firstOther);
        var secondPhi = new Instruction(-1, OpCode.Phi,
            secondPhiDestination, secondForwarded, secondOther);
        successor.Instructions.Add(new Instruction(-1, OpCode.Nop));
        successor.Instructions.Add(firstPhi);
        successor.Instructions.Add(new Instruction(-1, OpCode.Nop));
        successor.Instructions.Add(secondPhi);

        graph.RemoveEmptyBlocks();

        Assert.That(graph.Blocks, Does.Not.Contain(empty));
        Assert.That(successor.Predecessors, Has.Count.EqualTo(2));
        Assert.That(successor.Predecessors[0], Is.SameAs(graph.EntryBlock));
        Assert.That(successor.Predecessors[1], Is.SameAs(otherPredecessor));

        Assert.That(firstPhi.Operands, Has.Count.EqualTo(3));
        Assert.That(firstPhi.Operands[1], Is.EqualTo(firstForwarded));
        Assert.That(firstPhi.Operands[2], Is.EqualTo(firstOther));
        Assert.That(secondPhi.Operands, Has.Count.EqualTo(3));
        Assert.That(secondPhi.Operands[1], Is.EqualTo(secondForwarded));
        Assert.That(secondPhi.Operands[2], Is.EqualTo(secondOther));
    }
}
