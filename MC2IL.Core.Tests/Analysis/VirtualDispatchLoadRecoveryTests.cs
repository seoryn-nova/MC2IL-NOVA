using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class VirtualDispatchLoadRecoveryTests
{
    private static LocalVariable Local(string name)
        => new(name, new Register(null, name));

    private static Immediate Imm(long value) => new(value);

    private static (ISILControlFlowGraph Graph, Instruction ClassRead, Instruction Call,
        LocalVariable Receiver, Dictionary<LocalVariable, Instruction> Definitions) BuildSplitBlock(bool nonNullEdge,
        bool classReadInGuard)
    {
        var receiver = Local("receiver");
        var classPointer = Local("classPointer");
        var condition = Local("condition");
        var targetPointer = Local("targetPointer");
        var methodInfo = Local("methodInfo");

        var classRead = new Instruction(0, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0));
        var comparison = new Instruction(1,
            nonNullEdge ? OpCode.CheckNotEqual : OpCode.CheckEqual,
            condition, receiver, Imm(0));
        var callLabel = new Instruction(5, OpCode.Nop);
        var guardLabel = new Instruction(2, OpCode.Nop);
        var call = new Instruction(8, OpCode.CallVoid, Imm(0x12345678), receiver, Imm(1));

        var instructions = new List<Instruction>();
        if (classReadInGuard)
        {
            instructions.Add(classRead);
            instructions.Add(comparison);
            instructions.Add(new Instruction(2, OpCode.ConditionalJump, callLabel, condition));
        }
        else
        {
            instructions.Add(classRead);
            instructions.Add(new Instruction(1, OpCode.Jump, guardLabel));
            instructions.Add(guardLabel);
            instructions.Add(comparison);
            instructions.Add(new Instruction(3, OpCode.ConditionalJump, callLabel, condition));
        }

        instructions.Add(new Instruction(4, OpCode.Return));
        instructions.Add(callLabel);
        instructions.Add(new Instruction(6, OpCode.Move, targetPointer,
            new MemoryOperand(classPointer, null, 0x1A0)) { MemoryAccessSize = 4 });
        instructions.Add(new Instruction(7, OpCode.Move, methodInfo,
            new MemoryOperand(classPointer, null, 0x1A4)) { MemoryAccessSize = 4 });
        instructions.Add(call);
        instructions.Add(new Instruction(9, OpCode.Return));

        var graph = new ISILControlFlowGraph(instructions);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [classPointer] = classRead,
            [condition] = comparison,
            [targetPointer] = instructions[ instructions.IndexOf(callLabel) + 1 ],
            [methodInfo] = instructions[ instructions.IndexOf(callLabel) + 2 ],
        };
        return (graph, classRead, call, receiver, definitions);
    }

    [Test]
    public void AcceptsClassReadInUniqueNonNullGuardPredecessor()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadInGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.True);
    }

    [Test]
    public void RejectsNullBranchAsNonNullGuard()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: false, classReadInGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }

    [Test]
    public void RejectsClassReadOutsideUniqueGuardPredecessor()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadInGuard: false);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }
}
