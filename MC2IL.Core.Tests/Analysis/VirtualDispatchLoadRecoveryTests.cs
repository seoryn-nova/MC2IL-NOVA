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
        LocalVariable Receiver, Dictionary<LocalVariable, Instruction> Definitions) BuildSplitBlock(
            bool nonNullEdge, bool classReadAfterGuard)
    {
        var receiver = Local("receiver");
        var classPointer = Local("classPointer");
        var guardCondition = Local("guardCondition");
        var dispatchFlag = Local("dispatchFlag");
        var dispatchCondition = Local("dispatchCondition");
        var targetPointer = Local("targetPointer");
        var methodInfo = Local("methodInfo");

        var guardLabel = new Instruction(2, OpCode.Nop);
        var classLabel = new Instruction(5, OpCode.Nop);
        var callLabel = new Instruction(10, OpCode.Nop);
        var classRead = new Instruction(0, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0));
        var comparison = new Instruction(3,
            nonNullEdge ? OpCode.CheckNotEqual : OpCode.CheckEqual,
            guardCondition, receiver, Imm(0));
        var call = new Instruction(13, OpCode.CallVoid, Imm(0x12345678), receiver, Imm(1));

        var instructions = new List<Instruction>();
        if (!classReadAfterGuard)
        {
            instructions.Add(classRead);
            instructions.Add(new Instruction(1, OpCode.Jump, guardLabel));
        }

        instructions.Add(guardLabel);
        instructions.Add(comparison);
        instructions.Add(new Instruction(4, OpCode.ConditionalJump, classLabel, guardCondition));
        instructions.Add(new Instruction(5, OpCode.Return));
        instructions.Add(classLabel);

        if (classReadAfterGuard)
            instructions.Add(classRead);

        instructions.Add(new Instruction(6, OpCode.Move, dispatchFlag, Imm(1)));
        var dispatchCompare = new Instruction(7, OpCode.CheckEqual, dispatchCondition, dispatchFlag, Imm(0));
        instructions.Add(dispatchCompare);
        instructions.Add(new Instruction(8, OpCode.ConditionalJump, callLabel, dispatchCondition));
        instructions.Add(new Instruction(9, OpCode.Jump, callLabel));
        instructions.Add(callLabel);
        var targetLoad = new Instruction(11, OpCode.Move, targetPointer,
            new MemoryOperand(classPointer, null, 0x1A0)) { MemoryAccessSize = 4 };
        var methodInfoLoad = new Instruction(12, OpCode.Move, methodInfo,
            new MemoryOperand(classPointer, null, 0x1A4)) { MemoryAccessSize = 4 };
        instructions.Add(targetLoad);
        instructions.Add(methodInfoLoad);
        instructions.Add(call);
        instructions.Add(new Instruction(14, OpCode.Return));

        var graph = new ISILControlFlowGraph(instructions);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [classPointer] = classRead,
            [guardCondition] = comparison,
            [dispatchFlag] = instructions[ instructions.IndexOf(dispatchCompare) - 1 ],
            [dispatchCondition] = dispatchCompare,
            [targetPointer] = targetLoad,
            [methodInfo] = methodInfoLoad,
        };
        return (graph, classRead, call, receiver, definitions);
    }

    [Test]
    public void AcceptsGuardedClassReadThatDominatesCallAcrossSplitBlocks()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadAfterGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.True);
    }

    [Test]
    public void RejectsWhenClassReadIsOnNullEdge()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: false, classReadAfterGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }

    [Test]
    public void RejectsWhenClassReadOccursBeforeTheNullGuard()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadAfterGuard: false);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }
}
