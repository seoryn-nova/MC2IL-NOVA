using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;

namespace MC2IL.Core.Tests.Analysis;

public class UnusedReceiverRecoveryTests
{
    private static ISILControlFlowGraph Build(params Instruction[] instructions)
    {
        for (var i = 0; i < instructions.Length; i++)
            instructions[i].Index = i;
        return new ISILControlFlowGraph(new List<Instruction>(instructions));
    }

    [Test]
    public void ArmV7ReceiverIsIgnoredWhenR0IsOverwrittenBeforeAnyRead()
    {
        var graph = Build(
            new(0, OpCode.Move, new Register(null, "R0"), new Immediate(0x1064050)),
            new(1, OpCode.Call, new Immediate(0x765E50), Local("result"), new Immediate(0x1234)),
            new(2, OpCode.Return));

        Assert.That(UnusedReceiverRecovery.IgnoresArmV7Receiver(graph), Is.True);
    }

    [Test]
    public void ArmV7ReceiverIsNotIgnoredWhenR0IsCopiedBeforeOverwrite()
    {
        var saved = Local("savedReceiver");
        var graph = Build(
            new(0, OpCode.Move, saved, new Register(null, "R0")),
            new(1, OpCode.Move, new Register(null, "R0"), new Immediate(0x1064050)),
            new(2, OpCode.Return, saved));

        Assert.That(UnusedReceiverRecovery.IgnoresArmV7Receiver(graph), Is.False);
    }

    [Test]
    public void ArmV7ReceiverIsNotIgnoredWhenCallOccursBeforeOverwrite()
    {
        var graph = Build(
            new(0, OpCode.Call, new Immediate(0x765E50), Local("result"), new Register(null, "R0")),
            new(1, OpCode.Move, new Register(null, "R0"), new Immediate(0x1064050)),
            new(2, OpCode.Return));

        Assert.That(UnusedReceiverRecovery.IgnoresArmV7Receiver(graph), Is.False);
    }


    [Test]
    public void ArmV7ReceiverIsIgnoredWhenVersionedR0DestinationOverwritesItBeforeCalls()
    {
        var graph = Build(
            new(0, OpCode.Move, ArmV7R0Local("r0_v67", 67), new Immediate(0x406F520)),
            new(1, OpCode.Call, new Immediate(0x765E50), Local("callResult"), new Immediate(0x1234)),
            new(2, OpCode.Return));

        Assert.That(UnusedReceiverRecovery.IgnoresArmV7Receiver(graph), Is.True);
    }

    [Test]
    public void ArmV7ReceiverIsNotIgnoredWhenVersionedR0ValueIsReadBeforeOverwrite()
    {
        var incomingR0 = ArmV7R0Local("r0_v0", 0);
        var graph = Build(
            new(0, OpCode.Move, Local("savedReceiver"), incomingR0),
            new(1, OpCode.Move, ArmV7R0Local("r0_v67", 67), new Immediate(0x406F520)),
            new(2, OpCode.Return, Local("savedReceiver")));

        Assert.That(UnusedReceiverRecovery.IgnoresArmV7Receiver(graph), Is.False);
    }

    private static LocalVariable ArmV7R0Local(string name, int version) =>
        new(name, new Register(0, "R0", version));

    private static LocalVariable Local(string name) => new(name, new Register(null, name));
}
