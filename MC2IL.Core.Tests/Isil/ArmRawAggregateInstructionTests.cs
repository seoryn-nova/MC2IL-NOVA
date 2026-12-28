using System.Linq;
using MC2IL.Core.ISIL;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Isil;

public class ArmRawAggregateInstructionTests
{
    [Test]
    public void UnpackParameterWordDefinesAnAbiLaneFromTheTypedFormalArgument()
    {
        var destination = new Register(null, "stack_8");
        var formalArgument = new Register(null, "ARG_ARMV7_RAW_AGGREGATE_0");

        var instruction = new Instruction(
            0, OpCode.UnpackParameterWord, destination, formalArgument, new Immediate(8))
        {
            OperandWidth = 32
        };

        Assert.That(instruction.Destination, Is.EqualTo(destination));
        Assert.That(instruction.DestinationOperandIndex, Is.Zero);
        Assert.That(instruction.Sources.ToArray(), Is.EqualTo(new IOperand[] { formalArgument }));
        Assert.That(instruction.OperandWidth, Is.EqualTo(32));
    }

    [Test]
    public void PackRawAggregateExposesTypedDestinationAndEveryInputLane()
    {
        var destination = new Register(null, "aggregate");
        var r0 = new Register(null, "r0");
        var r1 = new Register(null, "r1");
        var stack0 = new Register(null, "stack_0");
        var type = new Register(null, "metadata-only-type-token");

        var instruction = new Instruction(
            0, OpCode.PackRawAggregate, destination, type, r0, r1, stack0);

        Assert.That(instruction.Destination, Is.EqualTo(destination));
        Assert.That(instruction.DestinationOperandIndex, Is.Zero);
        Assert.That(instruction.Sources.ToArray(), Is.EqualTo(new IOperand[] { r0, r1, stack0 }));
    }
}
