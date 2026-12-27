using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using Xunit;

namespace MC2IL.Core.Tests;

public class ReturnInstructionSourceTests
{
    [Fact]
    public void ConstantReturnDoesNotRequireAnOperandSourceLocal()
    {
        var instruction = new Instruction(0, OpCode.Return, new Immediate(0));

        Assert.Empty(instruction.Sources);
        Assert.Null(LocalVariables.GetReturnLocalForNaming(instruction));
    }

    [Fact]
    public void LocalReturnIsEligibleForGeneratedReturnLocalName()
    {
        var local = new LocalVariable("v0", new Register(null, "r0"));
        var instruction = new Instruction(0, OpCode.Return, local);

        Assert.Same(local, LocalVariables.GetReturnLocalForNaming(instruction));
    }

    [Fact]
    public void ReturnWithoutAValueHasNoReturnLocal()
    {
        var instruction = new Instruction(0, OpCode.Return);

        Assert.Null(LocalVariables.GetReturnLocalForNaming(instruction));
    }
}
