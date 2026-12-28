using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7VnMulTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    [TestCase("40CA2CEE", "s24", "s24", "s0")]
    [TestCase("40BA2BEE", "s22", "s22", "s0")]
    public void VnMulLiftsFloatProductAndNegation(string hex, string destination, string left, string right)
    {
        // Both encodings are observed in Free Fire 1.62.2 Player methods:
        // 0x835E00: vnmul.f32 s24, s24, s0
        // 0x8360A4: vnmul.f32 s22, s22, s0
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_VNMUL));

        var code = new ArmV7InstructionSet.Lifter(method, native).Lift();
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Multiply, OpCode.Negate }));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var multiply = code[0];
        Assert.That(((Register)multiply.Operands[0]).Name, Does.StartWith("armVnMulProduct"));
        Assert.That(((Register)multiply.Operands[1]).Name, Is.EqualTo(left));
        Assert.That(((Register)multiply.Operands[2]).Name, Is.EqualTo(right));
        Assert.That(multiply.Operands[3], Is.EqualTo(new FloatingPointPrecision(false)));

        var negate = code[1];
        Assert.That(((Register)negate.Operands[0]).Name, Is.EqualTo(destination));
        Assert.That(((Register)negate.Operands[1]).Name, Does.StartWith("armVnMulProduct"));
        Assert.That(negate.Operands[2], Is.EqualTo(new FloatingPointPrecision(false)));
    }
}
