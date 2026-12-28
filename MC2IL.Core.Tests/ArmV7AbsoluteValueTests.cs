using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7AbsoluteValueTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod
        {
            RawBytes = new MC2IL.Core.BinarySlice(bytes)
        };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_VABS));
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [TestCase("CA0AB0EE", "s20")]
    [TestCase("C80AB0EE", "s16")]
    [TestCase("C00AB0EE", "s0")]
    public void VabsF32ClearsOnlyTheSignBit(string bytes, string source)
    {
        // These exact encodings occur in Free Fire 1.62.2 SafeZone.IsSafePosition:
        // 0xB6E7EC: vabs.f32 s0, s20
        // 0xB6E824: vabs.f32 s0, s16
        var code = Lift(bytes);

        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[]
        {
            OpCode.Convert,
            OpCode.And,
            OpCode.Convert
        }));

        Assert.That(((Register)code[0].Operands[0]).Name, Is.EqualTo("armVAbsBits0"));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo(source));
        Assert.That(code[0].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.Float32ReinterpretI32)));

        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo("armVAbsMasked0"));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("armVAbsBits0"));
        Assert.That(code[1].Operands[2], Is.EqualTo(new Immediate(0x7FFFFFFF)));
        Assert.That(code[1].OperandWidth, Is.EqualTo(32));

        Assert.That(((Register)code[2].Operands[0]).Name, Is.EqualTo("s0"));
        Assert.That(((Register)code[2].Operands[1]).Name, Is.EqualTo("armVAbsMasked0"));
        Assert.That(code[2].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.I32ReinterpretFloat32)));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
