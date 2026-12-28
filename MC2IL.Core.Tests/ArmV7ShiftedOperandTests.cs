using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ShiftedOperandTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static (ArmInstruction[] Native, Instruction[] Lifted) Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToArray();
        return (native, new ArmV7InstructionSet.Lifter(method, native.ToList()).Lift().ToArray());
    }

    [Test]
    public void AndLsrImmediate32ProducesZeroInsteadOfUnsupportedBody()
    {
        // Free Fire 1.62.2: andeq r0, r0, r0, lsr #32 at 0x17DFC58.
        var (native, lifted) = Lift("2000000000F020E3");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_AND));
        Assert.That(native[0].Details.Operands[2].ShiftOperation, Is.EqualTo(ArmShiftOperation.ARM_SFT_LSR));
        Assert.That(native[0].Details.Operands[2].ShiftValue, Is.EqualTo(32));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register r && r.Name.StartsWith("armLsr32Result")
            && i.Operands[1] is Immediate { Value: 0 }), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void AndAsrImmediate32SignExtendsInsteadOfUnsupportedBody()
    {
        // Free Fire 1.62.2: andeq r0, r0, r0, asr #32 at 0x17DFC68.
        var (native, lifted) = Lift("4000000000F020E3");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_AND));
        Assert.That(native[0].Details.Operands[2].ShiftOperation, Is.EqualTo(ArmShiftOperation.ARM_SFT_ASR));
        Assert.That(native[0].Details.Operands[2].ShiftValue, Is.EqualTo(32));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.ShiftRight
            && i.Operands[2] is Immediate { Value: 31 }), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void OrrRorImmediate31UsesRotateComposition()
    {
        // Free Fire 1.62.2: orreq ip, pc, r0, ror #31 at 0x27C7064.
        var (native, lifted) = Lift("E0CF8F0100F020E3");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_ORR));
        Assert.That(native[0].Details.Operands[2].ShiftOperation, Is.EqualTo(ArmShiftOperation.ARM_SFT_ROR));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.ShiftRightUnsigned), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.ShiftLeft), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.Or), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void OrrRorRegisterUsesMaskedDynamicRotate()
    {
        // Free Fire 1.62.2: orreq lr, ip, r8, ror ip at 0x27C7088.
        var (native, lifted) = Lift("78EC8C0100F020E3");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_ORR));
        Assert.That(native[0].Details.Operands[2].ShiftOperation, Is.EqualTo(ArmShiftOperation.ARM_SFT_ROR_REG));
        Assert.That(native[0].Details.Operands[2].ShiftRegister?.Name, Is.EqualTo("ip"));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.And
            && i.Operands[2] is Immediate { Value: 31 }), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.And
            && i.Operands[2] is Immediate { Value: 255 }), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void AndRrxUsesIncomingCarryAsTheHighBit()
    {
        // Free Fire 1.62.2 ARMv7 sample: andeq r0, r0, ip, rrx.
        var (native, lifted) = Lift("6C00000000F020E3");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_AND));
        Assert.That(native[0].Details.Operands[2].ShiftOperation, Is.EqualTo(ArmShiftOperation.ARM_SFT_RRX));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.ShiftLeft
            && i.Operands[1] is Register r && r.Name == "C"
            && i.Operands[2] is Immediate { Value: 31 }), Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
