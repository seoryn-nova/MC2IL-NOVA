using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7CarryArithmeticTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static (System.Collections.Generic.List<ArmInstruction> Native, Instruction[] Lifted) Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.GreaterThan(0));
        return (native[0], new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray());
    }

    [TestCase("0020A2E2", ArmInstructionId.ARM_INS_ADC, "r2", true, "")]
    [TestCase("C00FD4E0", ArmInstructionId.ARM_INS_SBC, "r0", true, "")]
    [TestCase("0000C842", ArmInstructionId.ARM_INS_SBC, "r0", true, "00F020E3")]
    [TestCase("0000F2E2", ArmInstructionId.ARM_INS_RSC, "r0", true, "")]
    public void CarryArithmeticUsesExplicitCarryWordAndDoesNotFallBack(
        string bytes, ArmInstructionId expectedId, string destination, bool updateFlags, string suffixBytes)
    {
        var (native, code) = Lift(bytes + suffixBytes);
        Assert.That(native[0].Id, Is.EqualTo(expectedId));
        if (suffixBytes.Length != 0)
            Assert.That(native.Skip(1).Any(i => i.Id == ArmInstructionId.ARM_INS_NOP), Is.True);

        Assert.That(native.Id, Is.EqualTo(expectedId));
        Assert.That(native[0].Details.UpdateFlags, Is.EqualTo(updateFlags));
        var operandSummary = string.Join(", ",
            native[0].Details.Operands.Select((operand, index) => $"{index}:{operand.Type}"));
        Assert.That(code.Any(i => i.OpCode == OpCode.Select), Is.True,
            $"Decoded {native[0].Mnemonic} {operandSummary}; lifted opcodes: {string.Join(",", code.Select(i => i.OpCode))}.");
        Assert.That(code.Any(i => i.OpCode == (expectedId == ArmInstructionId.ARM_INS_ADC
            ? OpCode.Add : OpCode.Subtract)), Is.True);
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Any(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register register
            && register.Name == destination), Is.True);

        if (updateFlags)
        {
            Assert.That(code.Any(i => i.OpCode == OpCode.CheckLess), Is.True);
            Assert.That(code.Any(i => i.OpCode == OpCode.CheckEqual), Is.True);
            Assert.That(code.Any(i => i.OpCode == OpCode.CheckLessUnsigned
                || i.OpCode == OpCode.CheckGreaterOrEqualUnsigned), Is.True);
        }
    }
}
