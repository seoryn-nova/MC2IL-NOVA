using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7PcRelativeDoublewordTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRD));
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [TestCase("D000CFE1", "r0", "r1", 0x1008L)]
    [TestCase("D8204FE1", "r2", "r3", 0x1000L)]
    public void PcRelativeLdrdUsesArchitecturalPcAndAdjacentWords(
        string bytes, string firstRegister, string secondRegister, long firstAddress)
    {
        var code = Lift(bytes);

        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
        Assert.That(code.Select(i => ((Register)i.Operands[0]).Name),
            Is.EqualTo(new[] { firstRegister, secondRegister }));
        var first = (MemoryOperand)code[0].Operands[1];
        var second = (MemoryOperand)code[1].Operands[1];
        Assert.That(first.IsConstant, Is.True);
        Assert.That(second.IsConstant, Is.True);
        Assert.That(first.Addend, Is.EqualTo(firstAddress));
        Assert.That(second.Addend, Is.EqualTo(firstAddress + 4));
        Assert.That(code.All(i => i.MemoryAccessSize == 4 && i.OperandWidth == 32), Is.True);
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
