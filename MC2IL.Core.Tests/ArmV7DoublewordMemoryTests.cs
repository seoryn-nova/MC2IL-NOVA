using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7DoublewordMemoryTests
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
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRD));
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [TestCase("D080C9E1", "r8", "sb", "sb", 0)]
    [TestCase("D808C6E1", "r0", "r1", "r6", 0x88)]
    [TestCase("D828C4E1", "r2", "r3", "r4", 0x88)]
    public void LdrdLoadsTwoAdjacentWordsInArchitecturalRegisterOrder(
        string bytes, string firstRegister, string secondRegister, string baseRegister, long addend)
    {
        // These encodings occur in Free Fire 1.62.2 Player native methods:
        // 0x1C669D4, 0x819B34 and 0x819B40.
        var code = Lift(bytes);

        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[]
        {
            OpCode.Move,
            OpCode.Move,
            OpCode.Move
        }));

        // The transfer lifter snapshots the base register before loading either
        // word, so a destination that aliases the base cannot corrupt the second read.
        var baseSnapshot = (Register)code[0].Operands[0];
        Assert.That(baseSnapshot.Name, Does.StartWith("armDoublewordBase"));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo(baseRegister));

        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo(firstRegister));
        Assert.That(((Register)code[2].Operands[0]).Name, Is.EqualTo(secondRegister));
        Assert.That(code[1].Operands[1], Is.TypeOf<MemoryOperand>());
        Assert.That(code[2].Operands[1], Is.TypeOf<MemoryOperand>());
        var first = (MemoryOperand)code[1].Operands[1];
        var second = (MemoryOperand)code[2].Operands[1];

        Assert.That(((Register)first.Base!).Name, Is.EqualTo(baseSnapshot.Name));
        Assert.That(((Register)second.Base!).Name, Is.EqualTo(baseSnapshot.Name));
        Assert.That(first.Addend, Is.EqualTo(addend));
        Assert.That(second.Addend, Is.EqualTo(addend + 4));
        Assert.That(code[1].MemoryAccessSize, Is.EqualTo(4));
        Assert.That(code[2].MemoryAccessSize, Is.EqualTo(4));
        Assert.That(code[1].OperandWidth, Is.EqualTo(32));
        Assert.That(code[2].OperandWidth, Is.EqualTo(32));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
