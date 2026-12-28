using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7IndexedWritebackMemoryTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    [Test]
    public void LdrhPreIndexedRegisterOffsetLoadsAndWritesBackBase()
    {
        // Free Fire 1.62.2 shard-1 unsupported sample:
        // 0x872A7C: ldrh r2, [r5, r1]!
        var bytes = Convert.FromHexString("B120B5E1");
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRH));
        Assert.That(native[0].Details.WriteBack, Is.True);
        Assert.That(native[0].Details.Operands[0].Register.Name, Is.EqualTo("r2"));
        Assert.That(native[0].Details.Operands[1].Memory.Base.Name, Is.EqualTo("r5"));
        Assert.That(native[0].Details.Operands[1].Memory.Index.Name, Is.EqualTo("r1"));

        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift();

        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        var load = lifted.FirstOrDefault(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register destination
            && destination.Name == "r2"
            && i.Operands[1] is MemoryOperand memory
            && memory.Base is Register baseRegister
            && baseRegister.Name == "r5"
            && memory.Index is Register indexRegister
            && indexRegister.Name == "r1");
        Assert.That(load, Is.Not.Null);
        Assert.That(load!.MemoryAccessSize, Is.EqualTo(2));
        Assert.That(load.OperandWidth, Is.EqualTo(32));

        Assert.That(lifted.Any(i => i.OpCode == OpCode.Add
            && i.Operands[0] is Register destination
            && destination.Name == "r5"
            && i.Operands[1] is Register baseValue
            && baseValue.Name == "r5"
            && i.Operands[2] is Register offset
            && offset.Name == "r1"), Is.True,
            "The pre-indexed address update must be written back to r5 after the halfword load.");
    }
}
