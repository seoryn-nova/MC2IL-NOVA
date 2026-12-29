using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ClassInitGuardLiftingTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x00A123CC;
    }

    [Test]
    public void PreservesTstBeqAndCmpBneInUnity2018ClassInitGuard()
    {
        // Exact ARMv7 sequence from Free Fire 1.62.2 COW.COWGameEntry::RefreshConfigData:
        //   ldrb r1, [r0, #0xBF]
        //   tst  r1, #2
        //   beq  skip
        //   ldr  r1, [r0, #0x70]
        //   cmp  r1, #0
        //   bne  skip
        //   bl   0x775150  ; verified Il2CppClass initializer
        // skip:
        //   nop
        var bytes = Convert.FromHexString(
            "E5D010BF E3110002 0A000003 E5901070 E3510000 1A000000 EBF58B59 E1A00000"
                .Replace(" ", ""));
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x00A123CC).ToList();

        Assert.That(native, Has.Count.EqualTo(8));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRB));
        Assert.That(native[1].Id, Is.EqualTo(ArmInstructionId.ARM_INS_TST));
        Assert.That(native[2].Id, Is.EqualTo(ArmInstructionId.ARM_INS_B));
        Assert.That(native[2].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_EQ));
        Assert.That(native[3].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDR));
        Assert.That(native[4].Id, Is.EqualTo(ArmInstructionId.ARM_INS_CMP));
        Assert.That(native[5].Id, Is.EqualTo(ArmInstructionId.ARM_INS_B));
        Assert.That(native[5].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_NE));

        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift();

        Assert.That(lifted.Count(i => i.OpCode == OpCode.ConditionalJump), Is.EqualTo(2),
            "Both BEQ and BNE in the class-init guard must remain conditional.");
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
