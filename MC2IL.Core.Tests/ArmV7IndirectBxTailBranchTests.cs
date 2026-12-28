using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7IndirectBxTailBranchTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x0084B778;
    }

    [TestCase("12FF2FE1")] // bx r2 — GetSightingState literal-pool tail
    [TestCase("13FF2FE1")] // bx r3 — Player / PlayerNetwork virtual tail
    [TestCase("1CFF2FE1")] // bx ip — Player::CastSkillByIndex / RequestStartSkateboarding
    public void UnconditionalIndirectBxStopsBeforeFollowingLiteralPool(string bxBytes)
    {
        // Exact 1.62.2 GetSightingState tail:
        // 0x0084B778: bx r2
        // 0x0084B77C: 0x038E8C50 (literal pool, Capstone decodes as ORREQ)
        // 0x0084B780: 0x03801E44 (literal pool, Capstone decodes as ORREQ)
        var hex = bxBytes + "508C8E03441E8003";
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x0084B778).ToList();

        Assert.That(native, Has.Length.EqualTo(3),
            "The test fixture must prove Capstone sees the two post-BX literal words as instructions.");
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_BX));
        Assert.That(native[0].Details.ConditionCode,
            Is.EqualTo(ArmConditionCode.ARM_CC_AL));

        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();

        Assert.That(lifted, Has.Length.EqualTo(1),
            "Only the indirect tail branch is reachable; the following literal-pool words must not be lifted.");
        Assert.That(lifted[0].OpCode, Is.EqualTo(OpCode.IndirectJump));
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(((Register)lifted[0].Operands[0]).Name,
            Is.EqualTo(native[0].Details.Operands[0].Register.Name));
    }
}
