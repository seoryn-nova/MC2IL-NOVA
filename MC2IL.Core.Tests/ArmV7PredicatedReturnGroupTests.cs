using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7PredicatedReturnGroupTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x0104A33C;
    }

    [Test]
    public void LdrEqFollowedByPopEqPcSharesOnePredicateWithoutMergingClassAndObject()
    {
        // Exact Free Fire 1.62.2 GetCSShopWeaponList sequence:
        //   0x0104A33C: ldreq r0, [r5, #0x34]
        //   0x0104A340: popeq {r4, r5, fp, pc}
        //   0x0104A344: ldr r5, [r5, #0x30]   ; continuation only when EQ is false
        //   0x0104A348: bx lr
        //
        // The load returns the weapon List<T> only on the EQ path, and POP returns
        // immediately on that same path. The non-EQ path must keep r0 as Il2CppClass*.
        var bytes = Convert.FromHexString("340095053088BD08305095E51EFF2FE1");
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x0104A33C).ToList();

        Assert.That(native, Has.Count.EqualTo(4));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDR));
        Assert.That(native[0].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_EQ));
        Assert.That(native[1].Id, Is.EqualTo(ArmInstructionId.ARM_INS_POP));
        Assert.That(native[1].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_EQ));
        Assert.That(native[1].Details.Operands.Any(
            operand => operand is { Type: ArmOperandType.Register, Register.Name: "pc" }), Is.True);
        Assert.That(native[2].Details.ConditionCode, Is.EqualTo(ArmConditionCode.ARM_CC_AL));

        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();

        var predicateBranches = lifted.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        Assert.That(predicateBranches, Has.Length.EqualTo(1),
            "The LDR and matching conditional POP must share one predicate guard.");

        var continuationLoad = lifted.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register destination && destination.Name == "r5"
            && instruction.Operands[1] is MemoryOperand address && address.Addend == 0x30);

        Assert.That(predicateBranches[0].Operands[0], Is.SameAs(continuationLoad),
            "The false-predicate edge must bypass both the conditional load and its matching return.");

        Assert.That(lifted.Count(instruction => instruction.OpCode == OpCode.Return), Is.EqualTo(1));
        Assert.That(lifted.Any(instruction => instruction.OpCode == OpCode.Phi), Is.False,
            "No value merge is permitted between the conditional List<T> result and Il2CppClass* fallthrough.");
        Assert.That(lifted.Any(instruction => instruction.OpCode == OpCode.NotImplemented), Is.False);
    }
}
