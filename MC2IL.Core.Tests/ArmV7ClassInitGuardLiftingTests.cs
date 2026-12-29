using System;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ClassInitGuardLiftingTests
{
    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }


    [TestCase(false)]
    [TestCase(true)]
    public void SelectsCorrectClassInitGuardEdgesForBothFlagPolarities(bool trueWhenSet)
    {
        var branchTarget = new Block { ID = 10 };
        var fallThrough = new Block { ID = 11 };
        var guard = new Block { ID = 9 };
        guard.Successors.Add(branchTarget);
        guard.Successors.Add(fallThrough);

        var selected = MetadataInitGuardRemover.TrySelectArmV7ClassInitGuardEdges(
            guard, branchTarget, trueWhenSet, out var merge, out var finishedCheck);

        Assert.That(selected, Is.True);
        Assert.That(merge, Is.SameAs(trueWhenSet ? fallThrough : branchTarget));
        Assert.That(finishedCheck, Is.SameAs(trueWhenSet ? branchTarget : fallThrough));
        Assert.That(merge, Is.Not.SameAs(finishedCheck));
    }

    [Test]
    public void RejectsClassInitGuardWithAmbiguousBranchTarget()
    {
        var branchTarget = new Block { ID = 10 };
        var other = new Block { ID = 11 };
        var unrelated = new Block { ID = 12 };
        var guard = new Block { ID = 9 };
        guard.Successors.Add(branchTarget);
        guard.Successors.Add(other);
        guard.Successors.Add(unrelated);

        var selected = MetadataInitGuardRemover.TrySelectArmV7ClassInitGuardEdges(
            guard, branchTarget, trueWhenSet: true, out _, out _);

        Assert.That(selected, Is.False);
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
            "BF10D0E5020011E30300000A701090E5000051E30000001A598BF5EB0000A0E1");
        var method = new InjectedMethodAnalysisContext(
            _appContext.SystemTypes.SystemObjectType,
            "FreeFire1622ClassInitGuard",
            _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);
        method.RawBytes = new MC2IL.Core.BinarySlice(bytes);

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
