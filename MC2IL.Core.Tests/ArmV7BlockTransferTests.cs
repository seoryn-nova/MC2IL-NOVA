using System;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7BlockTransferTests
{
    private sealed class SyntheticMethod(bool thumb) : MethodAnalysisContext(null!)
    {
        public override ulong UnderlyingPointer => thumb ? 0x1001UL : 0x1000UL;
    }

    [TestCase("12008DE8", 0)] // STMIA sp, {r1, r4}
    [TestCase("12008DE9", 4)] // STMIB
    [TestCase("12000DE8", -4)] // STMDA
    [TestCase("12000DE9", -8)] // STMDB
    public void ArmStoresUseAscendingStackSlots(string bytes, int firstOffset)
    {
        var code = Lift(bytes);
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo("r1"));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("r4"));
        Assert.That(code.Select(i => ((StackOffset)i.Operands[0]).Offset),
            Is.EqualTo(new[] { firstOffset, firstOffset + 4 }));
        Assert.That(code.Select(i => i.MemoryAccessSize), Is.All.EqualTo(4));
    }

    [TestCase("12009DE8", 0)] // LDMIA sp, {r1, r4}
    [TestCase("12009DE9", 4)] // LDMIB
    [TestCase("12001DE8", -4)] // LDMDA
    [TestCase("12001DE9", -8)] // LDMDB
    public void ArmLoadsReadAscendingStackSlots(string bytes, int firstOffset)
    {
        var code = Lift(bytes);
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
        Assert.That(code.Select(i => ((Register)i.Operands[0]).Name), Is.EqualTo(new[] { "r1", "r4" }));
        Assert.That(code.Select(i => ((StackOffset)i.Operands[1]).Offset),
            Is.EqualTo(new[] { firstOffset, firstOffset + 4 }));
        Assert.That(code.Select(i => i.MemoryAccessSize), Is.All.EqualTo(4));
    }

    [Test]
    public void StackWritebackOccursAfterAllTransfers()
    {
        // STMIA sp!, {r1, r4}
        var code = Lift("1200ADE8");
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Move, OpCode.ShiftStack }));
        Assert.That(code.Take(2).Select(i => ((StackOffset)i.Operands[0]).Offset), Is.EqualTo(new[] { 0, 4 }));
        Assert.That(((Immediate)code[2].Operands[0]).Value, Is.EqualTo(8));
    }

    [Test]
    public void ThumbLoadReadsSeparateStackSlots()
    {
        // LDM.W sp, {r1, r4}, without writeback.
        var code = Lift("9DE81200", thumb: true);
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
        Assert.That(code.Select(i => ((Register)i.Operands[0]).Name), Is.EqualTo(new[] { "r1", "r4" }));
        Assert.That(code.Select(i => ((StackOffset)i.Operands[1]).Offset), Is.EqualTo(new[] { 0, 4 }));
    }

    [TestCase("1CCA", true)] // LDM r2, {r2, r3, r4}, without writeback.
    [TestCase("120086E8", false)] // STM r6, {r1, r4}
    [TestCase("1200CDE8", false)] // STM sp, {r1, r4}^ (user-mode bank)
    [TestCase("02809DE8", false)] // LDM sp, {r1, pc}, without writeback
    public void UnsupportedTransferSemanticsStayExplicit(string bytes, bool thumb)
    {
        var code = Lift(bytes, thumb);
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.NotImplemented }));
    }

    [Test]
    public void ArmStackStoreCanBePredicatedWithoutChangingTheStackPointer()
    {
        // STMIBNE sp, {r1, r4}; NOP
        var code = Lift("12008D1900F020E3");
        var branch = Array.FindIndex(code, i => i.OpCode == OpCode.ConditionalJump);
        Assert.That(branch, Is.GreaterThanOrEqualTo(0));
        Assert.That(code.Skip(branch).Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.ConditionalJump, OpCode.Move, OpCode.Move, OpCode.Nop }));
        Assert.That(code[branch].Operands[0], Is.SameAs(code[^1]));
        Assert.That(((StackOffset)code[branch + 1].Operands[0]).Offset, Is.EqualTo(4));
        Assert.That(((StackOffset)code[branch + 2].Operands[0]).Offset, Is.EqualTo(8));
    }

    [Test]
    public void SingleRegisterDecrementAfterStillMovesTheStackPointerDown()
    {
        // STMDA sp!, {r1} stores at old SP, then subtracts one word.
        var code = Lift("02002DE8");
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.ShiftStack }));
        Assert.That(((StackOffset)code[0].Operands[0]).Offset, Is.Zero);
        Assert.That(((Immediate)code[1].Operands[0]).Value, Is.EqualTo(-4));
    }


    [Test]
    public void NeonQImmediateAndVst1DoubleRegisterWritebackAreLowered()
    {
        // Exact ARM bytes observed in Free Fire 1.62.2 Player.TakeDamage:
        // vmov.i32 q8, #0 ; vst1.64 {d16,d17}, [r0]!
        var code = Lift("5000C0F2CD0A40F4");

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.Move, OpCode.Move, OpCode.Move, OpCode.Add }));
        Assert.That(((Register)code[0].Operands[0]).Name, Is.EqualTo("d16"));
        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo("d17"));
        Assert.That(code[0].OperandWidth, Is.EqualTo(64));
        Assert.That(code[1].OperandWidth, Is.EqualTo(64));
        Assert.That(code[2].MemoryAccessSize, Is.EqualTo(8));
        Assert.That(code[3].MemoryAccessSize, Is.EqualTo(8));
        Assert.That(code[2].Operands[0], Is.TypeOf<MemoryOperand>());
        Assert.That(code[3].Operands[0], Is.TypeOf<MemoryOperand>());
        Assert.That(((MemoryOperand)code[2].Operands[0]).Addend, Is.Zero);
        Assert.That(((MemoryOperand)code[3].Operands[0]).Addend, Is.EqualTo(8));
        Assert.That(((Register)code[4].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Immediate)code[4].Operands[2]).Value, Is.EqualTo(16));
    }


    [Test]
    public void PcIndexedLoadPreservesRuntimeMemoryReads()
    {
        // mov r3, #0x20; ldr r3, [pc, r3]; ldr r3, [r3]
        var code = Lift(Convert.ToHexString(new byte[] { 0x20, 0x30, 0xA0, 0xE3, 0x03, 0x30, 0x9F, 0xE7, 0x00, 0x30, 0x93, 0xE5 }));

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.Move, OpCode.Move }));

        var indexedLoad = (MemoryOperand)code[1].Operands[1];
        Assert.That(indexedLoad.IsConstant, Is.True);
        Assert.That(code[1].MemoryAccessSize, Is.EqualTo(4));

        var indirectLoad = (MemoryOperand)code[2].Operands[1];
        Assert.That(indirectLoad.IsConstant, Is.False);
        Assert.That(code[2].MemoryAccessSize, Is.EqualTo(4));
    }

    [Test]
    public void FreeFire1622AckBitSetterGroupsItsThreeLsInstructions()
    {
        // Exact ARMv7 bytes through the final ACK-bit move. The return epilogue is omitted
        // because this isolated lifter test has no application return-type metadata.
        var code = Lift("1F0052E31F0002920120A093321081910100A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var returnValueMove = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r0" }
            && instruction.Operands[1] is Register { Name: "r1" });

        Assert.That(guards, Has.Length.EqualTo(1));
        Assert.That(guards[0].Operands[0], Is.SameAs(returnValueMove));
    }

    [Test]
    public void FreeFire1622AckBitSetterUsesTheComplementOfTheUnsignedLsCondition()
    {
        // Exact Free Fire 1.62.2 addAckBits body.
        var code = Lift("1F0052E31F0002920120A093321081910100A0E1");

        var notCarry = code.Single(instruction =>
            instruction.OpCode == OpCode.Not
            && instruction.Operands[1] is Register { Name: "C" });
        var lsCondition = code.Single(instruction =>
            instruction.OpCode == OpCode.Or
            && Equals(instruction.Operands[1], notCarry.Destination)
            && instruction.Operands[2] is Register { Name: "Z" });
        var skipCondition = code.Single(instruction =>
            instruction.OpCode == OpCode.Not
            && Equals(instruction.Operands[1], lsCondition.Destination));
        var guard = code.Single(instruction => instruction.OpCode == OpCode.ConditionalJump);

        // ARM LS is (!C || Z). The synthetic branch must skip the body when LS is false.
        Assert.That(guard.Operands[1], Is.EqualTo(skipCondition.Destination));
    }

    [Test]
    public void FreeFire1622AckBitCheckerPreservesHiAndNeEarlyReturnGuards()
    {
        // Exact 36-byte Free Fire 1.62.2 GCommon.UDPReliableTracking::checkAckBits body.
        // Injected bool metadata lets the isolated lifter represent both BX LR returns.
        MC2ILApi.ResetInternalState();
        var appContext = TestGameLoader.LoadSimple2019Game();
        var types = appContext.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "checkAckBits",
            types.SystemBooleanType,
            MethodAttributes.Private,
            [types.SystemUInt32Type, types.SystemInt32Type]);

        var code = Lift("0000A0E31F0052E31EFF2F811F0002E20120A0E3120001E0000050E3010000131EFF2FE1", method);
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var returns = code.Where(instruction => instruction.OpCode == OpCode.Return).ToArray();

        Assert.That(guards, Has.Length.EqualTo(2));
        Assert.That(returns, Has.Length.EqualTo(2));

        // BXHI LR exits on HI; its false path continues at the first AND instruction.
        var firstReturnIndex = Array.IndexOf(code, returns[0]);
        Assert.That(firstReturnIndex, Is.GreaterThanOrEqualTo(0));
        Assert.That(guards[0].Operands[0], Is.SameAs(code[firstReturnIndex + 1]));

        // MOVWNE's false path reaches the actual BX LR epilogue.
        Assert.That(guards[1].Operands[0], Is.SameAs(returns[1]));

        // NE is !Z. The branch skips that body when NE is false, so its condition is !(!Z).
        var outerNot = code.Single(instruction =>
            instruction.OpCode == OpCode.Not
            && instruction.Destination is Register destination
            && destination.Equals(guards[1].Operands[1]));
        var innerNot = code.Single(instruction =>
            instruction.OpCode == OpCode.Not
            && instruction.Destination is Register destination
            && destination.Equals(outerNot.Operands[1]));
        Assert.That(innerNot.Operands[1], Is.EqualTo(new Register(null, "Z")));
    }

    [Test]
    public void AdjacentDifferentArmConditionsStartSeparatePredicationGroups()
    {
        // cmp r0, #0 ; moveq r1, #1 ; addne r2, r2, #1 ; movne r3, r4 ; mov r5, r6
        var code = Lift("000050E30110A003012082120430A0110650A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var unconditionalMove = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r5" });

        Assert.That(guards, Has.Length.EqualTo(2));

        // The EQ group's skip target must enter the NE condition prelude, not its body.
        var neEntry = guards[0].Operands[0] as Instruction;
        Assert.That(neEntry, Is.Not.Null);
        Assert.That(neEntry!.OpCode, Is.EqualTo(OpCode.Not));
        var neEntryIndex = Array.IndexOf(code, neEntry);
        Assert.That(Array.IndexOf(code, guards[1]), Is.GreaterThan(neEntryIndex));
        Assert.That(guards[1].Operands[0], Is.SameAs(unconditionalMove));
    }

    [Test]
    public void ConsecutiveSameConditionInstructionsShareOneGuardWhenFlagsAreStable()
    {
        // cmp r0, #0 ; moveq r1, #1 ; addeq r2, r2, #1 ; mov r3, r4
        var code = Lift("000050E30110A003012082020430A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var fallthrough = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r3" });

        Assert.That(guards, Has.Length.EqualTo(1));
        Assert.That(guards[0].Operands[0], Is.SameAs(fallthrough));
    }

    [Test]
    public void PredicationGroupEndsAfterAnInstructionThatUpdatesFlags()
    {
        // cmp r0, #0 ; moveq r1, #1 ; addeqs r2, r2, #1 ; moveq r3, r4 ; mov r5, r6
        var code = Lift("000050E30110A003012092020430A0010650A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var postAddPredicate = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r3" });
        var unconditionalMove = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r5" });

        Assert.That(guards, Has.Length.EqualTo(2));

        // The branch target is the next native instruction's entry point. Since that
        // instruction is predicated too, its entry begins with the condition prelude
        // (Not) followed by its own guard, not with the Move body.
        var postAddEntry = guards[0].Operands[0] as Instruction;
        Assert.That(postAddEntry, Is.Not.Null);
        Assert.That(postAddEntry!.OpCode, Is.EqualTo(OpCode.Not));
        var postAddEntryIndex = Array.IndexOf(code, postAddEntry);
        Assert.That(code[postAddEntryIndex + 1], Is.SameAs(guards[1]));
        Assert.That(Array.IndexOf(code, postAddPredicate), Is.GreaterThan(Array.IndexOf(code, guards[1])));
        Assert.That(guards[1].Operands[0], Is.SameAs(unconditionalMove));
    }

    [Test]
    public void TerminalPredicatedGroupIsExplicitlyUnsupportedInsteadOfIndexingPastBody()
    {
        // moveq r1, #1 ; addeq r2, r2, #1, with no decoded in-method fallthrough.
        // The lifter must not read native[native.Count] or emit the group unconditionally.
        var code = Lift("0110A00301208202");

        Assert.That(code.Select(instruction => instruction.OpCode),
            Is.EqualTo(new[] { OpCode.Not, OpCode.ConditionalJump, OpCode.Move, OpCode.NotImplemented }));
        Assert.That(code[1].Operands[0], Is.SameAs(code[^1]));
    }

    [Test]
    public void PredicationGroupStopsBeforeAnInstructionTargetedByAnInternalBranch()
    {
        // cmp r0, #0 ; b 0x100c ; moveq r1, #1 ; addeq r2, r2, #1 ; mov r3, r4
        // The raw byte slice is attached by Lift(), so the branch is resolved as internal.
        var code = Lift("000050E3000000EA0110A003012082020430A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var branchTarget = code.Single(instruction =>
            instruction.OpCode == OpCode.Add
            && instruction.Operands[0] is Register { Name: "r2" });
        var fallthrough = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r3" });

        Assert.That(guards, Has.Length.EqualTo(2));

        // The internal branch enters the Add's predication prelude. It must not jump
        // past the condition evaluation directly into the Add body.
        var branchTargetEntry = guards[0].Operands[0] as Instruction;
        Assert.That(branchTargetEntry, Is.Not.Null);
        Assert.That(branchTargetEntry!.OpCode, Is.EqualTo(OpCode.Not));
        var branchTargetEntryIndex = Array.IndexOf(code, branchTargetEntry);
        Assert.That(code[branchTargetEntryIndex + 1], Is.SameAs(guards[1]));
        Assert.That(Array.IndexOf(code, branchTarget), Is.GreaterThan(Array.IndexOf(code, guards[1])));
        Assert.That(guards[1].Operands[0], Is.SameAs(fallthrough));
    }

    private static Instruction[] Lift(string bytes, bool thumb = false)
        => Lift(bytes, new SyntheticMethod(thumb));

    private static Instruction[] Lift(string bytes, MethodAnalysisContext method)
    {
        var rawBytes = Convert.FromHexString(bytes);
        method.RawBytes = new MC2IL.Core.BinarySlice(rawBytes);
        var thumb = (method.UnderlyingPointer & 1) != 0;
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(thumb ? ArmDisassembleMode.Thumb : ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var instructions = disassembler.Iterate(rawBytes, 0x1000).ToList();
        return new ArmV7InstructionSet.Lifter(method, instructions).Lift().ToArray();
    }
}



public class ArmV7WriteBarrierDetectionTests
{
    private static ulong[] Find(string hex)
        => MC2IL.Core.Il2CppApiFunctions.ArmV7KeyFunctionAddresses.FindWriteBarrierCallsForTesting(
            Decode(hex), 0x1000);

    private static System.Collections.Generic.List<ArmInstruction> Decode(string hex)
    {
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        return disassembler.Iterate(Convert.FromHexString(hex), 0x1000).ToList();
    }

    [Test]
    public void DetectsBarrierWhenFieldStorePrecedesAddressSetup()
    {
        // str r1, [r4, #4]; add r0, r4, #4; bl 0x2000; bx lr
        var targets = Find("041084E5040084E2FC0300EB1EFF2FE1");
        Assert.That(targets, Is.EqualTo(new[] { 0x2000UL }));
    }

    [Test]
    public void DetectsBarrierWhenAddressSetupPrecedesFieldStore()
    {
        // add r0, r4, #4; str r1, [r4, #4]; bl 0x2000; bx lr
        var targets = Find("040084E2041084E5FC0300EB1EFF2FE1");
        Assert.That(targets, Is.EqualTo(new[] { 0x2000UL }));
    }

    [Test]
    public void FollowsSimpleRegisterAliasWhenComparingTheStoredSlot()
    {
        // mov r5, r4; str r1, [r4, #4]; add r0, r5, #4; bl 0x2000; bx lr
        var targets = Find("0450A0E1041084E5040085E2FB0300EB1EFF2FE1");
        Assert.That(targets, Is.EqualTo(new[] { 0x2000UL }));
    }

    [Test]
    public void RejectsWhenPassedAddressDoesNotMatchStoredSlot()
    {
        // str r1, [r4, #4]; add r0, r4, #8; bl 0x2000; bx lr
        var targets = Find("041084E5080084E2FC0300EB1EFF2FE1");
        Assert.That(targets, Is.Empty);
    }

    [Test]
    public void RejectsStackLocalStores()
    {
        // str r1, [sp, #4]; add r0, sp, #4; bl 0x2000; bx lr
        var targets = Find("04108DE504008DE2FC0300EB1EFF2FE1");
        Assert.That(targets, Is.Empty);
    }

    [Test]
    public void DoesNotCarryStoreEvidenceAcrossUnconditionalBranch()
    {
        // str r1, [r4, #4]; b next-block; add r0, r4, #4; bl 0x2000; bx lr
        var targets = Find("041084E5000000EA040084E2FB0300EB1EFF2FE1");
        Assert.That(targets, Is.Empty);
    }

    [Test]
    public void DeduplicatesRepeatedCallsToTheSameTargetWithinOneBody()
    {
        // Two independent reference-store/barrier sequences call the same helper.
        var targets = Find(
            "041084E5040084E2FC0300EB" +
            "080084E2081084E5080084E2F80300EB1EFF2FE1");

        Assert.That(targets, Is.EqualTo(new[] { 0x2000UL }));
    }

    [Test]
    public void RejectsWhenValueArgumentNoLongerMatchesStoredReference()
    {
        // Store r1, overwrite the value argument with r2, then call the candidate.
        var targets = Find("041084E50210A0E1040084E2FB0300EB1EFF2FE1");
        Assert.That(targets, Is.Empty);
    }

}
