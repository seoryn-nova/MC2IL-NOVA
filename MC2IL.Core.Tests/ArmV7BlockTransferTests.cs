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

    private sealed class SyntheticVoidMethod(ApplicationAnalysisContext app)
        : MethodAnalysisContext(null, app.SystemTypes.SystemObjectType)
    {
        private readonly ApplicationAnalysisContext _app = app;

        public override ulong UnderlyingPointer => 0x1000UL;
        public override string DefaultName => "SyntheticVoidMethod";
        public override TypeAnalysisContext DefaultReturnType => _app.SystemTypes.SystemVoidType;
        public override MethodAttributes DefaultAttributes => MethodAttributes.Private | MethodAttributes.Static;
        public override MethodImplAttributes DefaultImplAttributes => MethodImplAttributes.Managed;
    }

    private sealed class SyntheticMethodAtAddress(ulong address, ApplicationAnalysisContext app)
        : MethodAnalysisContext(null, app.SystemTypes.SystemObjectType)
    {
        private readonly ApplicationAnalysisContext _app = app;

        public override ulong UnderlyingPointer => address;
        public override string DefaultName => "SyntheticVoidMethodAtAddress";
        public override TypeAnalysisContext DefaultReturnType => _app.SystemTypes.SystemVoidType;
        public override MethodAttributes DefaultAttributes => MethodAttributes.Private | MethodAttributes.Static;
        public override MethodImplAttributes DefaultImplAttributes => MethodImplAttributes.Managed;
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

    [TestCase("1200CDE8", false)] // STM sp, {r1, r4}^ (user-mode bank)
    [TestCase("02809DE8", false)] // LDM sp, {r1, pc}, without writeback
    public void UnsupportedTransferSemanticsStayExplicit(string bytes, bool thumb)
    {
        var code = Lift(bytes, thumb);
        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.NotImplemented }));
    }

    [TestCase("1CCA", true, new[] { "r2", "r3", "r4" }, new[] { 0, 4, 8 })]
    [TestCase("120086E8", false, new[] { "r1", "r4" }, new[] { 0, 4 })]
    public void RegisterBlockTransfersSnapshotBaseAndUseAscendingSlots(
        string bytes, bool thumb, string[] registers, int[] offsets)
    {
        var code = Lift(bytes, thumb);
        var isLoad = bytes == "1CCA";

        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code[0].OpCode, Is.EqualTo(OpCode.Move));
        var snapshot = (Register)code[0].Operands[0];
        Assert.That(snapshot.Name, Does.StartWith("armBlockTransferBase"));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo(isLoad ? "r2" : "r6"));

        var transfers = code.Skip(1).ToArray();
        Assert.That(transfers, Has.Length.EqualTo(registers.Length));
        Assert.That(transfers.Select(i => i.OpCode), Is.All.EqualTo(OpCode.Move));

        var memoryOperands = transfers
            .Select(i => (MemoryOperand)i.Operands[isLoad ? 1 : 0])
            .ToArray();
        Assert.That(memoryOperands.Select(m => m.Addend), Is.EqualTo(offsets));
        Assert.That(memoryOperands.All(m => m.Base is Register baseRegister
            && baseRegister.Name == snapshot.Name), Is.True);
        Assert.That(transfers.All(i => i.MemoryAccessSize == 4 && i.OperandWidth == 32), Is.True);

        if (isLoad)
            Assert.That(transfers.Select(i => ((Register)i.Operands[0]).Name), Is.EqualTo(registers));
        else
            Assert.That(transfers.Select(i => ((Register)i.Operands[1]).Name), Is.EqualTo(registers));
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
    public void VfpPushStoresDoubleRegisterAndDecrementsStackByEightBytes()
    {
        // Exact VFP prologue instruction from COWGameEntry.Restart: vpush {d8}.
        var code = Lift("028B2DED");

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.ShiftStack, OpCode.Move }));
        Assert.That(((Immediate)code[0].Operands[0]).Value, Is.EqualTo(-8));
        Assert.That(((StackOffset)code[1].Operands[0]).Offset, Is.Zero);
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("d8"));
        Assert.That(code[1].MemoryAccessSize, Is.EqualTo(8));
        Assert.That(code[1].OperandWidth, Is.EqualTo(64));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void VfpPopRestoresDoubleRegisterAndIncrementsStackByEightBytes()
    {
        // Exact VFP epilogue instruction from COWGameEntry.Restart: vpop {d8}.
        var code = Lift("028BBDEC");

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.ShiftStack }));
        Assert.That(((Register)code[0].Operands[0]).Name, Is.EqualTo("d8"));
        Assert.That(((StackOffset)code[0].Operands[1]).Offset, Is.Zero);
        Assert.That(code[0].MemoryAccessSize, Is.EqualTo(8));
        Assert.That(code[0].OperandWidth, Is.EqualTo(64));
        Assert.That(((Immediate)code[1].Operands[0]).Value, Is.EqualTo(8));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void VfpPushAndPopHandleContiguousDoubleRegisterLists()
    {
        // vpush {d8, d9}; vpop {d8, d9}
        var push = Lift("048B2DED");
        var pop = Lift("048BBDEC");

        Assert.That(((Immediate)push[0].Operands[0]).Value, Is.EqualTo(-16));
        Assert.That(push.Skip(1).Select(i => ((StackOffset)i.Operands[0]).Offset),
            Is.EqualTo(new[] { 0, 8 }));
        Assert.That(push.Skip(1).Select(i => ((Register)i.Operands[1]).Name),
            Is.EqualTo(new[] { "d8", "d9" }));
        Assert.That(push.Skip(1).All(i => i.MemoryAccessSize == 8 && i.OperandWidth == 64), Is.True);

        Assert.That(pop.Take(2).Select(i => ((Register)i.Operands[0]).Name),
            Is.EqualTo(new[] { "d8", "d9" }));
        Assert.That(pop.Take(2).Select(i => ((StackOffset)i.Operands[1]).Offset),
            Is.EqualTo(new[] { 0, 8 }));
        Assert.That(((Immediate)pop[2].Operands[0]).Value, Is.EqualTo(16));
        Assert.That(pop.Take(2).All(i => i.MemoryAccessSize == 8 && i.OperandWidth == 64), Is.True);
    }

    [Test]
    public void ExactFreeFire1622CowGameEntryRestartBodyLiftsWithoutNotImplemented()
    {
        // Exact 296-byte method range extracted from the SHA-256-pinned Free Fire
        // 1.62.2 ARMv7 libil2cpp.so at VA 0x00A183A4.
        const string hex =
            "104c2de908b08de2028b2ded0040a0e1f0009fe500008fe00000d0e5000050e30600001a" +
            "e0009fe500009fe7000090e59d36f5ebd4009fe50110a0e30010cfe7cc009fe500009fe7" +
            "000090e5bf10d0e5020011e30300000a701090e5000051e30000001a5073f5eb0000a0e3" +
            "914151ebdae7ffeb9c009fe500009fe7000090e5bf10d0e5020011e30600000a701090e5" +
            "000051e30300001a4373f5eb78009fe500009fe7000090e570109fe5483600e35c2090e5" +
            "01109fe7000091e5031082e0008a91edbf10d0e5020011e30600000a701090e5000051e3" +
            "0300001a3273f5eb3c009fe500009fe7000090e5c80af7ee5c0090e5020bc0ed0400a0e1" +
            "028bbdec104cbde886faffeaa0c8710314dd630378c87103fcdc6303b43f63038c3f6303" +
            "0cd96303dcd86303";
        var rawBytes = Convert.FromHexString(hex);
        Assert.That(rawBytes, Has.Length.EqualTo(296));

        MC2IL.Core.MC2ILApi.ResetInternalState();
        var appContext = TestGameLoader.LoadSimple2019Game();
        var method = new SyntheticMethodAtAddress(0x00A183A4UL, appContext)
        {
            RawBytes = new MC2IL.Core.BinarySlice(rawBytes)
        };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(rawBytes, 0x00A183A4).ToList();
        var code = new ArmV7InstructionSet.Lifter(method, native).Lift();

        var unsupportedInstructions = code
            .Where(i => i.OpCode == OpCode.NotImplemented)
            .Select(i => i.Operands.FirstOrDefault()?.ToString() ?? i.ToString())
            .ToArray();
        Assert.That(unsupportedInstructions, Is.Empty,
            "The exact Restart method must lift without NotImplemented after VFP stack support. Unsupported: "
            + string.Join(" | ", unsupportedInstructions));

        var stackAdjustments = code
            .Where(i => i.OpCode == OpCode.ShiftStack)
            .Select(i => ((Immediate)i.Operands[0]).Value)
            .ToArray();
        Assert.That(stackAdjustments, Does.Contain(-8));
        Assert.That(stackAdjustments, Does.Contain(8));

        var savedD8 = code.Single(i =>
            i.OpCode == OpCode.Move
            && i.Operands[0] is StackOffset
            && i.Operands[1] is Register { Name: "d8" });
        Assert.That(((StackOffset)savedD8.Operands[0]).Offset, Is.Zero);
        Assert.That(savedD8.MemoryAccessSize, Is.EqualTo(8));
        Assert.That(savedD8.OperandWidth, Is.EqualTo(64));

        var restoredD8 = code.Single(i =>
            i.OpCode == OpCode.Move
            && i.Operands[0] is Register { Name: "d8" }
            && i.Operands[1] is StackOffset);
        Assert.That(((StackOffset)restoredD8.Operands[1]).Offset, Is.Zero);
        Assert.That(restoredD8.MemoryAccessSize, Is.EqualTo(8));
        Assert.That(restoredD8.OperandWidth, Is.EqualTo(64));
    }

    [Test]
    public void PcIndexedLoadAndStorePreserveUnknownRegisterIndex()
    {
        // LDR r3, [pc, r3] and STRB r1, [pc, r0].
        // With an unknown index register, these are dynamic memory operands,
        // not unsupported instructions and not constant-folded addresses.
        var load = Lift("03309FE7");
        Assert.That(load.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move }));
        Assert.That(load.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        var loadAddress = (MemoryOperand)load[0].Operands[1];
        Assert.That(loadAddress.Base, Is.Null);
        Assert.That(((Register)loadAddress.Index!).Name, Is.EqualTo("r3"));
        Assert.That(loadAddress.Addend, Is.EqualTo(0x1008));
        Assert.That(loadAddress.Scale, Is.EqualTo(1));
        Assert.That(load[0].MemoryAccessSize, Is.EqualTo(4));
        Assert.That(load[0].OperandWidth, Is.EqualTo(32));

        var store = Lift("0010CFE7");
        Assert.That(store.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Move }));
        Assert.That(store.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        var storeAddress = (MemoryOperand)store[0].Operands[0];
        Assert.That(storeAddress.Base, Is.Null);
        Assert.That(((Register)storeAddress.Index!).Name, Is.EqualTo("r0"));
        Assert.That(storeAddress.Addend, Is.EqualTo(0x1008));
        Assert.That(storeAddress.Scale, Is.EqualTo(1));
        Assert.That(((Register)store[0].Operands[1]).Name, Is.EqualTo("r1"));
        Assert.That(store[0].MemoryAccessSize, Is.EqualTo(1));
        Assert.That(store[0].OperandWidth, Is.EqualTo(32));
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
    public void UnconditionalBranchSkipsUnreachablePredicatedCodeAndEntersTargetPrelude()
    {
        // cmp r0, #0 ; b 0x100c ; unreachable moveq r1, #1 ;
        // target: addeq r2, r2, #1 ; mov r3, r4
        // The branch must skip the unreachable MOVEQ and enter the ADD's predicate prelude.
        var code = Lift("000050E3000000EA0110A003012082020430A0E1");
        var guards = code.Where(instruction => instruction.OpCode == OpCode.ConditionalJump).ToArray();
        var branch = code.Single(instruction => instruction.OpCode == OpCode.Jump);
        var branchTarget = code.Single(instruction =>
            instruction.OpCode == OpCode.Add
            && instruction.Operands[0] is Register { Name: "r2" });
        var fallthrough = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r3" });

        Assert.That(guards, Has.Length.EqualTo(1));
        Assert.That(code.Any(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r1" }), Is.False);

        // The direct branch must target the entry prelude (NOT + guard), not the ADD body.
        var branchTargetEntry = branch.Operands[0] as Instruction;
        Assert.That(branchTargetEntry, Is.Not.Null);
        Assert.That(branchTargetEntry!.OpCode, Is.EqualTo(OpCode.Not));
        var targetEntryIndex = Array.IndexOf(code, branchTargetEntry);
        Assert.That(code[targetEntryIndex + 1], Is.SameAs(guards[0]));
        Assert.That(Array.IndexOf(code, branchTarget), Is.GreaterThan(Array.IndexOf(code, guards[0])));
        Assert.That(guards[0].Operands[0], Is.SameAs(fallthrough));
    }

    [Test]
    public void ReturnSkipsLiteralPoolAndResumesAtPendingForwardBranchTarget()
    {
        MC2IL.Core.MC2ILApi.ResetInternalState();
        var appContext = TestGameLoader.LoadSimple2019Game();
        var method = new SyntheticVoidMethod(appContext);

        // cmp r0, #0; beq 0x1010; pop {pc}; literal-pool word;
        // target: mov r0, #2; pop {pc}; trailing adjacent code/data.
        // The words at 0x100C and 0x1018 decode as valid MOVs but must not be lifted.
        var code = Lift("000050E30100000A0080BDE80100A0E30200A0E30080BDE80300A0E3", method);

        var returnValueMoves = code.Where(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r0" }).ToArray();

        Assert.That(returnValueMoves, Has.Length.EqualTo(1));
        Assert.That(returnValueMoves[0].Operands[1], Is.EqualTo(new Immediate(2)));

        var branch = code.Single(instruction => instruction.OpCode == OpCode.ConditionalJump);
        Assert.That(branch.Operands[0], Is.SameAs(returnValueMoves[0]));
        Assert.That(code.Count(instruction => instruction.OpCode == OpCode.Return), Is.EqualTo(2));
    }

    [Test]
    public void ForwardBranchCanSkipBlockThatIsLaterReachedByBackwardLoopBranch()
    {
        MC2IL.Core.MC2ILApi.ResetInternalState();
        var appContext = TestGameLoader.LoadSimple2019Game();
        var method = new SyntheticVoidMethod(appContext);

        // cmp r0, #0; b 0x1010; skipped mov r1, #1; mov r3, r4;
        // loop condition: cmp r2, #3; blt 0x1008; pop {pc}.
        // The entry branch skips the loop body, but the later back-edge reaches it.
        var code = Lift(
            "000050E3" +
            "010000EA" +
            "0110A0E3" +
            "0430A0E1" +
            "030052E3" +
            "FBFFFFBA" +
            "0080BDE8",
            method);

        var jumps = code.Where(instruction => instruction.OpCode == OpCode.Jump).ToArray();
        var backwardBranch = code.Single(instruction => instruction.OpCode == OpCode.ConditionalJump);
        var loopBody = code.Single(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands[0] is Register { Name: "r1" });

        Assert.That(jumps, Has.Length.EqualTo(2));
        Assert.That(jumps[0].Operands[0], Is.InstanceOf<Instruction>());
        Assert.That(backwardBranch.Operands[0], Is.SameAs(loopBody));

        // The loop body is emitted after the condition/exit block. Its natural fallthrough
        // must become an explicit jump back to the already-emitted condition block.
        Assert.That(jumps[1].Operands[0], Is.SameAs(jumps[0].Operands[0]));
        Assert.That(code.Any(instruction => instruction.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Count(instruction => instruction.OpCode == OpCode.Return), Is.EqualTo(1));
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


/// <summary>
/// Regression coverage using native ARM code bytes extracted from the exact Free Fire 1.62.2
/// libil2cpp.so / global-metadata.dat pair. Metadata methodIndex values were resolved through
/// the mscorlib method-pointer table and bounded with the binary's .ARM.exidx entries.
/// These are negative target-binary fixtures: the sampled compiled reference-field anchors
/// contain no direct write-barrier helper call.
/// </summary>
public class ArmV7WriteBarrierFreeFire1622BinaryAnchorTests
{
    private static ulong[] Find(string hex)
    {
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var body = disassembler.Iterate(Convert.FromHexString(hex), 0x1000).ToList();
        return MC2IL.Core.Il2CppApiFunctions.ArmV7KeyFunctionAddresses
            .FindWriteBarrierCallsForTesting(body, 0x1000);
    }

    [Test]
    public void CompiledFreeFire1622CorlibAnchorsDoNotExposeAWriteBarrierCall()
    {
        // The source binary hashes are recorded in the PR validation notes.
        // Each fixture is the complete .ARM.exidx-bounded body for the method listed.
        var anchors = new (string Name, string Hex)[]
        {
            ("System.Exception::set_Source @ 0x23EF1D8",
             "30482DE908B08DE20050A0E1A0009FE50140A0E100008FE00000D0E5000050E30600001A8C009FE500009FE7000090E510DB8DEB80009FE50110A0E30010CFE7000055E30100001A0000A0E33C818EEB0500A0E10010A0E367C200EB000054E3084085153088BD1850009FE500009FE7000090E5F3BA8EEB0040A0E140009FE50020A0E300009FE7001090E50400A0E1C82109EB2C009FE50010A0E300009FE7002090E50400A0E1FA808EEB0FE0A0E195618FEA7FFFD401247FCC0157FFD4019491C901505BCB01B47ECC01"),
            ("System.Threading.ExecutionContext::.ctor @ 0x2F3C538",
             "30482DE908B08DE20050A0E10140A0E1000055E30100001A0000A0E364A80DEB0500A0E10010A0E39B8DD3EB2C4085E53088BDE8"),
            ("System.Threading.ExecutionContext::.ctor @ 0x2F3C56C",
             "30482DE908B08DE20040A0E10150A0E1000054E30100001A0000A0E357A80DEB0C0095E5600090E5201090E50400A0E1002091E53048BDE812FF2FE1"),
            ("System.Threading.ExecutionContext::.ctor @ 0x2F3C5A8",
             "30482DE908B08DE20040A0E10150A0E1000054E30100001A0000A0E348A80DEB0C0095E5600090E5201090E50400A0E1002091E53048BDE812FF2FE1"),
            ("System.Threading.ExecutionContext::set_SecurityContext @ 0x2F3C630",
             "F04B2DE918B08DE210D04DE20240A0E10080A0E10C0094E50160A0E1600090E5285090E5BE00D5E5010010E30100001A0500A0E126A80DEB0600A0E10510A0E13BA80DEB0070A0E3000050E33F00000A000058E30100001A0000A0E316A80DEB0C0094E5600090E5285090E52C0090E5009090E5BE00D5E5010010E30100001A0500A0E112A80DEB0600A0E10510A0E12AA80DEB0C1094E5602091E5001090E50800A0E12C2092E539FF2FE1010050E32600001A000058E30100001A0000A0E3FDA70DEB0C0094E50610A0E1600090E5302090E50800A0E1003092E533FF2FE10060A0E1000058E30100001A0000A0E3F1A70DEB0C0094E50810A0E10620A0E1600090E5343090E508008DE2007093E537FF2FE108009DE50C109DE503008DE80C0094E5600090E5384090E5BE00D4E5010010E30100001A0400A0E1E4A70DEB0D10A0E10400A0E1FFA70DEB0070A0E10700A0E118D04BE2F08BBDE8"),
            ("System.Threading.CancellationTokenSource::Register @ 0x33111F4",
             "F04D2DE918B08DE20250A0E10040A0E10C0095E50160A0E1600090E5287090E5BE00D7E5010010E30100001A0700A0E105DA0BEB0600A0E10710A0E108DA0BEB000050E33000000A000054E30100001A0000A0E3F9D90BEB0C0095E5600090E5287090E52C0090E5008090E5BE00D7E5010010E30100001A0700A0E1F2D90BEB0600A0E10710A0E10DDA0BEB0C1095E5602091E5001090E50400A0E12C2092E538FF2FE1010050E31700001A000054E30100001A0000A0E3E0D90BEB0C0095E50610A0E1600090E5302090E50400A0E1003092E533FF2FE10060A0E1000054E30100001A0000A0E3D4D90BEB0C0095E50610A0E1600090E5342090E50400A0E1003092E5F04DBDE813FF2FE10000A0E3F08DBDE8"),
            ("System.Threading.Tasks.Task::.ctor @ 0x33115B0",
             "F04D2DE918B08DE20080A0E118019FE50250A0E10160A0E100008FE00000D0E5000050E30600001A00019FE500009FE7000090E524D90BEBF4009FE50110A0E30010CFE7000056E32400000A0C0095E5600090E5287090E5BE00D7E5010010E30100001A0700A0E108D90BEB0600A0E10710A0E10BD90BEB000050E31600000A000058E30100001A0000A0E3FCD80BEB0C0095E5600090E5287090E5440090E5004090E5BE00D7E5010010E30100001A0700A0E1F5D80BEB0600A0E10710A0E110D90BEB0C1095E5602091E5001090E50800A0E1442092E534FF2FE1F08DBDE850009FE500009FE7000090E5F9D80BEB0040A0E140009FE50020A0E300009FE7001090E50400A0E1B498CCEB2C009FE50010A0E300009FE7002090E50400A0E1EFD80BEB0FE0A0E1F0D80BEAB738E3001494DC008F38E300446DD7004850D4003093DC00"),
            ("System.Threading.Tasks.Task::ContinueWith @ 0x3311824",
             "F04D2DE918B08DE208D04DE20260A0E10040A0E10380A0E10170A0E1000054E304608DE500708DE50100001A0000A0E376D80BEB0C0098E50710A0E10620A0E1600090E5483090E50400A0E1005093E535FF2FE10010A0E10000A0E3010051E31000001A0C0098E5600090E5141090E50D00A0E15451DFEB0060A0E1000054E30100001A0000A0E360D80BEB0C0098E50610A0E1600090E5442090E50400A0E1003092E533FF2FE118D04BE2F08DBDE8"),
            ("System.Threading.Tasks.Task::ContinueWith @ 0x33118D4",
             "F04B2DE918B08DE208D04DE20050A0E16C029FE50360A0E10290A0E100008FE00170A0E10000D0E5000050E30600001A50029FE500009FE7000090E559D80BEB44029FE50110A0E30010CFE70C0096E5600090E5504090E5BE00D4E5010010E30100001A0400A0E13FD80BEB0700A0E10410A0E142D80BEB0040A0E1000055E30100001A0000A0E334D80BEB0C0096E5000054E3600090E50700000A4C3090E50500A0E10410A0E10920A0E100C093E518D04BE2F04BBDE81CFF2FE1543090E50500A0E10710A0E10920A0E1004093E534FF2FE1B4019FE500009FE7001090E50700A0E126D80BEB0080A0E10C0096E5000058E3600090E54000000A584090E5BE00D4E5010010E30100001A0400A0E115D80BEB5C0094E5000090E5000050E31C00001A0C0096E5600090E5604090E5BE00D4E5010010E30100001A0400A0E109D80BEB0400A0E119D80BEB0070A0E10C0096E50010A0E3600090E5643090E55C2090E50700A0E1004093E534FF2FE10C0096E5600090E5584090E5BE00D4E5010010E30100001A0400A0E1F6D70BEB5C0094E5007080E50C0096E5600090E5584090E5BE00D4E5010010E30100001A0400A0E1ECD70BEB5C0094E5000055E3004090E50100001A0000A0E3E3D70BEB0C0096E50810A0E10920A0E10430A0E1600090E5680090E5007090E500008DE50500A0E137FF2FE118D04BE2F08BBDE8704090E5BE00D4E5010010E30100001A0400A0E1D4D70BEB0400A0E1E4D70BEB0080A0E10C0096E50010A0E3600090E5743090E56C2090E50800A0E1004093E534FF2FE1000055E30100001A0000A0E3C2D70BEB0C0096E50710A0E10920A0E10830A0E1600090E5780090E5006090E500008DE50500A0E136FF2FE118D04BE2F08BBDE89035E300F090DC006435E300F45ADA00")
        };

        foreach (var anchor in anchors)
            Assert.That(Find(anchor.Hex), Is.Empty,
                $"The compiled target body {anchor.Name} contains no matching direct write-barrier call.");
    }
}
