using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7PostIndexedRegisterWritebackTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x00C2E350;
    }

    private static (ArmInstruction Native, Instruction[] Lifted) Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x00C2E3C0).ToArray();

        // These real instructions are EQ-predicated. Keep a following unconditional
        // NOP in the fixture so the lifter has a valid in-method fallthrough label.
        Assert.That(native, Has.Length.EqualTo(2));
        Assert.That(native[1].Id, Is.EqualTo(ArmInstructionId.ARM_INS_NOP));
        return (native[0], new ArmV7InstructionSet.Lifter(method, native.ToList()).Lift().ToArray());
    }

    [Test]
    public void StrdPostIndexedRegisterOffsetStoresAliasedBaseBeforeSubtractWriteback()
    {
        // Exact Free Fire 1.62.2 bytes from PlayerAttributes::GetSpeedByType:
        // 0x00C2E3C0: strdeq r0, r1, [r0], -ip
        var (native, lifted) = Lift("FC01000000F020E3");

        Assert.That(native.Id, Is.EqualTo(ArmInstructionId.ARM_INS_STRD));
        Assert.That(native.Details.WriteBack, Is.True);
        Assert.That(native.Details.Operands, Has.Length.EqualTo(4));
        Assert.That(native.Details.Operands[3].Type, Is.EqualTo(ArmOperandType.Register));
        Assert.That(native.Details.Operands[3].Register.Name, Is.EqualTo("ip"));
        Assert.That(native.Details.Operands[3].IsSubtracted, Is.True);

        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var offsetSnapshot = lifted.First(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register destination
            && destination.Name.StartsWith("armDoublewordWritebackOffset", StringComparison.Ordinal));
        Assert.That(((Register)offsetSnapshot.Operands[1]).Name, Is.EqualTo("ip"));

        var stores = lifted.Where(i => i.OpCode == OpCode.Move
            && i.Operands[0] is MemoryOperand).ToArray();
        Assert.That(stores, Has.Length.EqualTo(2));
        var lowAddress = (MemoryOperand)stores[0].Operands[0];
        var highAddress = (MemoryOperand)stores[1].Operands[0];
        Assert.That(((Register)lowAddress.Base!).Name, Does.StartWith("armDoublewordBase"));
        Assert.That(((Register)highAddress.Base!).Name, Is.EqualTo(((Register)lowAddress.Base!).Name));
        Assert.That(lowAddress.Addend, Is.Zero);
        Assert.That(highAddress.Addend, Is.EqualTo(4));
        Assert.That(((Register)stores[0].Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)stores[1].Operands[1]).Name, Is.EqualTo("r1"));
        Assert.That(stores.All(i => i.MemoryAccessSize == 4 && i.OperandWidth == 32), Is.True);

        var writeback = lifted.First(i => i.OpCode == OpCode.Subtract
            && i.Operands[0] is Register destination && destination.Name == "r0");
        Assert.That(((Register)writeback.Operands[1]).Name, Is.EqualTo(((Register)lowAddress.Base!).Name));
        Assert.That(((Register)writeback.Operands[2]).Name, Is.EqualTo(((Register)offsetSnapshot.Operands[0]).Name));
    }

    [Test]
    public void StrhPostIndexedRegisterOffsetStoresAliasedBaseBeforeSubtractWriteback()
    {
        // Exact Free Fire 1.62.2 bytes from PlayerAttributes::GetSpeedByType:
        // 0x00C2E3D0: strheq r0, [r0], -r8
        var (native, lifted) = Lift("B803000000F020E3");

        Assert.That(native.Id, Is.EqualTo(ArmInstructionId.ARM_INS_STRH));
        Assert.That(native.Details.WriteBack, Is.True);
        Assert.That(native.Details.Operands, Has.Length.EqualTo(3));
        Assert.That(native.Details.Operands[2].Type, Is.EqualTo(ArmOperandType.Register));
        Assert.That(native.Details.Operands[2].Register.Name, Is.EqualTo("r8"));
        Assert.That(native.Details.Operands[2].IsSubtracted, Is.True);

        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var offsetSnapshot = lifted.First(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register destination
            && destination.Name.StartsWith("armMemoryWritebackOffset", StringComparison.Ordinal));
        Assert.That(((Register)offsetSnapshot.Operands[1]).Name, Is.EqualTo("r8"));

        var store = lifted.First(i => i.OpCode == OpCode.Move && i.Operands[0] is MemoryOperand);
        var address = (MemoryOperand)store.Operands[0];
        Assert.That(((Register)address.Base!).Name, Is.EqualTo("r0"));
        Assert.That(((Register)store.Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(store.MemoryAccessSize, Is.EqualTo(2));
        Assert.That(store.OperandWidth, Is.EqualTo(32));

        var writeback = lifted.First(i => i.OpCode == OpCode.Subtract
            && i.Operands[0] is Register destination && destination.Name == "r0");
        Assert.That(((Register)writeback.Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)writeback.Operands[2]).Name, Is.EqualTo(((Register)offsetSnapshot.Operands[0]).Name));
    }
    [TestCase("F4100000", "r4")]
    [TestCase("F0120000", "r0")]
    public void StrdPlayerUpdateBuffOddRegisterPairRemainsExplicitlyUnsupported(
        string bytes, string offsetRegister)
    {
        // Exact Free Fire 1.62.2 bytes from Player::UpdateBuffBehaivor:
        // STRD r1,r2,[r0],-r4 and STRD r1,r2,[r0],-r0.
        // A32 STRD requires Rt to be even-numbered and not R14. Rt=r1 is
        // architecturally UNPREDICTABLE, so the lifter must not invent semantics.
        var (native, lifted) = Lift(bytes + "00F020E3");

        Assert.That(native.Id, Is.EqualTo(ArmInstructionId.ARM_INS_STRD));
        Assert.That(native.Details.WriteBack, Is.True);
        Assert.That(native.Details.Operands, Has.Length.EqualTo(4));
        Assert.That(native.Details.Operands[0].Register.Name, Is.EqualTo("r1"));
        Assert.That(native.Details.Operands[1].Register.Name, Is.EqualTo("r2"));
        Assert.That(native.Details.Operands[3].Register.Name, Is.EqualTo(offsetRegister));
        Assert.That(native.Details.Operands[3].IsSubtracted, Is.True);

        var unsupported = lifted.Where(i => i.OpCode == OpCode.NotImplemented).ToArray();
        Assert.That(unsupported, Has.Length.EqualTo(1));
        Assert.That(unsupported[0].Operands[0], Is.TypeOf<StringLiteral>());
        Assert.That(((StringLiteral)unsupported[0].Operands[0]).Value,
            Does.Contain("ARMv7[ARM_INS_STRD]"));
        Assert.That(lifted.Any(i => i.Operands.Any(operand => operand is MemoryOperand)), Is.False,
            "No guessed memory stores may be emitted for an architecturally UNPREDICTABLE STRD pair.");
    }

    [TestCase("D8020000", "r8")]
    [TestCase("DC070000", "ip")]
    public void LdrdPostIndexedRegisterOffsetAllowsBaseToAliasFirstDestination(
        string bytes, string offsetRegister)
    {
        // Exact Free Fire 1.62.2 bytes from Player::UpdateBuffBehaivor:
        // LDRD r0,r1,[r0],-r8 and LDRD r0,r1,[r0],-ip.
        // A32 permits Rn == Rt here; Rn must differ from Rt2, and Rm
        // must differ from both Rt and Rt2. Writeback occurs after both loads.
        // The LDRD is EQ-predicated; include an unconditional NOP to
        // provide a valid in-method fallthrough for the predicate group.
        var (native, lifted) = Lift(bytes + "00F020E3");

        Assert.That(native.Id, Is.EqualTo(ArmInstructionId.ARM_INS_LDRD));
        Assert.That(native.Details.WriteBack, Is.True);
        Assert.That(native.Details.Operands, Has.Length.EqualTo(4));
        Assert.That(native.Details.Operands[0].Register.Name, Is.EqualTo("r0"));
        Assert.That(native.Details.Operands[1].Register.Name, Is.EqualTo("r1"));
        Assert.That(native.Details.Operands[2].Memory.Base.Name, Is.EqualTo("r0"));
        Assert.That(native.Details.Operands[3].Register.Name, Is.EqualTo(offsetRegister));
        Assert.That(native.Details.Operands[3].IsSubtracted, Is.True);
        Assert.That(lifted.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var offsetSnapshot = lifted.First(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register destination
            && destination.Name.StartsWith("armDoublewordWritebackOffset", StringComparison.Ordinal));
        Assert.That(((Register)offsetSnapshot.Operands[1]).Name, Is.EqualTo(offsetRegister));

        var baseSnapshot = lifted.First(i => i.OpCode == OpCode.Move
            && i.Operands[0] is Register destination
            && destination.Name.StartsWith("armDoublewordBase", StringComparison.Ordinal));
        var loads = lifted.Where(i => i.OpCode == OpCode.Move && i.Operands[1] is MemoryOperand).ToArray();
        Assert.That(loads, Has.Length.EqualTo(2));
        Assert.That(((Register)loads[0].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)loads[1].Operands[0]).Name, Is.EqualTo("r1"));
        var low = (MemoryOperand)loads[0].Operands[1];
        var high = (MemoryOperand)loads[1].Operands[1];
        Assert.That(((Register)low.Base!).Name, Is.EqualTo(((Register)baseSnapshot.Operands[0]).Name));
        Assert.That(((Register)high.Base!).Name, Is.EqualTo(((Register)baseSnapshot.Operands[0]).Name));
        Assert.That(low.Addend, Is.Zero);
        Assert.That(high.Addend, Is.EqualTo(4));
        Assert.That(loads.All(i => i.MemoryAccessSize == 4 && i.OperandWidth == 32), Is.True);

        var writeback = lifted.First(i => i.OpCode == OpCode.Subtract
            && i.Operands[0] is Register destination && destination.Name == "r0");
        Assert.That(((Register)writeback.Operands[1]).Name, Is.EqualTo(((Register)baseSnapshot.Operands[0]).Name));
        Assert.That(((Register)writeback.Operands[2]).Name, Is.EqualTo(((Register)offsetSnapshot.Operands[0]).Name));
    }

}
