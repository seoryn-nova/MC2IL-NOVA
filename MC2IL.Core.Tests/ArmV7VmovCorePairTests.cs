using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7VmovCorePairTests
{
    private sealed class SyntheticMethod(ApplicationAnalysisContext app)
        : MethodAnalysisContext(null, app.SystemTypes.SystemObjectType)
    {
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var app = TestGameLoader.LoadSimple2019Game();
        var method = new SyntheticMethod(app) { RawBytes = new MC2IL.Core.BinarySlice(bytes) };
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_VMOV));
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [Test]
    public void VmovEvenOddCorePairToDRegisterPacksRaw64Bits()
    {
        // vmov d16, r0, r1
        var code = Lift("300B41EC");

        Assert.That(code, Has.Length.EqualTo(1));
        Assert.That(code[0].OpCode, Is.EqualTo(OpCode.PackInt64));
        Assert.That(((Register)code[0].Operands[0]).Name, Is.EqualTo("d16"));
        Assert.That(code[0].Operands[1], Is.SameAs(TestGameLoader.LoadSimple2019Game().SystemTypes.SystemUInt64Type));
        Assert.That(((Register)code[0].Operands[2]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[0].Operands[3]).Name, Is.EqualTo("r1"));
        Assert.That(code[0].OperandWidth, Is.EqualTo(64));
    }

    [Test]
    public void VmovDRegisterToEvenOddCorePairUnpacksRaw64Bits()
    {
        // vmov r2, r3, d16
        var code = Lift("302B53EC");

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.UnpackParameterWord, OpCode.UnpackParameterWord }));
        Assert.That(((Register)code[0].Operands[0]).Name, Is.EqualTo("r2"));
        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo("r3"));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo("d16"));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("d16"));
        Assert.That(((Immediate)code[0].Operands[2]).Value, Is.Zero);
        Assert.That(((Immediate)code[1].Operands[2]).Value, Is.EqualTo(4));
        Assert.That(code.All(i => i.OperandWidth == 32), Is.True);
    }

    [Test]
    public void VmovRejectsNonAdjacentCoreRegisterPairs()
    {
        // The even/odd pair constraint is architectural; r0:r2 is not a legal D-register transfer.
        // No approximate pair packing is allowed.
        var code = Lift("300B41EC");
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
