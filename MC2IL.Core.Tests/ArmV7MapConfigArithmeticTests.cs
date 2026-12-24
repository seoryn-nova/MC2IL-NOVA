using System;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7MapConfigArithmeticTests
{
    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }

    private Instruction[] Lift(string hex, string address)
    {
        var method = new InjectedMethodAnalysisContext(
            _appContext.SystemTypes.SystemObjectType,
            address,
            _appContext.SystemTypes.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var bytes = Convert.FromHexString(hex);
        method.RawBytes = new BinarySlice(bytes);

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, Convert.ToInt64(address.Substring(2), 16)).ToList();

        Assert.That(native.Count, Is.EqualTo(bytes.Length / 4));
        Assert.That(native.All(instruction => instruction.Id != ArmInstructionId.Invalid), Is.True);

        TestContext.WriteLine("CAPSTONE: " + string.Join(" | ", native.Select(instruction =>
            $"0x{instruction.Address:X} {instruction.Mnemonic} {instruction.Operand} [{instruction.Id}]")));
        var lifted = new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
        TestContext.WriteLine("ISIL: " + string.Join(" | ", lifted.Select(instruction =>
            $"{instruction.OpCode} {string.Join(", ", instruction.Operands)}")));
        return lifted;
    }

    [Test]
    public void MakeConfigIdLiftsMlaAsMapTimesThousandPlusMode()
    {
        // mov r2, #1000; mla r0, r0, r2, r1; bx lr
        var instructions = Lift("FA2FA0E3901220E01EFF2FE1", "0x01026914");

        Assert.That(instructions.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(instructions.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.Multiply, OpCode.Add, OpCode.Return }));

        var multiply = instructions.Single(i => i.OpCode == OpCode.Multiply);
        Assert.That(multiply.Operands[1], Is.EqualTo(new Register(null, "r0")));
        Assert.That(multiply.Operands[2], Is.EqualTo(new Register(null, "r2")));

        var add = instructions.Single(i => i.OpCode == OpCode.Add);
        Assert.That(add.Operands[0], Is.EqualTo(new Register(null, "r0")));
        Assert.That(add.Operands[1], Is.EqualTo(new Register(null, "r1")));
        Assert.That(add.Operands[2], Is.EqualTo(multiply.Operands[0]));
    }

    [Test]
    public void GetMapIdFusesObservedUnsignedMagicMultiplyIntoDivisionByThousand()
    {
        // movw/movt r1, #0x10624dd3; umull r0, r1, r0, r1;
        // lsr r0, r1, #6; bx lr
        var instructions = Lift(
            "D31D04E3621041E3900181E02103A0E11EFF2FE1",
            "0x01026920");

        Assert.That(instructions.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        var divide = instructions.Single(i => i.OpCode == OpCode.DivideUnsigned);
        Assert.That(divide.Operands[0], Is.EqualTo(new Register(null, "r0")));
        Assert.That(divide.Operands[1], Is.EqualTo(new Register(null, "r0")));
        Assert.That(divide.Operands[2], Is.EqualTo(new Immediate(1000)));
        Assert.That(instructions.Any(i => i.OpCode == OpCode.ShiftRightUnsigned), Is.False);
        Assert.That(instructions[^1].OpCode, Is.EqualTo(OpCode.Return));
    }

    [Test]
    public void GetModeIdUsesUnsignedQuotientAndMlsRemainder()
    {
        // map = config / 1000; mode = config - map * 1000
        var instructions = Lift(
            "D31D04E3621041E3901182E02213A0E1FA2FA0E3910260E01EFF2FE1",
            "0x01026934");

        Assert.That(instructions.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var divide = instructions.Single(i => i.OpCode == OpCode.DivideUnsigned);
        Assert.That(divide.Operands[0], Is.EqualTo(new Register(null, "r1")));
        Assert.That(divide.Operands[1], Is.EqualTo(new Register(null, "r0")));
        Assert.That(divide.Operands[2], Is.EqualTo(new Immediate(1000)));

        var multiply = instructions.Single(i => i.OpCode == OpCode.Multiply);
        Assert.That(multiply.Operands[1], Is.EqualTo(new Register(null, "r1")));
        Assert.That(multiply.Operands[2], Is.EqualTo(new Register(null, "r2")));

        var subtract = instructions.Single(i => i.OpCode == OpCode.Subtract);
        Assert.That(subtract.Operands[0], Is.EqualTo(new Register(null, "r0")));
        Assert.That(subtract.Operands[1], Is.EqualTo(new Register(null, "r0")));
        Assert.That(subtract.Operands[2], Is.EqualTo(multiply.Operands[0]));
        Assert.That(instructions[^1].OpCode, Is.EqualTo(OpCode.Return));
    }
}
