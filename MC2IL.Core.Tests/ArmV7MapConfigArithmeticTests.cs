using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core;
using MC2IL.Core.Analysis;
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

    private Instruction[] Lift(string hex, string name, params TypeAnalysisContext[] parameters)
    {
        var bytes = Convert.FromHexString(hex);
        var types = _appContext.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            name,
            types.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            parameters);
        method.RawBytes = new BinarySlice(bytes);

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native.Any(i => i.Id == ArmInstructionId.Invalid), Is.False);
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [Test]
    public void MakeConfigIdLiftsTheExactMultiplyAccumulateBody()
    {
        // Exact 12-byte body from COW.MapConfigData::MakeConfigID:
        // mov r2, #1000; mla r0, r0, r2, r1; bx lr.
        var types = _appContext.SystemTypes;
        var code = Lift(
            "FA2FA0E3901220E01EFF2FE1",
            "MakeConfigID",
            types.SystemUInt32Type,
            types.SystemUInt32Type);

        Assert.That(code.Select(i => i.OpCode),
            Is.EqualTo(new[] { OpCode.Move, OpCode.Multiply, OpCode.Add, OpCode.Return }));
        Assert.That(((Immediate)code[0].Operands[1]).Value, Is.EqualTo(1000));
        Assert.That(code[1].OperandWidth, Is.EqualTo(32));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[1].Operands[2]).Name, Is.EqualTo("r2"));
        Assert.That(((Register)code[2].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[2].Operands[2]).Name, Is.EqualTo("r1"));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void GetMapIdLiftsUnsignedMultiplyHighAndLogicalShift()
    {
        // Exact 20-byte body from COW.MapConfigData::GetMapIDFromConfigID.
        // The 64-bit high half of configID * 0x10624DD3 is shifted right by six.
        var types = _appContext.SystemTypes;
        var code = Lift(
            "D31D04E3621041E3900181E02103A0E11EFF2FE1",
            "GetMapIDFromConfigID",
            types.SystemUInt32Type);

        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Any(i => i.OpCode == OpCode.Multiply && i.OperandWidth == 64), Is.True);
        Assert.That(code.Any(i => i.OpCode == OpCode.ShiftRightUnsigned && i.OperandWidth == 64), Is.True);
        Assert.That(code.Last().OpCode, Is.EqualTo(OpCode.Return));
    }

    [Test]
    public void UInt32SubtractTypesItsSingleUnknownArithmeticInput()
    {
        var types = _appContext.SystemTypes;
        var configuration = new LocalVariable("configuration", new Register(null, "configuration"), types.SystemUInt32Type);
        var quotient = new LocalVariable("quotient", new Register(null, "quotient"), types.SystemUInt32Type);
        var immediateRegister = new LocalVariable("immediateRegister", new Register(null, "immediateRegister"), types.SystemInt32Type);
        var product = new LocalVariable("product", new Register(null, "product"));
        var remainder = new LocalVariable("remainder", new Register(null, "remainder"), types.SystemUInt32Type);

        var instructions = new List<Instruction>
        {
            new(0, OpCode.Multiply, [product, quotient, immediateRegister]) { OperandWidth = 32 },
            new(1, OpCode.Subtract, [remainder, configuration, product]) { OperandWidth = 32 },
        };
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "UInt32Remainder",
            types.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            []);
        var propagation = typeof(LocalVariables).GetMethod(
            "PropagateTypesOnce",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        var changed = (bool)propagation.Invoke(null, [method, instructions])!;

        Assert.That(changed, Is.True);
        Assert.That(product.Type, Is.SameAs(types.SystemUInt32Type));
    }

    [Test]
    public void ArithmeticInputTypeIsNotGuessedFromMismatchedPeer()
    {
        var types = _appContext.SystemTypes;
        var signedConfiguration = new LocalVariable("signedConfiguration", new Register(null, "signedConfiguration"), types.SystemInt32Type);
        var quotient = new LocalVariable("quotient", new Register(null, "quotient"), types.SystemUInt32Type);
        var product = new LocalVariable("product", new Register(null, "product"));
        var remainder = new LocalVariable("remainder", new Register(null, "remainder"), types.SystemUInt32Type);

        var instructions = new List<Instruction>
        {
            new(0, OpCode.Subtract, [remainder, signedConfiguration, product]) { OperandWidth = 32 },
        };
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "AmbiguousRemainder",
            types.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            []);
        var propagation = typeof(LocalVariables).GetMethod(
            "PropagateTypesOnce",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        var changed = (bool)propagation.Invoke(null, [method, instructions])!;

        Assert.That(changed, Is.False);
        Assert.That(product.Type, Is.Null);
    }

    [Test]
    public void GetModeIdLiftsUnsignedMultiplyHighAndMultiplySubtract()
    {
        // Exact 28-byte body from COW.MapConfigData::GetModeIDFromConfigID.
        // result = configID - (floor(configID / 1000) * 1000).
        var types = _appContext.SystemTypes;
        var code = Lift(
            "D31D04E3621041E3901182E02213A0E1FA2FA0E3910260E01EFF2FE1",
            "GetModeIDFromConfigID",
            types.SystemUInt32Type);

        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Any(i => i.OpCode == OpCode.Multiply && i.OperandWidth == 64), Is.True);
        Assert.That(code.Any(i => i.OpCode == OpCode.ShiftRightUnsigned && i.OperandWidth == 64), Is.True);
        Assert.That(code.Any(i => i.OpCode == OpCode.Subtract && i.OperandWidth == 32), Is.True);
        Assert.That(code.Last().OpCode, Is.EqualTo(OpCode.Return));
    }
}
