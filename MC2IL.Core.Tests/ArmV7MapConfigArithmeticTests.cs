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
    [Test]
    public void PostSsaRefinementTypesAnUntypedMultiplyFromProvenUInt32Inputs()
    {
        var types = _appContext.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "GetModeIDFromConfigID",
            types.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemUInt32Type]);

        var quotient = new LocalVariable("armShift10_v1", new Register(2, "R2", 1), types.SystemUInt32Type);
        var product = new LocalVariable("armMultiplyAccumulateProduct13_v1", new Register(3, "R3", 1));
        var input = new LocalVariable("configID", new Register(0, "R0"), types.SystemUInt32Type);
        var result = new LocalVariable("returnVal1", new Register(0, "R0", 2), types.SystemUInt32Type);

        var multiply = new Instruction(0, OpCode.Multiply, product, quotient, new Immediate(1000))
        {
            OperandWidth = 32
        };
        var subtract = new Instruction(1, OpCode.Subtract, result, input, product)
        {
            OperandWidth = 32
        };
        var instructions = new List<Instruction>
        {
            multiply,
            subtract,
            new(2, OpCode.Return, result)
        };

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(instructions, method);

        Assert.That(refined, Is.EqualTo(1));
        Assert.That(product.Type?.FullName, Is.EqualTo("System.UInt32"));
    }

    [Test]
    public void PostSsaRefinementDoesNotGuessWhenAnArithmeticInputIsAnObject()
    {
        var types = _appContext.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "UnknownIntegerOrPointer",
            types.SystemUInt32Type,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemUInt32Type]);

        var knownInteger = new LocalVariable("knownUInt", new Register(1, "R1", 1), types.SystemUInt32Type);
        var unknownObject = new LocalVariable("unknownObject", new Register(2, "R2", 1), types.SystemObjectType);
        var result = new LocalVariable("result", new Register(0, "R0", 1));
        var multiply = new Instruction(0, OpCode.Multiply, result, knownInteger, unknownObject)
        {
            OperandWidth = 32
        };

        var refined = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            [multiply, new Instruction(1, OpCode.Return, result)], method);

        Assert.That(refined, Is.Zero);
        Assert.That(result.Type, Is.Null);
    }

}
