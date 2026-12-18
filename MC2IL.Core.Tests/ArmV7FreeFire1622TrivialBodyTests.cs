using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

/// <summary>
/// 81 exact trivial ARMv7 method bodies from the FF 1.62.2 audit sample.
/// ELF SHA256: a7adebb15848da7fcb90f8a5ae758fb6ded58772a126c3b1a0b10458cb6921b2.
/// Metadata SHA256: 072b7ce38b12a6d6f5afd6ccca0cc7740c565ee3cf3172db9fdb9c34571bfd69.
/// </summary>
public class ArmV7FreeFire1622TrivialBodyTests
{
    private ApplicationAnalysisContext _appContext = null!;

    private const string NativeFixtureData = """
0x007F640C|v|1eff2fe1|0
0x007F6520|u|0100a0e31eff2fe1|1
0x0080FB14|v|1eff2fe1|0
0x0081254C|b|0000a0e31eff2fe1|0
0x00812CB4|o|0000a0e31eff2fe1|0
0x00812CBC|b|0000a0e31eff2fe1|0
0x00815CC4|v|1eff2fe1|0
0x008168CC|b|0000a0e31eff2fe1|0
0x0084AEF8|v|1eff2fe1|0
0x0084B254|v|1eff2fe1|0
0x0084B6C0|v|1eff2fe1|0
0x0084DF90|v|1eff2fe1|0
0x0084E02C|v|1eff2fe1|0
0x00857354|v|1eff2fe1|0
0x0086C774|v|1eff2fe1|0
0x0086C778|v|1eff2fe1|0
0x0086D1FC|b|0000a0e31eff2fe1|0
0x0086D204|o|0000a0e31eff2fe1|0
0x0086D20C|o|0000a0e31eff2fe1|0
0x0086D214|b|0000a0e31eff2fe1|0
0x0086DCFC|b|0000a0e31eff2fe1|0
0x0086DD04|b|0000a0e31eff2fe1|0
0x0086DEA0|o|0000a0e31eff2fe1|0
0x0086E9D8|v|1eff2fe1|0
0x0086EEF4|v|1eff2fe1|0
0x00872F24|b|0100a0e31eff2fe1|1
0x008755C4|v|1eff2fe1|0
0x00878F5C|v|1eff2fe1|0
0x0087A920|i|5600a0e31eff2fe1|86
0x0087DE2C|v|1eff2fe1|0
0x00884CD8|v|1eff2fe1|0
0x0088628C|v|1eff2fe1|0
0x00886E00|v|1eff2fe1|0
0x0088EDB0|v|1eff2fe1|0
0x0088EED8|v|1eff2fe1|0
0x00B56FB8|b|0100a0e31eff2fe1|1
0x00B58128|b|0100a0e31eff2fe1|1
0x00B59004|b|0100a0e31eff2fe1|1
0x00B59A7C|b|0000a0e31eff2fe1|0
0x00B59A84|v|1eff2fe1|0
0x00B59A88|v|1eff2fe1|0
0x00B59A8C|v|1eff2fe1|0
0x00B59A90|v|1eff2fe1|0
0x00B59A94|v|1eff2fe1|0
0x00B59A98|v|1eff2fe1|0
0x00B59C24|v|1eff2fe1|0
0x00B59C28|v|1eff2fe1|0
0x00C28BB8|v|1eff2fe1|0
0x00C29BA8|v|1eff2fe1|0
0x00C29BAC|v|1eff2fe1|0
0x00C2B568|v|1eff2fe1|0
0x00C2B56C|v|1eff2fe1|0
0x00C2B7B8|v|1eff2fe1|0
0x00C2B99C|v|1eff2fe1|0
0x00C32720|v|1eff2fe1|0
0x00C33CB8|h|6400a0e31eff2fe1|100
0x00C345C4|b|0100a0e31eff2fe1|1
0x00C47190|b|0000a0e31eff2fe1|0
0x00D2F6C0|v|1eff2fe1|0
0x00E70734|v|1eff2fe1|0
0x00E70738|v|1eff2fe1|0
0x00E714D8|i|0000a0e31eff2fe1|0
0x00EFC268|i|0000a0e31eff2fe1|0
0x00FD9C60|v|1eff2fe1|0
0x00FE0E30|v|1eff2fe1|0
0x00FE138C|v|1eff2fe1|0
0x00FE162C|b|0000a0e31eff2fe1|0
0x00FE1644|v|1eff2fe1|0
0x00FF66D4|v|1eff2fe1|0
0x01288D00|b|0000a0e31eff2fe1|0
0x01290004|v|1eff2fe1|0
0x01296E5C|v|1eff2fe1|0
0x012988D8|b|0100a0e31eff2fe1|1
0x0129B00C|o|0000a0e31eff2fe1|0
0x0129B020|v|1eff2fe1|0
0x0129B024|v|1eff2fe1|0
0x0129B1A4|b|0100a0e31eff2fe1|1
0x012AB8DC|v|1eff2fe1|0
0x012AB8E0|v|1eff2fe1|0
0x01647E9C|b|0000a0e31eff2fe1|0
0x016719CC|b|0000a0e31eff2fe1|0
""";

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }

    private static IEnumerable<TestCaseData> Fixtures()
    {
        foreach (var row in NativeFixtureData.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = row.Split('|');
            yield return new TestCaseData(fields[0], fields[1][0], fields[2], int.parse(fields[3]))
                .SetName("FreeFire1622_{fields[0][2..}");
        }
    }

    [TestCaseSource(nameof(Fixtures))]
    public void ExactTargetBinaryTrivialBodiesLiftToTheExpectedCilReturn(
        string address, char returnKind, string hex, int expectedR0)
    {
        var types = _appContext.SystemTypes;
        var returnType = returnKind switch
        {
            'v' => types.SystemVoidType,
            'b' => types.SystemBooleanType,
            'i' => types.SystemInt32Type,
            'u' => types.SystemUInt32Type,
            'h' => types.SystemUInt16Type,
            _ => types.SystemObjectType,
        };
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType, address, returnType,
            MethodAttributes.Public | MethodAttributes.Static, []);

        var bytes = Convert.FromHexString(hex);
        method.RawBytes = new MC2IL.Core.BinarySlice(bytes);
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = dissassembler.Iterate(bytes, Convert.ToInt64(address.Substring(2), 16)).ToList();

        Assert.That(native.Count, Is.EqualTo(bytes.Length / 4));
        Assert.That(native.All(instruction => instruction.Id != ArmInstructionId.Invalid), Is.True);

        var cil = new ArmV7InstructionSet.Lifter(method, native).Lift();
        Assert.That(cil.Any(instruction => instruction.OpCode == OpCode.NotImplemented), Is.False);

        if (returnKind == 'v')
        {
            Assert.That(cil.Select(instruction => instruction.OpCode), Is.EqualTo(new[] { OpCode.Return }));
            Assert.That(cil[0].Operands, Is.Empty);
            return;
        }

        Assert.That(cil.Select(instruction => instruction.OpCode), Is.EqualTo(new[] { OpCode.Move, OpCode.Return }));
        Assert.That(cil[0].Operands[0], Is.EqualTo(new Register(null, "r0")));
        Assert.That(cil[0].Operands[1], Is.EqualTo(new Immediate(expectedR0)));
        Assert.That(cil[1].Operands, Has.Length.EqualTo(1));
        Assert.That(cil[1].Operands[0], Is.EqualTo(new Register(null, "r0")));
    }
}
