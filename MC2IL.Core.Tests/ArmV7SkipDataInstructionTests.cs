using System;
using System.Linq;
using System.Reflection;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Il2CppApiFunctions;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7SkipDataInstructionTests
{
    [Test]
    public void WriteBarrierAnalysisSkipsDataRecordsWithoutRequestingInstructionDetails()
    {
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        disassembler.EnableSkipDataMode = true;

        // Capstone.NET's documented ARM Skip Data example includes embedded
        // non-instruction bytes between otherwise decodable instructions.
        var bytes = Convert.FromHexString(
            "ED000000001A5A0F1FFFC2098000000007F7EB2AFFFF7F57E301FFFF7F57EB00F0000024B24F0078");
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(body.Any(instruction => instruction.IsSkippedData), Is.True);

        Assert.That(
            () => ArmV7KeyFunctionAddresses.FindWriteBarrierCallsForTesting(body, 0x1000),
            Throws.Nothing);
    }

    [Test]
    public void ArmV7LifterDoesNotReadDetailsFromSkippedDataRecords()
    {
        MC2ILApi.ResetInternalState();
        var app = TestGameLoader.LoadSimple2019Game();
        app.InstructionSet = new ArmV7InstructionSet();
        var types = app.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "0x00001000",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var bytes = Convert.FromHexString(
            "ED000000001A5A0F1FFFC2098000000007F7EB2AFFFF7F57E301FFFF7F57EB00F0000024B24F0078");
        method.RawBytes = new MC2IL.Core.BinarySlice(bytes);

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        disassembler.EnableSkipDataMode = true;
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(body.Any(instruction => instruction.Id == ArmInstructionId.Invalid), Is.True);

        var lifted = new ArmV7InstructionSet.Lifter(method, body).Lift();

        var unsupportedInstructions = lifted
            .Where(instruction => instruction.OpCode == OpCode.NotImplemented)
            .ToArray();
        Assert.That(unsupportedInstructions, Is.Not.Empty);

        foreach (var unsupported in unsupportedInstructions)
        {
            Assert.That(unsupported.Operands[0], Is.TypeOf<StringLiteral>());
            var diagnostic = ((StringLiteral)unsupported.Operands[0]).Value;
            Assert.That(diagnostic, Does.Contain("ARMv7[ARM_INS_INVALID]"));
            Assert.That(diagnostic, Does.Contain("bytes="));
            Assert.That(diagnostic, Does.Contain("address=0x"));
        }
    }
}
