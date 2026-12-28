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

        var unsupportedDiagnostics = lifted
            .Where(instruction => instruction.OpCode == OpCode.NotImplemented)
            .Select(instruction => instruction.Operands.FirstOrDefault())
            .OfType<StringLiteral>()
            .Select(literal => literal.Value)
            .ToArray();
        Assert.That(unsupportedDiagnostics, Is.Not.Empty);

        // The Capstone Skip Data sample contains both valid but unsupported ARM
        // instructions and records marked as skipped data. Check the skipped records
        // by their exact byte/address provenance; do not assume every NotImplemented
        // instruction came from an ARM_INS_INVALID record.
        var skippedRecords = body.Where(instruction => instruction.IsSkippedData).ToArray();
        Assert.That(skippedRecords, Is.Not.Empty);
        foreach (var skipped in skippedRecords)
        {
            var bytesHex = Convert.ToHexString(skipped.Bytes);
            var address = $"address=0x{skipped.Address:X}";
            Assert.That(unsupportedDiagnostics.Any(diagnostic =>
                diagnostic.Contains($"bytes={bytesHex}", StringComparison.Ordinal)
                && diagnostic.Contains(address, StringComparison.Ordinal)), Is.True,
                $"Skipped-data record {bytesHex} at {address} must retain its native provenance.");
        }
    }
}
