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

        var skippedRecords = body.Where(instruction => instruction.IsSkippedData).ToList();
        var skippedFingerprints = skippedRecords
            .Select(instruction => $"bytes={Convert.ToHexString(instruction.Bytes)}; address=0x{instruction.Address:X}")
            .ToHashSet(StringComparer.Ordinal);
        var unsupportedDiagnostics = lifted
            .Where(instruction => instruction.OpCode == OpCode.NotImplemented
                && instruction.Operands.FirstOrDefault() is StringLiteral)
            .Select(instruction => (StringLiteral)instruction.Operands[0])
            .Where(diagnostic => skippedFingerprints.Any(fingerprint =>
                diagnostic.Value.Contains(fingerprint, StringComparison.Ordinal)))
            .ToList();

        Assert.That(unsupportedDiagnostics.Count, Is.LessThanOrEqualTo(skippedRecords.Count),
            "The lifter must not invent skip-data diagnostics beyond the native records supplied by Capstone.");

        foreach (var diagnostic in unsupportedDiagnostics)
            Assert.That(skippedFingerprints.Any(fingerprint => diagnostic.Value.Contains(fingerprint, StringComparison.Ordinal)), Is.True,
                "Every emitted skip-data diagnostic must preserve an exact Capstone byte sequence and native address. Unreachable literal pools need not be emitted.");
    }
}
