using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Il2CppApiFunctions;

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
}
