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

        // 0xFFFFFFFF is not a valid ARM instruction and is emitted as a
        // Capstone skip-data record when skip-data mode is enabled.
        var body = disassembler.Iterate(Convert.FromHexString("FFFFFFFF"), 0x1000).ToList();

        Assert.That(body, Has.Count.EqualTo(1));
        Assert.That(body[0].IsSkippedData, Is.True);
        Assert.That(body[0].Mnemonic, Is.EqualTo(".byte"));

        Assert.That(
            () => ArmV7KeyFunctionAddresses.FindWriteBarrierCallsForTesting(body, 0x1000),
            Throws.Nothing);
    }
}
