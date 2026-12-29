using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Il2CppApiFunctions;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ArrayNewSpecificCandidateTests
{
    [Test]
    public void RequiresIl2CppArrayClassLengthAndRetainedArrayResult()
    {
        // A32: load the array class through a PC-relative slot, set R1 to length 8,
        // call the candidate, save R0 to R4, then null-check and read through R4.
        var bytes = Convert.FromHexString(
            "14009FE5" + "0810A0E3" + "00009FE7" + "000090E5" +
            "FA0300EB" + "0040A0E1" + "000054E3" + "201094E5");

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(body, Has.Count.EqualTo(8));
        Assert.That(
            ArmV7KeyFunctionAddresses.CountArrayNewSpecificPatterns(body, 0x1000, 0x2000),
            Is.EqualTo(1));
    }

    [Test]
    public void RejectsCallWithoutArrayLengthArgument()
    {
        var bytes = Convert.FromHexString(
            "14009FE5" + "0820A0E3" + "00009FE7" + "000090E5" +
            "FA0300EB" + "0040A0E1" + "000054E3" + "201094E5");

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(
            ArmV7KeyFunctionAddresses.CountArrayNewSpecificPatterns(body, 0x1000, 0x2000),
            Is.Zero);
    }

    [Test]
    public void RequiresThreeIndependentOriginalMethodAnchors()
    {
        const ulong target = 0x007A3B9CUL;
        var singleMethod = new[]
        {
            (0x00A16648UL, new[] { target, target, target })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedArrayNewSpecificCandidate(singleMethod),
            Is.Zero);

        var corroborated = new[]
        {
            (0x00A11110UL, new[] { target }),
            (0x00A16648UL, new[] { target }),
            (0x00A12384UL, new[] { target })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedArrayNewSpecificCandidate(corroborated),
            Is.EqualTo(target));
    }

    [Test]
    public void RejectsAmbiguousArrayNewTargetsWithEqualEvidence()
    {
        var evidence = new[]
        {
            (0x00A11110UL, new[] { 0x007A3B9CUL, 0x007A3B9CUL }),
            (0x00A16648UL, new[] { 0x007A3B9CUL, 0x007B3B9CUL }),
            (0x00A12384UL, new[] { 0x007B3B9CUL, 0x007B3B9CUL })
        };

        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedArrayNewSpecificCandidate(evidence),
            Is.Zero);
    }

    [TestCase(0UL, 3, 3, 1, ".byte", true, false)]
    [TestCase(0x007A3B9CUL, 2, 3, 1, ".byte", true, false)]
    [TestCase(0x007A3B9CUL, 3, 2, 1, ".byte", true, false)]
    [TestCase(0x007A3B9CUL, 3, 3, 0, null, true, false)]
    [TestCase(0x007A3B9CUL, 3, 3, 2, "udf", true, false)]
    [TestCase(0x007A3B9CUL, 3, 3, 1, ".byte", false, false)]
    [TestCase(0x007A3B9CUL, 3, 3, 1, ".byte", true, true)]
    public void OpaqueArrayNewRequiresThreeIndependentNativeProofs(
        ulong candidate, int anchors, int patterns, int decoded, string? mnemonic,
        bool fileBacked, bool expected)
    {
        Assert.That(
            ArmV7KeyFunctionAddresses.CanAcceptOpaqueArrayNewSpecificCandidate(
                candidate, anchors, patterns, decoded, mnemonic, fileBacked),
            Is.EqualTo(expected));
    }
}
