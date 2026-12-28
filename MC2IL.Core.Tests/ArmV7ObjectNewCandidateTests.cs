using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Il2CppApiFunctions;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7ObjectNewCandidateTests
{
    [Test]
    public void RequiresRepeatedCallsAcrossTwoIndependentConstructorBodies()
    {
        var singleBody = new[]
        {
            (0x01049244UL, new[] { 0x0079DE20UL, 0x0079DE20UL, 0x0079DE20UL, 0x0079DE20UL })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedObjectNewCandidate(singleBody),
            Is.Zero);

        var repeatedSameBody = new[]
        {
            (0x01049244UL, new[] { 0x0079DE20UL, 0x0079DE20UL }),
            (0x01049244UL, new[] { 0x0079DE20UL, 0x0079DE20UL })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedObjectNewCandidate(repeatedSameBody),
            Is.Zero);

        var corroborated = new[]
        {
            (0x01049244UL, new[] { 0x0079DE20UL, 0x0079DE20UL, 0x0079DE20UL }),
            (0x01E245D0UL, new[] { 0x0079DE20UL, 0x0079DE20UL })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedObjectNewCandidate(corroborated),
            Is.EqualTo(0x0079DE20UL));
    }

    [Test]
    public void RejectsAmbiguousObjectNewTargetsWithEqualIndependentEvidence()
    {
        var evidence = new[]
        {
            (0x01049244UL, new[] { 0x0079DE20UL, 0x0079DE20UL, 0x0078DE20UL }),
            (0x01E245D0UL, new[] { 0x0079DE20UL, 0x0078DE20UL, 0x0078DE20UL })
        };

        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedObjectNewCandidate(evidence),
            Is.Zero);
    }

    [Test]
    public void IgnoresZeroTargetsAndRequiresFourCalls()
    {
        var insufficient = new[]
        {
            (0x01049244UL, new[] { 0x0079DE20UL, 0UL }),
            (0x01E245D0UL, new[] { 0UL, 0x0079DE20UL })
        };
        Assert.That(
            ArmV7KeyFunctionAddresses.SelectCorroboratedObjectNewCandidate(insufficient),
            Is.Zero);
    }
    [Test]
    public void RequiresAllocatorResultToFlowThroughConstructorAndInstanceFieldStore()
    {
        // A32: BL 0x2000; MOV r5,r0; MOV r0,r5; BL 0x3000; STR r5,[r4,#12].
        var bytes = Convert.FromHexString("FE0300EB0050A0E10500A0E1FB0700EB0C5084E5");
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(body, Has.Count.EqualTo(5));
        Assert.That(
            ArmV7KeyFunctionAddresses.CountObjectNewConstructionPatterns(body, 0x1000, 0x2000),
            Is.EqualTo(1));
        Assert.That(
            ArmV7KeyFunctionAddresses.CountObjectNewConstructionPatterns(body, 0x1000, 0x3000),
            Is.Zero);
    }

    [Test]
    public void RejectsAllocatorCallWithoutConstructorOrFieldStore()
    {
        // A32: BL 0x2000; MOV r5,r0; NOP; NOP; NOP.
        var bytes = Convert.FromHexString("FE0300EB0050A0E100F020E300F020E300F020E3");
        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var body = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(
            ArmV7KeyFunctionAddresses.CountObjectNewConstructionPatterns(body, 0x1000, 0x2000),
            Is.Zero);
    }


    [TestCase(0UL, 2, 4, 1, ".byte", true, false)]
    [TestCase(0x0079DE20UL, 1, 4, 1, ".byte", true, false)]
    [TestCase(0x0079DE20UL, 2, 3, 1, ".byte", true, false)]
    [TestCase(0x0079DE20UL, 2, 4, 0, null, true, false)]
    [TestCase(0x0079DE20UL, 2, 4, 2, "udf", true, false)]
    [TestCase(0x0079DE20UL, 2, 4, 1, "bx", true, false)]
    [TestCase(0x0079DE20UL, 2, 4, 1, ".byte", false, false)]
    [TestCase(0x0079DE20UL, 2, 4, 1, ".byte", true, true)]
    public void OpaqueObjectNewRequiresStrongIndependentCallerEvidence(
        ulong candidate, int anchors, int patterns, int decoded, string? mnemonic,
        bool fileBacked, bool expected)
    {
        Assert.That(
            ArmV7KeyFunctionAddresses.CanAcceptOpaqueObjectNewCandidate(
                candidate, anchors, patterns, decoded, mnemonic, fileBacked),
            Is.EqualTo(expected));
    }

}
