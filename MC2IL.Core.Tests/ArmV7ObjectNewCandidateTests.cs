using System.Linq;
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
}
