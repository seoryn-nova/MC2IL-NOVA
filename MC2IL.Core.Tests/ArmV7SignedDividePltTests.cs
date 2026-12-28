using System;
using MC2IL.Core.InstructionSets;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7SignedDividePltTests
{
    private const string HelperBytes =
        "AABR4zAAAAoBwCDgABBhQgEgUeIfAAAKADCw4QAwYEIBAFPhHgAAmgIAEeEgAAAKES9v4RMPb+EAAELgASCg4xEQoOESIKDhAACg4wEAU+EBMEMgAgCAIaEAU+GhMEMgogCAISEBU+EhMUMgIgGAIaEBU+GhMUMgogGAIQAAU+MiIrARIRKgEe///xoAAFzjAABgQh7/L+EAADzhAABgQh7/L+EAAKAzzA+gAQEAgAMe/y/hES9v4R8gYuIAAFzjMwKg4QAAYEIe/y/hAABQ4wIB4MMCAaCzQUX26g==";
    private const string PltBytes = "O8aP4mLKjOIM8Lzl";

    private static byte[] GetHelperBytes() => Convert.FromBase64String(HelperBytes);
    private static byte[] GetPltBytes() => Convert.FromBase64String(PltBytes);

    private static bool Match(
        ulong caller, ulong callSite, ulong callAddress, float metadata,
        byte[] plt, uint got, byte[] body)
        => ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
            caller, callSite, callAddress, metadata, plt, got, body);

    [TestCase(0x01E24BB0UL)]
    [TestCase(0x01E24D80UL)]
    [TestCase(0x01E24F28UL)]
    public void RecognizesAllThreeAuditedFreeFire1622SignedDivideCallSites(ulong callSite)
    {
        var helper = GetHelperBytes();
        Assert.That(helper, Has.Length.EqualTo(220));
        Assert.That(Match(0x01E24964, callSite, 0x0057F0A0, 24.1f,
            GetPltBytes(), 0x007EECD4, helper), Is.True);
    }

    [Test]
    public void RejectsAnyOtherCallerOrNativeCallSite()
    {
        var plt = GetPltBytes();
        var helper = GetHelperBytes();

        Assert.That(Match(0x01E24968, 0x01E24BB0, 0x0057F0A0, 24.1f,
            plt, 0x007EECD4, helper), Is.False);
        Assert.That(Match(0x01E24964, 0x01E24BB4, 0x0057F0A0, 24.1f,
            plt, 0x007EECD4, helper), Is.False);
    }

    [Test]
    public void RejectsDifferentPltAddressMetadataVersionOrGotTarget()
    {
        var plt = GetPltBytes();
        var helper = GetHelperBytes();

        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A4, 24.1f,
            plt, 0x007EECD4, helper), Is.False);
        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.0f,
            plt, 0x007EECD4, helper), Is.False);
        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f,
            plt, 0x007EECD0, helper), Is.False);
    }

    [Test]
    public void RejectsModifiedPltBytes()
    {
        var plt = GetPltBytes();
        var helper = GetHelperBytes();
        plt[0] ^= 0x01;

        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f,
            plt, 0x007EECD4, helper), Is.False);
    }

    [Test]
    public void RejectsModifiedOrTruncatedNativeDivideBody()
    {
        var plt = GetPltBytes();
        var helper = GetHelperBytes();
        helper[36] ^= 0x01;

        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f,
            plt, 0x007EECD4, helper), Is.False);
        Assert.That(Match(0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f,
            plt, 0x007EECD4, GetHelperBytes()[1..]), Is.False);
    }
}
