using System;
using MC2IL.Core.InstructionSets;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7SignedDividePltTests
{
    private const string HelperBytes =
        "AABR4zAAAAoBwCDgABBhQgEgUeIfAAAKADCw4QAwYEIBAFPhHgAAmgIAEeEgAAAKES9v4RMPb+EAAELgASCg4xEQoOESIKDhAACg4wEAU+EBMEMgAgCAIaEAU+GhMEMgogCAISEBU+EhMUMgIgGAIaEBU+GhMUMgogGAIQAAU+MiIrARIRKgEe///xoAAFzjAABgQh7/L+EAADzhAABgQh7/L+EAAKAzzA+gAQEAgAMe/y/hES9v4R8gYuIAAFzjMwKg4QAAYEIe/y/hAABQ4wIB4MMCAaCzQUX26g==";

    private static byte[] GetHelperBytes() => Convert.FromBase64String(HelperBytes);

    [Test]
    public void RecognizesOnlyThePinnedFreeFire1622SignedDividePltAndBody()
    {
        var plt = Convert.FromHexString("3BC68FE262CA8CE20CF0BCE5");
        var helper = GetHelperBytes();

        Assert.That(helper, Has.Length.EqualTo(220));
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper),
            Is.True);
    }

    [Test]
    public void RejectsSameBodyWhenCallAddressPltOrGotTargetDiffers()
    {
        var plt = Convert.FromHexString("3BC68FE262CA8CE20CF0BCE5");
        var helper = GetHelperBytes();

        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB0, 0x0057F0A4, 24.1f, plt, 0x007EECD4, helper),
            Is.False);
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24968, 0x01E24BB0, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper),
            Is.False);
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB4, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper),
            Is.False);
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.0f, plt, 0x007EECD4, helper),
            Is.False);
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f, plt, 0x007EECD0, helper),
            Is.False);

        plt[0] ^= 1;
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper),
            Is.False);
    }

    [Test]
    public void RejectsModifiedOrTruncatedNativeDivideBody()
    {
        var plt = Convert.FromHexString("3BC68FE262CA8CE20CF0BCE5");
        var helper = GetHelperBytes();

        helper[36] ^= 0x01;
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper),
            Is.False);
        Assert.That(
            ArmV7InstructionSet.MatchesFreeFire1622SignedDividePltFingerprint(
                0x01E24964, 0x01E24BB0, 0x0057F0A0, 24.1f, plt, 0x007EECD4, helper.AsSpan(1)),
            Is.False);
    }
}
