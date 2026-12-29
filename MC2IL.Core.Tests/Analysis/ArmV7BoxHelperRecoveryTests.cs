using System;
using MC2IL.Core.Analysis;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7BoxHelperRecoveryTests
{
    private static byte[] OriginalFreeFire1622Helper => Convert.FromHexString(
        "6F5332F60FAF92FD1E5FBFFE1F4FBFFE68F3E1F4A11FCAFA1D1F0FFC1E1F1F051F4F8BFA071F1FF51A1FBFFEFAF0E1F41E1F4FFC171F1F051A1FBFFEEEF0E1F41F4FBFFE75F3E1F49B1F8AFA1F1F9BFF171F4FFA1F1F4FFC151F1F151A1FBFFE6EF2E1F41F7FBFFE1A1FBFFEFA1F1FF41F4FBFFE173F59FD171F9AFD1B0FBFFE169AE8F41F1F1FF51F4FBFFC1A1FBFFE6F93A2F7");

    [Test]
    public void AcceptsExactOriginalFreeFire1622ArmV7BoxHelper()
    {
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, OriginalFreeFire1622Helper),
            Is.True);
    }

    [Test]
    public void RejectsWrongMetadataVersionArchitectureEndianOrAddress()
    {
        var bytes = OriginalFreeFire1622Helper;

        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.0f, true, true, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, false, true, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, false, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8DUL, bytes),
            Is.False);
    }

    [Test]
    public void RejectsChangedOrTruncatedOriginalNativeBytes()
    {
        var changed = OriginalFreeFire1622Helper;
        changed[0x38] ^= 0x01;

        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, changed),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, changed.AsSpan(0, changed.Length - 1)),
            Is.False);
    }
}