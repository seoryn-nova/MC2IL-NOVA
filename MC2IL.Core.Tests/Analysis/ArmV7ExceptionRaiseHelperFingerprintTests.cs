using System;
using MC2IL.Core.Analysis;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ExceptionRaiseHelperFingerprintTests
{
    // Exact 52-byte exidx-bounded body captured from the original Free Fire
    // 1.62.2 libil2cpp.so in FFNOVA original-game recovery Run #62.
    private static byte[] OriginalHelperBytes => Convert.FromHexString(
        "0F5332F617AF92FD1F5FBFFEDBE0E0F41B1FBFFC60A1E8F40F0F80FA1F3FBFFC1F5F9FFA1E0F90FF10FFBFFE63A1E8F5AF0F661C");

    [Test]
    public void AcceptsOnlyThePinnedFreeFire1622ArmV7ExceptionRaiseBody()
    {
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.1f, true, true, 0x0078F670UL, OriginalHelperBytes),
            Is.True);
    }

    [Test]
    public void RejectsDifferentMetadataVersionArchitectureEndianOrAddress()
    {
        var bytes = OriginalHelperBytes;

        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.0f, true, true, 0x0078F670UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.1f, false, true, 0x0078F670UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.1f, true, false, 0x0078F670UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.1f, true, true, 0x0078F671UL, bytes),
            Is.False);
    }

    [Test]
    public void RejectsAnyChangedNativeByte()
    {
        var bytes = OriginalHelperBytes;
        bytes[17] ^= 0x01;

        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
                24.1f, true, true, 0x0078F670UL, bytes),
            Is.False);
    }
}