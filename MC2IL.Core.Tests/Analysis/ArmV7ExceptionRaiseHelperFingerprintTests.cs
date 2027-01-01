using System;
using MC2IL.Core.Analysis;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ExceptionRaiseHelperFingerprintTests
{
    // Exact 52-byte exidx-bounded body captured from the original Free Fire
    // 1.62.2 libil2cpp.so in FFNOVA original-game recovery Run #62.
    private static byte[] ArrayTypeMismatchFactoryBytes => new byte[] { 0x10, 0x4C, 0x2D, 0xE9, 0x08, 0xB0, 0x8D, 0xE2, 0x18, 0x00, 0x9F, 0xE5, 0x00, 0x40, 0x8F, 0xE0, 0xA0, 0x21, 0x00, 0xEB, 0x10, 0x20, 0x8F, 0xE2, 0x04, 0x10, 0xA0, 0xE1, 0x00, 0x30, 0xA0, 0xE3, 0x10, 0x4C, 0xBD, 0xE8, 0x30, 0xFD, 0xFF, 0xEA, 0x9D, 0xDA, 0xF1, 0x02, 0x41, 0x72, 0x72, 0x61, 0x79, 0x54, 0x79, 0x70, 0x65, 0x4D, 0x69, 0x73, 0x6D, 0x61, 0x74, 0x63, 0x68, 0x45, 0x78, 0x63, 0x65, 0x70, 0x74, 0x69, 0x6F, 0x6E, 0x00, 0x00 };

    private static byte[] OriginalHelperBytes => new byte[] { 0x0F, 0x53, 0x32, 0xF6, 0x17, 0xAF, 0x92, 0xFD, 0x1F, 0x5F, 0xBF, 0xFE, 0xDB, 0xE0, 0xE0, 0xF4, 0x1B, 0x1F, 0xBF, 0xFC, 0x60, 0xA1, 0xE8, 0xF4, 0x0F, 0x0F, 0x80, 0xFA, 0x1F, 0x3F, 0xBF, 0xFC, 0x1F, 0x5F, 0x9F, 0xFA, 0x1E, 0x0F, 0x90, 0xFF, 0x10, 0xFF, 0xBF, 0xFE, 0x63, 0xA1, 0xE8, 0xF5, 0xAF, 0x0F, 0x66, 0x1C };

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
    public void DefersOnlyTheExactLoadPendingGameRaiserAndCleanupCallsite()
    {
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x01F640F4UL, 0x0078F670UL),
            Is.True);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x01F640F5UL, 0x0078F671UL),
            Is.True, "ARM/Thumb low-bit tags are normalized");
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x00A11110UL, 0x0078F670UL),
            Is.True, "the exact original COWGameEntry.Awake cast uses the same verified raiser");

        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x00A11114UL, 0x0078F670UL),
            Is.False, "nearby methods are not admitted");

        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.0f, true, 0x01F640F4UL, 0x0078F670UL),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, false, 0x01F640F4UL, 0x0078F670UL),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x01F640F0UL, 0x0078F670UL),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                24.1f, true, 0x01F640F4UL, 0x0078F674UL),
            Is.False);
    }

    [Test]
    public void AcceptsOnlyPinnedArrayTypeMismatchFactoryFingerprint()
    {
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.1f, true, true, 0x00790DD8UL, ArrayTypeMismatchFactoryBytes),
            Is.True);
    }

    [Test]
    public void RejectsDifferentFactoryAddressVersionArchitectureEndianOrBytes()
    {
        var bytes = ArrayTypeMismatchFactoryBytes;
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.0f, true, true, 0x00790DD8UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.1f, false, true, 0x00790DD8UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.1f, true, false, 0x00790DD8UL, bytes),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.1f, true, true, 0x00790DDCUL, bytes),
            Is.False);
        bytes[8] ^= 0x01;
        Assert.That(
            ThrowHelperRecovery.MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
                24.1f, true, true, 0x00790DD8UL, bytes),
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