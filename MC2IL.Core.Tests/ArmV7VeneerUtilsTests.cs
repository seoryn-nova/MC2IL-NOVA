using System;
using MC2IL.Core.Utils;

namespace MC2IL.Core.Tests;

public class ArmV7VeneerUtilsTests
{
    [Test]
    public void ResolvesTheFreeFireArmVeneerToMathfClampInt()
    {
        // ldr ip, [pc] ; add pc, pc, ip ; .word 0x01D59150
        // Observed at 0x00BBEBBC; the ADD reads PC as 0x00BBEBC8.
        var bytes = Convert.FromHexString("00C09FE50CF08FE05091D501");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.True);
        Assert.That(target, Is.EqualTo(0x02917D18UL));
    }

    [Test]
    public void ResolvesVeneerTargetUsingArm32WrappingArithmetic()
    {
        // PC + offset crosses 0xFFFFFFFF; ARMv7 ADD to PC wraps to 0x00796540.
        var bytes = Convert.FromHexString("00C09FE50CF08FE080E818FD");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x03607CB4, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.True);
        Assert.That(target, Is.EqualTo(0x00796540UL));
    }

    [Test]
    public void ResolvesTheSameVeneerFromBigEndianInstructionBytes()
    {
        var bytes = Convert.FromHexString("E59FC000E08FF00C01D59150");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: false, out var target);

        Assert.That(resolved, Is.True);
        Assert.That(target, Is.EqualTo(0x02917D18UL));
    }

    [Test]
    public void RejectsUnalignedVeneerAddress()
    {
        var bytes = Convert.FromHexString("00C09FE50CF08FE05091D501");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBE, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.False);
        Assert.That(target, Is.Zero);
    }

    [Test]
    public void RejectsUnknownFirstInstruction()
    {
        var bytes = Convert.FromHexString("01C09FE50CF08FE05091D501");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.False);
        Assert.That(target, Is.Zero);
    }

    [Test]
    public void RejectsUnknownSecondInstruction()
    {
        var bytes = Convert.FromHexString("00C09FE50DF08FE05091D501");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.False);
        Assert.That(target, Is.Zero);
    }

    [Test]
    public void RejectsTruncatedVeneerBytes()
    {
        var bytes = Convert.FromHexString("00C09FE50CF08FE05091D5");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.False);
        Assert.That(target, Is.Zero);
    }

    [Test]
    public void RejectsUnalignedResolvedTarget()
    {
        // Incrementing the literal by one would produce 0x02917D19.
        var bytes = Convert.FromHexString("00C09FE50CF08FE05191D501");

        var resolved = ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            0x00BBEBBC, bytes, isLittleEndian: true, out var target);

        Assert.That(resolved, Is.False);
        Assert.That(target, Is.Zero);
    }
}
