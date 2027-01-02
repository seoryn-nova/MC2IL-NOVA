using LibMC2IL.Elf;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ElfArmV7RelativeRelocationRecordPointerTests
{
    private static ElfRelEntry Relocation(uint offset, uint info) =>
        new() { Offset = offset, Info = info };

    [Test]
    public void ResolvesPointerToRecordOffsetWord()
    {
        var entries = new[]
        {
            Relocation(0x0404C344u, 0x17u),
            Relocation(0x0404C348u, 0x17u),
        };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 16, 0x040EAE80u, out var target),
            Is.True);
        Assert.That(target, Is.EqualTo(0x0404C344u));
    }

    [Test]
    public void ResolvesPointerToRecordInfoWord()
    {
        var entries = new[] { Relocation(0x0404C344u, 0x17u) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 8, 0x040EAE84u, out var target),
            Is.True);
        Assert.That(target, Is.EqualTo(0x0404C344u));
    }

    [TestCase(0x040EAE81u)]
    [TestCase(0x040EAE82u)]
    [TestCase(0x040EAE83u)]
    [TestCase(0x040EAE88u)]
    [TestCase(0x040EAD80u)]
    public void RejectsUnalignedOutsideOrPastEndRecordPointers(uint recordWordAddress)
    {
        var entries = new[] { Relocation(0x0404C344u, 0x17u) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 8, recordWordAddress, out _),
            Is.False);
    }

    [TestCase(0x00000003u)]
    [TestCase(0x00000117u)]
    public void RejectsWrongRelocationTypeOrNonzeroSymbol(uint info)
    {
        var entries = new[] { Relocation(0x0404C344u, info) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 8, 0x040EAE80u, out _),
            Is.False);
    }

    [Test]
    public void RejectsZeroRelocationDestination()
    {
        var entries = new[] { Relocation(0, 0x17u) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 8, 0x040EAE80u, out _),
            Is.False);
    }

    [Test]
    public void RejectsMalformedSectionSize()
    {
        var entries = new[] { Relocation(0x0404C344u, 0x17u) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationRecordTarget(
                entries, 0x040EAE80u, 9, 0x040EAE80u, out _),
            Is.False);
    }
}
