using LibMC2IL.Elf;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ElfArmV7RelativeRelocationTests
{
    [Test]
    public void RArmRelativeHasTheExpectedElf32RelocationType()
    {
        Assert.That((uint)ElfRelocationType.R_ARM_RELATIVE, Is.EqualTo(23));
    }

    [TestCase(0x00000000u, false)]
    [TestCase(0x00000017u, true)]
    [TestCase(0x00000117u, false)]
    [TestCase(0x00000003u, false)]
    [TestCase(0x00000002u, false)]
    [TestCase(0x00000103u, false)]
    public void RelativeRelocationInfoRequiresType23AndZeroSymbolIndex(uint info, bool expected)
    {
        Assert.That(ElfFile.IsArmV7RelativeRelocationInfo(info), Is.EqualTo(expected));
    }

    private static ElfRelEntry Relocation(uint offset, uint info) =>
        new() { Offset = offset, Info = info };

    [Test]
    public void MatchesRArmRelativeByRelocationDestinationNotRecordAddress()
    {
        var targetSlot = 0x0404C344u;
        var entries = new[]
        {
            Relocation(0x03D6E6D4u, 0x17u),
            Relocation(targetSlot, 0x17u),
            Relocation(0x0404C348u, 0x17u),
        };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationTarget(entries, targetSlot, out var resolved),
            Is.True);
        Assert.That(resolved, Is.EqualTo(targetSlot));
    }

    [Test]
    public void RejectsAnEntryWhoseDestinationDoesNotMatchTheStaticSlot()
    {
        var entries = new[] { Relocation(0x0404C340u, 0x17u) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationTarget(entries, 0x0404C344u, out _),
            Is.False);
    }

    [TestCase(0x00000003u)]
    [TestCase(0x00000117u)]
    public void RejectsNonRelativeOrNonzeroSymbolEntriesAtTheMatchingSlot(uint info)
    {
        var entries = new[] { Relocation(0x0404C344u, info) };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationTarget(entries, 0x0404C344u, out _),
            Is.False);
    }

    [Test]
    public void RejectsDuplicateRelativeEntriesForTheSameDestination()
    {
        var entries = new[]
        {
            Relocation(0x0404C344u, 0x17u),
            Relocation(0x0404C344u, 0x17u),
        };

        Assert.That(
            ElfFile.TryFindArmV7RelativeRelocationTarget(entries, 0x0404C344u, out _),
            Is.False);
    }

    [Test]
    public void SelfRelocationRecordPointerRequiresMatchingSlotAndRelativeRecord()
    {
        var matching = new ElfRelEntry { Offset = 0x0409690Cu, Info = 0x17u };
        var mismatchedSlot = new ElfRelEntry { Offset = 0x04096910u, Info = 0x17u };
        var wrongType = new ElfRelEntry { Offset = 0x0409690Cu, Info = 0x03u };
        var symbolReference = new ElfRelEntry { Offset = 0x0409690Cu, Info = 0x00000117u };

        Assert.That(
            ElfFile.IsArmV7SelfRelocationRecordPointer(0x0409690Cu, 0x040EAE80u, matching),
            Is.True);
        Assert.That(
            ElfFile.IsArmV7SelfRelocationRecordPointer(0x0409690Cu, 0, matching),
            Is.False);
        Assert.That(
            ElfFile.IsArmV7SelfRelocationRecordPointer(0x0409690Cu, 0x040EAE80u, mismatchedSlot),
            Is.False);
        Assert.That(
            ElfFile.IsArmV7SelfRelocationRecordPointer(0x0409690Cu, 0x040EAE80u, wrongType),
            Is.False);
        Assert.That(
            ElfFile.IsArmV7SelfRelocationRecordPointer(0x0409690Cu, 0x040EAE80u, symbolReference),
            Is.False);
    }

}
