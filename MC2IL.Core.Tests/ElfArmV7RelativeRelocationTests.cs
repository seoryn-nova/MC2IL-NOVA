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

}
