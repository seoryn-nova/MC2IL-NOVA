using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Tests;

public class Il2CppRegistrationLayoutTests
{
    [TestCase(true, 56)]
    [TestCase(false, 112)]
    public void Metadata24_1CodeRegistrationUsesExpectedPointerWidth(bool is32Bit, int expectedSize)
    {
        Assert.That(Il2CppCodeRegistration.GetStructSize(is32Bit, 24.1f), Is.EqualTo(expectedSize));
    }

    [TestCase(true, 64)]
    [TestCase(false, 128)]
    public void Metadata24_1MetadataRegistrationUsesExpectedPointerWidth(bool is32Bit, int expectedSize)
    {
        Assert.That(Il2CppMetadataRegistration.GetStructSize(is32Bit, 24.1f), Is.EqualTo(expectedSize));
    }
}
