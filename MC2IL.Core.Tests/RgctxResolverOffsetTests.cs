using MC2IL.Core.Analysis;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class RgctxResolverOffsetTests
{
    [TestCase(true, 24.1f, 0x18)]
    [TestCase(true, 24.0f, 0x1C)]
    [TestCase(true, 27.0f, 0x1C)]
    [TestCase(false, 24.1f, 0x38)]
    public void MethodInfoRgctxOffsetIsVersionAndArchitectureSpecific(
        bool is32Bit, float metadataVersion, int expected)
    {
        Assert.That(
            RgctxResolver.GetMethodRgctxOffset(is32Bit, metadataVersion),
            Is.EqualTo(expected));
    }
}
