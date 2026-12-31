using MC2IL.Core.Analysis;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class InterfaceDispatchRecoveryTests
{
    [Test]
    public void ResolvesOriginalUnity2018ArmV7VirtualInvokeDataFieldOrder()
    {
        Assert.That(
            InterfaceDispatchRecovery.TryResolveVirtualInvokeDataOffsets(
                isArmV7: true, pointerSize: 4, observedMethodPointerOffset: 4,
                out var methodInfoOffset, out var methodPointerOffset),
            Is.True);
        Assert.That(methodPointerOffset, Is.EqualTo(4));
        Assert.That(methodInfoOffset, Is.EqualTo(0));
    }

    [Test]
    public void PreservesAarch64VirtualInvokeDataFieldOrder()
    {
        Assert.That(
            InterfaceDispatchRecovery.TryResolveVirtualInvokeDataOffsets(
                isArmV7: false, pointerSize: 8, observedMethodPointerOffset: 0,
                out var methodInfoOffset, out var methodPointerOffset),
            Is.True);
        Assert.That(methodPointerOffset, Is.EqualTo(0));
        Assert.That(methodInfoOffset, Is.EqualTo(8));
    }

    [TestCase(true, 4, 0)]
    [TestCase(true, 8, 4)]
    [TestCase(false, 8, 4)]
    [TestCase(false, 4, 0)]
    public void RejectsUnverifiedVirtualInvokeDataLayouts(
        bool isArmV7, int pointerSize, long observedMethodPointerOffset)
    {
        Assert.That(
            InterfaceDispatchRecovery.TryResolveVirtualInvokeDataOffsets(
                isArmV7, pointerSize, observedMethodPointerOffset,
                out var methodInfoOffset, out var methodPointerOffset),
            Is.False);
        Assert.That(methodInfoOffset, Is.EqualTo(-1));
        Assert.That(methodPointerOffset, Is.EqualTo(-1));
    }
}
