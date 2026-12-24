using LibMC2IL.BinaryStructures;
using Xunit;

namespace LibMC2ILTests;

public class RegistrationIndexObfuscationTests
{
    [Fact]
    public void DecodesObservedArmV7MethodSpecIndex()
    {
        Assert.True(Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(
            522130956, 91178, false, out var decoded));
        Assert.Equal(2323, decoded);
    }

    [Fact]
    public void LeavesAlreadyValidIndexUnchanged()
    {
        Assert.True(Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(
            1234, 91178, false, out var decoded));
        Assert.Equal(1234, decoded);
    }

    [Fact]
    public void PreservesNullSentinel()
    {
        Assert.True(Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(
            -1, 11753, true, out var decoded));
        Assert.Equal(-1, decoded);
    }

    [Fact]
    public void DecodesEncodedNullSentinel()
    {
        Assert.True(Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(
            unchecked(-1 ^ Il2CppRegistrationIndexObfuscation.XorKey),
            11753, true, out var decoded));
        Assert.Equal(-1, decoded);
    }

    [Fact]
    public void DoesNotInventRepairForUnrecognizedValue()
    {
        const int raw = int.MinValue;
        Assert.False(Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(
            raw, 11753, false, out var decoded));
        Assert.Equal(raw, decoded);
    }
}
