using System.Reflection;
using LibMC2IL.BinaryStructures;
using LibMC2IL.Reflection;
using Xunit;

namespace LibMC2ILTests;

public class RegistrationIndexObfuscationTests
{
    [Fact]
    public void DecodesXorMarkedTypedByRefAliasToUInt32()
    {
        var method = typeof(Il2CppType).GetMethod(
            "TryDecodeFfnovaArmV7TypeBits",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        object?[] args = [0x1F161F1Fu, 0u];

        Assert.True((bool)method.Invoke(null, args)!);
        Assert.Equal(0x00090000u, (uint)args[1]!);
    }

    [Fact]
    public void PreservesGenuineTypedByRefWithoutEncryptedModifierMarker()
    {
        var method = typeof(Il2CppType).GetMethod(
            "TryDecodeFfnovaArmV7TypeBits",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        object?[] args = [0x00160000u, 0u];

        Assert.False((bool)method.Invoke(null, args)!);
        Assert.Equal(0x00160000u, (uint)args[1]!);
    }

    [Fact]
    public void ValidatesByteTypeTagsAgainstTheInt32BackedEnum()
    {
        var method = typeof(LibMC2ILReflectionCache).GetMethod(
            "IsDefinedTypeTag",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        Assert.True((bool)method.Invoke(null, [(byte)Il2CppTypeEnum.IL2CPP_TYPE_TYPEDBYREF])!);
        Assert.False((bool)method.Invoke(null, [(byte)0xFE])!);
    }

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
