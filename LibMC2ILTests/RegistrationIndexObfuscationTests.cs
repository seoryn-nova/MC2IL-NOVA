using System.Reflection;
using LibMC2IL.BinaryStructures;
using LibMC2IL.Reflection;
using Xunit;

namespace LibMC2ILTests;

public class RegistrationIndexObfuscationTests
{
    [Fact]
    public void DecodesOnlyTheObservedFfnovaU4TypeBitfieldAlias()
    {
        var method = typeof(Il2CppType).GetMethod(
            "TryDecodeObservedFfnovaU4Alias",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        object?[] arguments = [0x1F1F1F10UL, 0x1F161F1Fu, 0u];

        Assert.True((bool)method.Invoke(null, arguments)!);
        Assert.Equal(0x00090000u, arguments[2]);
    }

    [Fact]
    public void DoesNotDecodeTheObservedBitsAtAnotherDatapoint()
    {
        var method = typeof(Il2CppType).GetMethod(
            "TryDecodeObservedFfnovaU4Alias",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        object?[] arguments = [0x1F1F1F11UL, 0x1F161F1Fu, 0u];

        Assert.False((bool)method.Invoke(null, arguments)!);
        Assert.Equal(0x1F161F1Fu, arguments[2]);
    }

    [Fact]
    public void DoesNotDecodeAnotherValidTypeTagWithTheSameDatapoint()
    {
        var method = typeof(Il2CppType).GetMethod(
            "TryDecodeObservedFfnovaU4Alias",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        object?[] arguments = [0x1F1F1F10UL, 0x1F171F1Fu, 0u];

        Assert.False((bool)method.Invoke(null, arguments)!);
        Assert.Equal(0x1F171F1Fu, arguments[2]);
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

    private static int DecodeFfnovaArmV7FieldOffset(int value)
    {
        var method = typeof(LibMC2IL.Il2CppBinary).GetMethod(
            "DecodeFfnovaArmV7FieldOffset24_1",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);
        return (int)method.Invoke(null, [value])!;
    }

    [Fact]
    public void DecodesFfnovaArmV7Metadata241FieldOffsets()
    {
        Assert.Equal(0x44, DecodeFfnovaArmV7FieldOffset(0x1F1F1F5B));
        Assert.Equal(0x20, DecodeFfnovaArmV7FieldOffset(0x1F1F1F3F));
        Assert.Equal(0x0C, DecodeFfnovaArmV7FieldOffset(0x1F1F1F13));
    }

    [Fact]
    public void DecodesFfnovaArmV7StaticFieldOffsetToZero()
    {
        Assert.Equal(0, DecodeFfnovaArmV7FieldOffset(0x1F1F1F1F));
    }

    [Fact]
    public void PreservesUnavailableFieldOffsetSentinel()
    {
        Assert.Equal(-1, DecodeFfnovaArmV7FieldOffset(-1));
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
