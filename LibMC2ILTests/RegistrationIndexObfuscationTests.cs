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
    public void DecodesObservedFfnovaArmV7FieldOffset()
    {
        Assert.Equal(68, Il2CppRegistrationIndexObfuscation.DecodeFieldOffsetIfObfuscated(
            522133339, isFfnovaArmV7Metadata241: true));
    }

    [Fact]
    public void LeavesAlreadyValidFieldOffsetUnchanged()
    {
        Assert.Equal(68, Il2CppRegistrationIndexObfuscation.DecodeFieldOffsetIfObfuscated(
            68, isFfnovaArmV7Metadata241: true));
    }

    [Fact]
    public void PreservesMissingFieldOffsetSentinel()
    {
        Assert.Equal(-1, Il2CppRegistrationIndexObfuscation.DecodeFieldOffsetIfObfuscated(
            -1, isFfnovaArmV7Metadata241: true));
    }

    [Fact]
    public void DecodesValueTypeOffsetBeforeRemovingArmV7ObjectHeader()
    {
        // 522133339 XOR 0x1F1F1F1F = 68; a value-type instance offset
        // is then adjusted by the 8-byte ARMv7 IL2CPP object header.
        Assert.Equal(60, Il2CppRegistrationIndexObfuscation.NormalizeFieldOffset(
            522133339,
            isFfnovaArmV7Metadata241: true,
            is32Bit: true,
            isValueType: true,
            isStatic: false));
    }

    [Fact]
    public void PreservesStaticValueTypeFieldOffsetWithoutHeaderAdjustment()
    {
        Assert.Equal(68, Il2CppRegistrationIndexObfuscation.NormalizeFieldOffset(
            522133339,
            isFfnovaArmV7Metadata241: true,
            is32Bit: true,
            isValueType: true,
            isStatic: true));
    }

    [Fact]
    public void RetainsLegacyX64ValueTypeHeaderAdjustment()
    {
        Assert.Equal(48, Il2CppRegistrationIndexObfuscation.NormalizeFieldOffset(
            64,
            isFfnovaArmV7Metadata241: false,
            is32Bit: false,
            isValueType: true,
            isStatic: false));
    }

    [Fact]
    public void DoesNotDecodeFieldOffsetsForOtherTargets()
    {
        Assert.Equal(522133339, Il2CppRegistrationIndexObfuscation.DecodeFieldOffsetIfObfuscated(
            522133339, isFfnovaArmV7Metadata241: false));
    }

    [Fact]
    public void PreservesUnrecognizedLargeFieldOffset()
    {
        const int rawOffset = int.MaxValue;
        Assert.Equal(rawOffset, Il2CppRegistrationIndexObfuscation.DecodeFieldOffsetIfObfuscated(
            rawOffset, isFfnovaArmV7Metadata241: true));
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
