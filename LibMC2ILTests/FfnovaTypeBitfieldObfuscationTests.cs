using LibMC2IL.BinaryStructures;
using Xunit;

namespace LibMC2ILTests;

public class FfnovaTypeBitfieldObfuscationTests
{
    [Fact]
    public void DecodesEncodedClassWhoseRawTagLooksLikePrimitive()
    {
        // Raw 0x0D appears to be R8, but the encoded datapoint resolves to
        // System.IConvertible when the full type bitfield is XOR-decoded.
        const uint rawBits = 0x1F0D1F1F;

        Assert.True(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(0x00120000u, decoded);
        Assert.Equal(Il2CppTypeEnum.IL2CPP_TYPE_CLASS, (Il2CppTypeEnum)((decoded >> 16) & 0xFF));
    }

    [Fact]
    public void DecodesEncodedByRefClassAndPreservesByRefFlag()
    {
        const uint rawBits = 0x5F0D1F1F;

        Assert.True(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(0x40120000u, decoded);
        Assert.Equal(1u, (decoded >> 30) & 1u);
        Assert.Equal(0u, (decoded >> 24) & 0x3Fu);
    }

    [Fact]
    public void DecodesEncodedStringToValueType()
    {
        const uint rawBits = 0x1F0E1F1F;

        Assert.True(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE, (Il2CppTypeEnum)((decoded >> 16) & 0xFF));
        Assert.Equal(0u, decoded & 0xFFFFu);
    }

    [Fact]
    public void LeavesOrdinaryUnencodedTypeBitfieldUnchanged()
    {
        const uint rawBits = 0x000D0000;

        Assert.False(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(rawBits, decoded);
    }

    [Fact]
    public void LeavesUnrecognizedHighByteFingerprintUnchanged()
    {
        const uint rawBits = 0x7F0D1F1F;

        Assert.False(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(rawBits, decoded);
    }

    [Fact]
    public void RejectsFingerprintWhenDecodedTypeTagIsUndefined()
    {
        const uint rawBits = 0x1FE01F1F;

        Assert.False(Il2CppType.TryDecodeFfnovaArmV7TypeBits(rawBits, out var decoded));
        Assert.Equal(rawBits, decoded);
    }
}
