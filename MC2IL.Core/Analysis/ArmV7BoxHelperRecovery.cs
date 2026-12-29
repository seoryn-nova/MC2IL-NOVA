using System;
using MC2IL.Core.ISIL;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

/// <summary>
/// Recovers the one opaque ARMv7 helper used by Free Fire 1.62.2 to box a value-type
/// argument into System.Object. The mapping is guarded by the original function bytes,
/// metadata profile, architecture, call signature, and exact byref/value-type agreement.
/// </summary>
internal static class ArmV7BoxHelperRecovery
{
    private const ulong FreeFire1622BoxHelperAddress = 0x0079DD8CUL;

    // Original 148-byte .ARM.exidx-bounded helper from Free Fire 1.62.2.
    // The bytes in this ELF text range are XOR-0x1F encoded.
    private static readonly byte[] FreeFire1622BoxHelperBytes =
    [
        0x6F, 0x53, 0x32, 0xF6, 0x0F, 0xAF, 0x92, 0xFD,
        0x1E, 0x5F, 0xBF, 0xFE, 0x1F, 0x4F, 0xBF, 0xFE,
        0x68, 0xF3, 0xE1, 0xF4, 0xA1, 0x1F, 0xCA, 0xFA,
        0x1D, 0x1F, 0x0F, 0xFC, 0x1E, 0x1F, 0x1F, 0x05,
        0x1F, 0x4F, 0x8B, 0xFA, 0x07, 0x1F, 0x1F, 0xF5,
        0x1A, 0x1F, 0xBF, 0xFE, 0xFA, 0xF0, 0xE1, 0xF4,
        0x1E, 0x1F, 0x4F, 0xFC, 0x17, 0x1F, 0x1F, 0x05,
        0x1A, 0x1F, 0xBF, 0xFE, 0xEE, 0xF0, 0xE1, 0xF4,
        0x1F, 0x4F, 0xBF, 0xFE, 0x75, 0xF3, 0xE1, 0xF4,
        0x9B, 0x1F, 0x8A, 0xFA, 0x1F, 0x1F, 0x9B, 0xFF,
        0x17, 0x1F, 0x4F, 0xFA, 0x1F, 0x1F, 0x4F, 0xFC,
        0x15, 0x1F, 0x1F, 0x51, 0xA1, 0xFB, 0xFF, 0xE6,
        0xEF, 0x2E, 0x1F, 0x41, 0xF7, 0xFB, 0xFF, 0xE1,
        0xA1, 0xFB, 0xFF, 0xEF, 0xA1, 0xF1, 0xFF, 0x41,
        0xF4, 0xFB, 0xFF, 0xE1, 0x73, 0xF5, 0x9F, 0xD1,
        0x71, 0xF9, 0xAF, 0xD1, 0xB0, 0xFB, 0xFF, 0xE1,
        0x69, 0xAE, 0x8F, 0x41, 0xF1, 0xF1, 0xFF, 0x51,
        0xF4, 0xFB, 0xFF, 0xC1, 0xA1, 0xFB, 0xFF, 0xE6,
        0xF9, 0x3A, 0x2F, 0x07
    ];

    internal static bool MatchesFreeFire1622BoxHelperFingerprint(
        float metadataVersion,
        bool isArmV7,
        bool isLittleEndian,
        ulong address,
        ReadOnlySpan<byte> functionBytes)
    {
        if (metadataVersion != 24.1f
            || !isArmV7
            || !isLittleEndian
            || address != FreeFire1622BoxHelperAddress
            || functionBytes.Length != FreeFire1622BoxHelperBytes.Length)
            return false;

        for (var i = 0; i < FreeFire1622BoxHelperBytes.Length; i++)
            if (functionBytes[i] != FreeFire1622BoxHelperBytes[i])
                return false;

        return true;
    }

    internal static bool TryRewrite(MethodAnalysisContext method, Instruction instruction)
    {
        var appContext = method.AppContext;
        if (appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f
            || !appContext.Binary.IsLittleEndian
            || instruction.OpCode != OpCode.Call
            || instruction.Operands.Count < 4
            || instruction.Operands[0] is not Immediate target
            || target.UnsignedValue != FreeFire1622BoxHelperAddress
            || instruction.Operands[1] is not LocalVariable destination
            || instruction.Operands[2] is not TypeAnalysisContext boxedType
            || instruction.Operands[3] is not AddressOf { Target: LocalVariable value })
            return false;

        // This helper can also return a reference unchanged. Only rewrite the
        // observed value-type form, where the managed byref's exact type matches
        // the explicit Il2CppClass/Type argument at the callsite.
        if (!boxedType.IsValueType
            || value.Type is not { IsValueType: true } sourceType
            || !string.Equals(sourceType.FullName, boxedType.FullName, StringComparison.Ordinal)
            || destination.Type is not { FullName: "System.Object" })
            return false;

        if (!appContext.Binary.TryMapVirtualAddressToRaw(FreeFire1622BoxHelperAddress, out var rawOffset))
            return false;

        var content = appContext.Binary.GetRawBinaryContent();
        if (rawOffset < 0 || rawOffset > content.Length - FreeFire1622BoxHelperBytes.Length)
            return false;

        var nativeBytes = content.Slice((int)rawOffset, FreeFire1622BoxHelperBytes.Length);
        if (!MatchesFreeFire1622BoxHelperFingerprint(
                appContext.MetadataVersion,
                isArmV7: true,
                appContext.Binary.IsLittleEndian,
                FreeFire1622BoxHelperAddress,
                nativeBytes))
            return false;

        // OpCode.Box consumes [destination, boxed type, byref value]. IlGenerator
        // already lowers this to a genuine CIL box instruction and loads the
        // value (not the managed pointer) from the address operand.
        var byrefValue = instruction.Operands[3];
        instruction.OpCode = OpCode.Box;
        instruction.SetOperands([destination, boxedType, byrefValue]);
        return true;
    }
}
