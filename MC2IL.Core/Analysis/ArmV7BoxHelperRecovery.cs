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
        0x15, 0x1F, 0x1F, 0x15, 0x1A, 0x1F, 0xBF, 0xFE,
        0x6E, 0xF2, 0xE1, 0xF4, 0x1F, 0x7F, 0xBF, 0xFE,
        0x1A, 0x1F, 0xBF, 0xFE, 0xFA, 0x1F, 0x1F, 0xF4,
        0x1F, 0x4F, 0xBF, 0xFE, 0x17, 0x3F, 0x59, 0xFD,
        0x17, 0x1F, 0x9A, 0xFD, 0x1B, 0x0F, 0xBF, 0xFE,
        0x16, 0x9A, 0xE8, 0xF4, 0x1F, 0x1F, 0x1F, 0xF5,
        0x1F, 0x4F, 0xBF, 0xFC, 0x1A, 0x1F, 0xBF, 0xFE,
        0x6F, 0x93, 0xA2, 0xF7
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
        if (instruction.Operands.Count == 0
            || instruction.Operands[0] is not Immediate target
            || target.UnsignedValue != FreeFire1622BoxHelperAddress)
            return false;

        void Trace(string message)
            => Console.WriteLine(
                $"[FFNOVA_BOX_HELPER_TRACE] Method={method.FullNameWithSignature} {message}");

        var appContext = method.AppContext;
        Trace($"ENTER opcode={instruction.OpCode}; operands={instruction.Operands.Count}; "
            + $"values=[{string.Join(" | ", instruction.Operands)}]");

        if (appContext.InstructionSet is not ArmV7InstructionSet)
        {
            Trace($"REJECT instructionSet={appContext.InstructionSet.GetType().Name}");
            return false;
        }
        if (appContext.MetadataVersion != 24.1f || !appContext.Binary.IsLittleEndian)
        {
            Trace($"REJECT metadata={appContext.MetadataVersion}; littleEndian={appContext.Binary.IsLittleEndian}");
            return false;
        }
        if (instruction.OpCode != OpCode.Call || instruction.Operands.Count < 4)
        {
            Trace($"REJECT opcode={instruction.OpCode}; operandCount={instruction.Operands.Count}");
            return false;
        }
        if (instruction.Operands[1] is not LocalVariable destination)
        {
            Trace($"REJECT destinationClrType={instruction.Operands[1].GetType().FullName}");
            return false;
        }
        var boxedType = instruction.Operands[2] switch
        {
            // Before/after metadata resolution the explicit typeof operand can
            // be represented as Il2CppClass<T>, not as a managed System.Type.
            RuntimeClassTypeAnalysisContext runtimeClass => runtimeClass.RepresentedType,
            LocalVariable { Type: RuntimeClassTypeAnalysisContext runtimeClass } => runtimeClass.RepresentedType,
            TypeAnalysisContext type => type,
            LocalVariable { Type: { } type } => type,
            _ => null
        };
        if (boxedType == null)
        {
            Trace($"REJECT typeArgumentClrType={instruction.Operands[2].GetType().FullName}; "
                + $"typeArgument={instruction.Operands[2]}");
            return false;
        }
        if (instruction.Operands[3] is not AddressOf { Target: LocalVariable value })
        {
            Trace($"REJECT sourceClrType={instruction.Operands[3].GetType().FullName}; "
                + $"source={instruction.Operands[3]}");
            return false;
        }

        var sourceType = value.Type;
        var sourceValueType = sourceType switch
        {
            ByRefTypeAnalysisContext byReference => byReference.ElementType,
            PinnedTypeAnalysisContext pinned => pinned.ElementType,
            _ => sourceType
        };
        var destinationType = destination.Type;
        Trace($"SHAPE destinationType={destinationType?.GetType().Name}:{destinationType?.FullName}; "
            + $"boxedType={boxedType.GetType().Name}:{boxedType.FullName}; boxedIsValue={boxedType.IsValueType}; "
            + $"sourceType={sourceType?.GetType().Name}:{sourceType?.FullName}; "
            + $"sourceElementType={sourceValueType?.GetType().Name}:{sourceValueType?.FullName}; "
            + $"sourceIsValue={sourceValueType?.IsValueType}");

        // This helper can also return a reference unchanged. Only rewrite the
        // observed value-type form, where the managed byref's exact element type
        // matches the represented type behind the native Il2CppClass handle.
        if (!boxedType.IsValueType)
        {
            Trace("REJECT represented boxed type is not a value type.");
            return false;
        }
        if (sourceValueType is not { IsValueType: true }
            || !string.Equals(sourceValueType.FullName, boxedType.FullName, StringComparison.Ordinal))
        {
            Trace("REJECT source byref does not carry the exact boxed value type.");
            return false;
        }
        if (destinationType is not { FullName: "System.Object" })
        {
            Trace("REJECT destination is not System.Object.");
            return false;
        }

        if (!appContext.Binary.TryMapVirtualAddressToRaw(FreeFire1622BoxHelperAddress, out var rawOffset))
        {
            Trace("REJECT helper address is not file-backed.");
            return false;
        }

        var content = appContext.Binary.GetRawBinaryContent();
        if (rawOffset < 0 || rawOffset > content.Length - FreeFire1622BoxHelperBytes.Length)
        {
            Trace($"REJECT helper bytes out of range rawOffset={rawOffset}; length={content.Length}.");
            return false;
        }

        var nativeBytes = content.Slice((int)rawOffset, FreeFire1622BoxHelperBytes.Length);
        if (!MatchesFreeFire1622BoxHelperFingerprint(
                appContext.MetadataVersion,
                isArmV7: true,
                appContext.Binary.IsLittleEndian,
                FreeFire1622BoxHelperAddress,
                nativeBytes))
        {
            Trace("REJECT original 148-byte helper fingerprint mismatch.");
            return false;
        }

        // OpCode.Box consumes [destination, boxed type, byref value]. IlGenerator
        // already lowers this to a genuine CIL box instruction and loads the
        // value (not the managed pointer) from the address operand.
        var byrefValue = instruction.Operands[3];
        instruction.OpCode = OpCode.Box;
        instruction.SetOperands([destination, boxedType, byrefValue]);
        Trace($"ACCEPT Box type={boxedType.FullName}; source={value}; destination={destination}.");
        return true;
    }
}
