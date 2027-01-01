using System;
using System.Linq;
using MC2IL.Core.ISIL;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

internal static class ArmV7IsInstanceHelperRecovery
{
    private const ulong FreeFire1622IsInstanceHelperAddress = 0x0079E0CCUL;
    private const string HelperName = "il2cpp_vm_object_is_inst";

    // Exact 200-byte function body from the Free Fire 1.62.2 libil2cpp.so image.
    private static readonly byte[] FreeFire1622IsInstanceHelperBytes =
        new byte[]
        {
            0xF0, 0x48, 0x2D, 0xE9, 0x10, 0xB0, 0x8D, 0xE2, 0x08, 0xD0, 0x4D, 0xE2,
            0x00, 0x40, 0xA0, 0xE1, 0x01, 0x50, 0xA0, 0xE1, 0x00, 0x60, 0xA0, 0xE3,
            0x00, 0x00, 0x54, 0xE3, 0x25, 0x00, 0x00, 0x0A, 0x00, 0x70, 0x94, 0xE5,
            0x05, 0x00, 0xA0, 0xE1, 0x07, 0x10, 0xA0, 0xE1, 0x35, 0xEE, 0xFE, 0xEB,
            0x00, 0x00, 0x50, 0xE3, 0x1E, 0x00, 0x00, 0x1A, 0xBF, 0x00, 0xD7, 0xE5,
            0x08, 0x00, 0x10, 0xE3, 0x1C, 0x00, 0x00, 0x0A, 0x05, 0x00, 0xA0, 0xE1,
            0x01, 0xEF, 0xFE, 0xEB, 0x01, 0x00, 0x50, 0xE3, 0x12, 0x00, 0x00, 0x1A,
            0x38, 0x00, 0x95, 0xE5, 0x00, 0x00, 0x50, 0xE3, 0x14, 0x10, 0x90, 0x15,
            0x00, 0x00, 0x51, 0x13, 0x0D, 0x00, 0x00, 0x0A, 0x08, 0x00, 0x94, 0xE5,
            0x00, 0x20, 0x90, 0xE5, 0x00, 0x30, 0x92, 0xE5, 0x04, 0x20, 0x8D, 0xE2,
            0x33, 0xFF, 0x2F, 0xE1, 0x00, 0x00, 0x50, 0xE3, 0x06, 0x00, 0x00, 0xBA,
            0x04, 0x00, 0x9D, 0xE5, 0x00, 0x00, 0x50, 0xE3, 0x03, 0x00, 0x00, 0x0A,
            0x00, 0x10, 0x90, 0xE5, 0x08, 0x10, 0x91, 0xE5, 0x31, 0xFF, 0x2F, 0xE1,
            0x04, 0x00, 0x00, 0xEA, 0x1C, 0x00, 0x9F, 0xE5, 0x00, 0x00, 0x9F, 0xE7,
            0x04, 0x00, 0x90, 0xE5, 0x05, 0x00, 0x50, 0xE1, 0x00, 0x40, 0xA0, 0x13,
            0x04, 0x60, 0xA0, 0xE1, 0x06, 0x00, 0xA0, 0xE1, 0x10, 0xD0, 0x4B, 0xE2,
            0xF0, 0x88, 0xBD, 0xE8, 0xFC, 0x2B, 0x94, 0x03,
        };

    internal static bool MatchesFreeFire1622IsInstanceHelperFingerprint(
        float metadataVersion, bool isArmV7, bool isLittleEndian, ulong address,
        ReadOnlySpan<byte> functionBytes)
    {
        return metadataVersion == 24.1f
            && isArmV7
            && isLittleEndian
            && address == FreeFire1622IsInstanceHelperAddress
            && functionBytes.SequenceEqual(FreeFire1622IsInstanceHelperBytes);
    }

    internal static bool TryRewrite(MethodAnalysisContext method, Instruction instruction)
    {
        if (instruction.OpCode != OpCode.Call || instruction.Operands.Count < 4)
            return false;

        var namedHelper = instruction.Operands[0] is StringLiteral { Value: HelperName };
        var directArmV7Helper = instruction.Operands[0] is Immediate
        {
            UnsignedValue: FreeFire1622IsInstanceHelperAddress
        };
        if (!namedHelper && !directArmV7Helper)
            return false;

        var appContext = method.AppContext;
        if (appContext.MetadataVersion != 24.1f
            || appContext.InstructionSet is not ArmV7InstructionSet
            || !appContext.Binary.is32Bit
            || !appContext.Binary.IsLittleEndian)
            return false;

        var targetType = ArmV7BoxHelperRecovery.ResolveBoxedType(method, instruction.Operands[3]);
        if (targetType == null || !MetadataResolver.IsDefinitelyReferenceType(targetType))
        {
            if (method.ShouldTraceFfnovaSemantic)
                Console.WriteLine(
                    $"[ARMV7_ISINSTANCE_HELPER_REJECTED] method={method.FullNameWithSignature}; "
                    + $"reason=unresolved-or-not-reference-target; typeHandle={instruction.Operands[3]}");
            return false;
        }

        if (!appContext.Binary.TryMapVirtualAddressToRaw(
                FreeFire1622IsInstanceHelperAddress, out var rawOffset)
            || rawOffset < 0
            || rawOffset > appContext.Binary.RawLength - FreeFire1622IsInstanceHelperBytes.Length)
            return false;

        var nativeBytes = appContext.Binary.GetRawBinaryContent().Slice(
            (int)rawOffset, FreeFire1622IsInstanceHelperBytes.Length);
        if (!MatchesFreeFire1622IsInstanceHelperFingerprint(
                appContext.MetadataVersion, true, appContext.Binary.IsLittleEndian,
                FreeFire1622IsInstanceHelperAddress, nativeBytes))
            return false;

        // The ARMv7 decoder represents a direct BL to this private helper as
        // an Immediate address, not as the helper-name StringLiteral used by
        // exported/internal-call paths. Accept that form only after the exact
        // 200-byte FF 1.62.2 fingerprint above has been verified.
        if (directArmV7Helper
            ? !TryRewriteVerifiedAddressCallShape(instruction, targetType)
            : !TryRewriteCallShape(instruction, targetType))
            return false;

        if (method.ShouldTraceFfnovaSemantic)
            Console.WriteLine(
                $"[ARMV7_ISINSTANCE_HELPER_ACCEPTED] method={method.FullNameWithSignature}; "
                + $"target=0x{FreeFire1622IsInstanceHelperAddress:X8}; type={targetType.FullName}");
        return true;
    }

    internal static bool TryRewriteCallShape(Instruction instruction, TypeAnalysisContext targetType)
        => TryRewriteCallShape(instruction, targetType, allowVerifiedNativeAddress: false);

    internal static bool TryRewriteVerifiedAddressCallShape(
        Instruction instruction, TypeAnalysisContext targetType)
        => TryRewriteCallShape(instruction, targetType, allowVerifiedNativeAddress: true);

    private static bool TryRewriteCallShape(
        Instruction instruction,
        TypeAnalysisContext targetType,
        bool allowVerifiedNativeAddress)
    {
        if (instruction is not
            {
                OpCode: OpCode.Call,
                Operands:
                [
                    var target,
                    LocalVariable destination,
                    LocalVariable source,
                    ..
                ]
            }
            || !(target is StringLiteral { Value: HelperName }
                || allowVerifiedNativeAddress
                    && target is Immediate { UnsignedValue: FreeFire1622IsInstanceHelperAddress })
            || !MetadataResolver.IsDefinitelyReferenceType(targetType)
            || source.Type == null
            || source.Type.IsValueType
            || destination.IsReturn)
            return false;

        // The native helper returns the original object when compatible and null
        // otherwise. This is the exact observable contract of CIL isinst.
        destination.Type = targetType;
        instruction.OpCode = OpCode.IsInstance;
        instruction.SetOperands(destination, source, targetType);
        return true;
    }
}
