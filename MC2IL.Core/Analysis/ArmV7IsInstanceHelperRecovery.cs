using System;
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
        Convert.FromHexString(
            "F0482DE910B08DE208D04DE20040A0E10150A0E10060A0E3000054E32500000A007094E50500A0E10710A0E135EE" +
            "FEEB000050E31E00001ABF00D7E5080010E31C00000A0500A0E101EFFEEB010050E31200001A380095E5000050E3" +
            "14109015000051130D00000A080094E5002090E5003092E504208DE233FF2FE1000050E3060000BA04009DE50000" +
            "50E30300000A001090E5081091E531FF2FE1040000EA1C009FE500009FE7040090E5050050E10040A0130460A0E1" +
            "0600A0E110D04BE2F088BDE8FC2B9403");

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
        if (instruction.OpCode != OpCode.Call
            || instruction.Operands.Count < 4
            || instruction.Operands[0] is not StringLiteral { Value: HelperName })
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

        if (!TryRewriteCallShape(instruction, targetType))
            return false;

        if (method.ShouldTraceFfnovaSemantic)
            Console.WriteLine(
                $"[ARMV7_ISINSTANCE_HELPER_ACCEPTED] method={method.FullNameWithSignature}; "
                + $"target=0x{FreeFire1622IsInstanceHelperAddress:X8}; type={targetType.FullName}");
        return true;
    }

    internal static bool TryRewriteCallShape(Instruction instruction, TypeAnalysisContext targetType)
    {
        if (instruction is not
            {
                OpCode: OpCode.Call,
                Operands:
                [
                    StringLiteral { Value: HelperName },
                    LocalVariable destination,
                    LocalVariable source,
                    ..
                ]
            }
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
