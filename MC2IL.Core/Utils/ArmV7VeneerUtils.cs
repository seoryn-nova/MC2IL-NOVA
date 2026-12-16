using System;

namespace MC2IL.Core.Utils;

/// <summary>
/// Conservative decoders for small ARMv7 call veneers.
/// </summary>
public static class ArmV7VeneerUtils
{
    /// <summary>
    /// Resolves the ARM sequence:
    /// <code>
    /// ldr ip, [pc]
    /// add pc, pc, ip
    /// .word targetOffset
    /// </code>
    /// The ADD instruction reads PC as its own address plus eight, so the
    /// final target is <c>address + 12 + targetOffset</c>.
    /// Only this exact instruction pair is accepted.
    /// </summary>
    public static bool TryResolveArmLdrIpAddPcVeneer(
        ulong address,
        byte[] bytes,
        bool isLittleEndian,
        out ulong targetAddress)
    {
        targetAddress = 0;
        if (bytes is null || bytes.Length < 12 || (address & 3UL) != 0
            || address > ulong.MaxValue - 12)
            return false;

        // Exact ARM encodings for "ldr ip, [pc]" and "add pc, pc, ip".
        // Requiring an exact match avoids interpreting arbitrary instructions
        // or data as a branch veneer.
        const uint LdrIpFromPc = 0xE59FC000;
        const uint AddPcPcIp = 0xE08FF00C;

        if (ReadUInt32(bytes, 0, isLittleEndian) != LdrIpFromPc
            || ReadUInt32(bytes, 4, isLittleEndian) != AddPcPcIp)
            return false;

        var targetOffset = ReadUInt32(bytes, 8, isLittleEndian);
        var pcAfterAdd = address + 12;
        if (targetOffset > ulong.MaxValue - pcAfterAdd)
            return false;

        var candidate = pcAfterAdd + targetOffset;
        if ((candidate & 3UL) != 0)
            return false;

        targetAddress = candidate;
        return true;
    }

    private static uint ReadUInt32(byte[] bytes, int offset, bool isLittleEndian)
    {
        if (isLittleEndian)
        {
            return (uint)bytes[offset]
                | ((uint)bytes[offset + 1] << 8)
                | ((uint)bytes[offset + 2] << 16)
                | ((uint)bytes[offset + 3] << 24);
        }

        return ((uint)bytes[offset] << 24)
            | ((uint)bytes[offset + 1] << 16)
            | ((uint)bytes[offset + 2] << 8)
            | (uint)bytes[offset + 3];
    }
}
