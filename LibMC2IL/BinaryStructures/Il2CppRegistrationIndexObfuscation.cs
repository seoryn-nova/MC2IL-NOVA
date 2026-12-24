namespace LibMC2IL.BinaryStructures;

/// <summary>
/// Handles the index encoding observed in the FFNOVA Unity 2018.4.11f1
/// ARMv7 / IL2CPP metadata 24.1 registration tables.
/// </summary>
internal static class Il2CppRegistrationIndexObfuscation
{
    internal const int XorKey = 0x1F1F1F1F;

    // A managed field offset above 1 MiB is not plausible for the Unity game
    // object layouts targeted here. Keeping this bound lets us distinguish the
    // encoded 0x1F1F1Fxx values from offsets that are already valid.
    internal const int MaximumPlausibleFieldOffset = 1 << 20;

    internal static bool IsValid(int value, int limit, bool allowNull)
        => (allowNull && value == -1) || (value >= 0 && value < limit);

    /// <summary>
    /// Leaves valid indices and null sentinels unchanged. Only applies the
    /// observed XOR transform when the raw value is out of range and the
    /// decoded value is valid.
    /// </summary>
    internal static bool TryDecodeIfOutOfRange(int value, int limit, bool allowNull, out int decoded)
    {
        decoded = value;

        if (IsValid(value, limit, allowNull))
            return true;

        var candidate = unchecked(value ^ XorKey);
        if (!IsValid(candidate, limit, allowNull))
            return false;

        decoded = candidate;
        return true;
    }

    /// <summary>
    /// Decodes the field-offset transform confirmed in FFNOVA ARMv7 metadata
    /// 24.1. Offsets already in the plausible range and negative sentinels are
    /// preserved. The caller must supply the exact target-version guard.
    /// </summary>
    internal static int DecodeFieldOffsetIfObfuscated(int rawOffset, bool isFfnovaArmV7Metadata241)
    {
        if (!isFfnovaArmV7Metadata241
            || rawOffset < 0
            || rawOffset <= MaximumPlausibleFieldOffset)
            return rawOffset;

        var candidate = unchecked(rawOffset ^ XorKey);
        return candidate is >= 0 and <= MaximumPlausibleFieldOffset
            ? candidate
            : rawOffset;
    }

    /// <summary>
    /// Decodes the FFNOVA-specific raw field offset first, then applies IL2CPP's
    /// value-type instance header adjustment. Keeps the legacy 32/64-bit
    /// adjustment behavior for non-target binaries.
    /// </summary>
    internal static int NormalizeFieldOffset(
        int rawOffset,
        bool isFfnovaArmV7Metadata241,
        bool is32Bit,
        bool isValueType,
        bool isStatic)
    {
        var offset = DecodeFieldOffsetIfObfuscated(rawOffset, isFfnovaArmV7Metadata241);

        if (offset > 0 && isValueType && !isStatic)
            offset -= is32Bit ? 8 : 16;

        return offset;
    }
}
