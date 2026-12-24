namespace LibMC2IL.BinaryStructures;

/// <summary>
/// Handles the index encoding observed in the FFNOVA Unity 2018.4.11f1
/// ARMv7 / IL2CPP metadata 24.1 registration tables.
/// </summary>
internal static class Il2CppRegistrationIndexObfuscation
{
    internal const int XorKey = 0x1F1F1F1F;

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
}
