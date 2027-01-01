using System;
using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

/// <summary>
/// Finds exception throw helper functions. These eventually look up the type they throw by name
/// (via <c>Class::FromName(corlib, "System", "NullReferenceException")</c>), so the type name appears
/// as a plain C string in the helper's body.
/// </summary>
public static class ThrowHelperRecovery
{
    private const int MaxDepth = 5;
    private const int MaxRaiserDepth = 3;
    private const int MaxStringLength = 64;

    // Unity 2018.4 / metadata 24.1 Free Fire 1.62.2 ARMv7 has a compact
    // exception-raise entry at this exact .ARM.exidx function start. Its
    // 52-byte body is opaque to the current ARM lifter, so validate the
    // original bytes before treating it as a generic exception sink.
    private const ulong FreeFire1622ArmV7ExceptionRaiseAddress = 0x0078F670UL;
    private static readonly byte[] FreeFire1622ArmV7ExceptionRaiseBytes =
        new byte[] { 0x0F, 0x53, 0x32, 0xF6, 0x17, 0xAF, 0x92, 0xFD, 0x1F, 0x5F, 0xBF, 0xFE, 0xDB, 0xE0, 0xE0, 0xF4, 0x1B, 0x1F, 0xBF, 0xFC, 0x60, 0xA1, 0xE8, 0xF4, 0x0F, 0x0F, 0x80, 0xFA, 0x1F, 0x3F, 0xBF, 0xFC, 0x1F, 0x5F, 0x9F, 0xFA, 0x1E, 0x0F, 0x90, 0xFF, 0x10, 0xFF, 0xBF, 0xFE, 0x63, 0xA1, 0xE8, 0xF5, 0xAF, 0x0F, 0x66, 0x1C };
 
    // Free Fire 1.62.2 ARMv7's 72-byte factory reads the literal
    // "ArrayTypeMismatchException", resolves the class, and returns the new
    // exception object to the following 0x78F670 raise helper.
    private const ulong FreeFire1622ArmV7ArrayTypeMismatchFactoryAddress = 0x00790DD8UL;
    private static readonly byte[] FreeFire1622ArmV7ArrayTypeMismatchFactoryBytes =
        new byte[] { 0x10, 0x4C, 0x2D, 0xE9, 0x08, 0xB0, 0x8D, 0xE2, 0x18, 0x00, 0x9F, 0xE5, 0x00, 0x40, 0x8F, 0xE0, 0xA0, 0x21, 0x00, 0xEB, 0x10, 0x20, 0x8F, 0xE2, 0x04, 0x10, 0xA0, 0xE1, 0x00, 0x30, 0xA0, 0xE3, 0x10, 0x4C, 0xBD, 0xE8, 0x30, 0xFD, 0xFF, 0xEA, 0x9D, 0xDA, 0xF1, 0x02, 0x41, 0x72, 0x72, 0x61, 0x79, 0x54, 0x79, 0x70, 0x65, 0x4D, 0x69, 0x73, 0x6D, 0x61, 0x74, 0x63, 0x68, 0x45, 0x78, 0x63, 0x65, 0x70, 0x74, 0x69, 0x6F, 0x6E, 0x00, 0x00 };

    public static TypeAnalysisContext? GetThrownException(ApplicationAnalysisContext appContext, ulong address)
    {
        if (!appContext.ThrowHelperNamesByAddress.TryGetValue(address, out var name))
        {
            name = MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryHelper(appContext, address)
                ? "System.ArrayTypeMismatchException"
                : ResolveName(appContext, address, 0, []);
            appContext.ThrowHelperNamesByAddress.TryAdd(address, name);
        }

        if (name == null)
            return null;

        var type = appContext.LibMC2ILContext.ReflectionCache.GetType(name);

        return type == null ? null : appContext.ResolveContextForType(type);
    }

    // Whether the provided method raises whatever exception it is handed
    // e.g. il2cpp_codegen_raise_exception, il2cpp_codegen_rethrow_exception, vm::Exception::Raise
    public static bool IsExceptionRaiser(ApplicationAnalysisContext appContext, ulong address)
    {
        if (address == 0)
            return false;

        // The pinned Free Fire helper cannot be proven by linear disassembly:
        // its exact exidx-bounded body decodes as opaque/invalid ARM instructions.
        // Accept it only for this exact ARMv7, little-endian, metadata-24.1
        // byte fingerprint. All other addresses continue through the normal
        // call-graph proof below.
        if (MatchesFreeFire1622ArmV7ExceptionRaiseHelper(appContext, address))
        {
            appContext.ExceptionRaisersByAddress[address] = true;
            return true;
        }

        if (appContext.ExceptionRaisersByAddress.TryGetValue(address, out var cached))
            return cached;

        var raise = appContext.GetOrCreateKeyFunctionAddresses().il2cpp_vm_exception_raise;

        if (raise == 0)
            return false;

        bool result;
        if (appContext.InstructionSet is ArmV7InstructionSet)
        {
            result = ReachesCall(appContext, address, raise, 0, []);
        }
        else
        {
            // Some helpers go directly to the native throw routine instead of Exception::Raise.
            var nativeThrow = appContext.InstructionSet.InspectPotentialThrowHelper(appContext, raise).CallTargets.LastOrDefault();
            result = nativeThrow != 0 && ReachesCall(appContext, address, nativeThrow, 0, []);
        }

        appContext.ExceptionRaisersByAddress[address] = result;
        return result;
    }

    internal static bool ShouldDeferFreeFire1622CastRaiser(
        float metadataVersion, bool isArmV7, ulong methodPointer, ulong target)
    {
        var nativeMethodPointer = methodPointer & ~1UL;
        var isLoadPendingGame = nativeMethodPointer == 0x01F640F4UL;
        var isCOWGameEntryAwake = nativeMethodPointer == 0x00A11110UL;
        var isGameStartupTypedCreateUi = nativeMethodPointer == 0x010E9904UL;
        return metadataVersion == 24.1f
            && isArmV7
            && (isLoadPendingGame || isCOWGameEntryAwake || isGameStartupTypedCreateUi)
            && (target & ~1UL) == FreeFire1622ArmV7ExceptionRaiseAddress;
    }

    internal static bool MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
        float metadataVersion, bool isArmV7, bool isLittleEndian, ulong address, byte[] functionBytes)
        => metadataVersion == 24.1f
            && isArmV7
            && isLittleEndian
            && address == FreeFire1622ArmV7ExceptionRaiseAddress
            && ByteArraysEqual(functionBytes, FreeFire1622ArmV7ExceptionRaiseBytes);


    internal static bool MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
        float metadataVersion, bool isArmV7, bool isLittleEndian, ulong address, byte[] functionBytes)
        => metadataVersion == 24.1f
            && isArmV7
            && isLittleEndian
            && address == FreeFire1622ArmV7ArrayTypeMismatchFactoryAddress
            && ByteArraysEqual(functionBytes, FreeFire1622ArmV7ArrayTypeMismatchFactoryBytes);

    private static bool MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryHelper(
        ApplicationAnalysisContext appContext, ulong address)
    {
        if (appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f
            || !appContext.Binary.IsLittleEndian
            || address != FreeFire1622ArmV7ArrayTypeMismatchFactoryAddress
            || !appContext.Binary.TryMapVirtualAddressToRaw(address, out var rawOffset))
            return false;

        var content = appContext.Binary.GetRawBinaryContent();
        if (rawOffset < 0 || rawOffset > content.Length - FreeFire1622ArmV7ArrayTypeMismatchFactoryBytes.Length)
            return false;

        var functionBytes = new byte[FreeFire1622ArmV7ArrayTypeMismatchFactoryBytes.Length];
        for (var i = 0; i < functionBytes.Length; i++)
            functionBytes[i] = content[(int)rawOffset + i];

        return MatchesFreeFire1622ArmV7ArrayTypeMismatchFactoryFingerprint(
            appContext.MetadataVersion,
            isArmV7: true,
            appContext.Binary.IsLittleEndian,
            address,
            functionBytes);
    }

    private static bool ByteArraysEqual(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length)
            return false;

        for (var i = 0; i < left.Length; i++)
            if (left[i] != right[i])
                return false;

        return true;
    }

    private static bool MatchesFreeFire1622ArmV7ExceptionRaiseHelper(
        ApplicationAnalysisContext appContext, ulong address)
    {
        if (appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f
            || !appContext.Binary.IsLittleEndian
            || address != FreeFire1622ArmV7ExceptionRaiseAddress
            || !appContext.Binary.TryMapVirtualAddressToRaw(address, out var rawOffset))
            return false;

        var content = appContext.Binary.GetRawBinaryContent();
        if (rawOffset < 0 || rawOffset > content.Length - FreeFire1622ArmV7ExceptionRaiseBytes.Length)
            return false;

        var functionBytes = new byte[FreeFire1622ArmV7ExceptionRaiseBytes.Length];
        for (var i = 0; i < functionBytes.Length; i++)
            functionBytes[i] = content[(int)rawOffset + i];

        return MatchesFreeFire1622ArmV7ExceptionRaiseFingerprint(
            appContext.MetadataVersion,
            isArmV7: true,
            appContext.Binary.IsLittleEndian,
            address,
            functionBytes);
    }

    private static bool ReachesCall(ApplicationAnalysisContext appContext, ulong address, ulong wanted, int depth, HashSet<ulong> visited)
    {
        if (address == wanted)
            return true;

        if (depth >= MaxRaiserDepth || !visited.Add(address))
            return false;

        var callTargets = appContext.InstructionSet is ArmV7InstructionSet
            ? ArmV7InstructionSet.GetStraightLineCallTargets(appContext, address)
            : appContext.InstructionSet.InspectPotentialThrowHelper(appContext, address).CallTargets;

        return callTargets.Any(target => ReachesCall(appContext, target, wanted, depth + 1, visited));
    }

    private static string? ResolveName(ApplicationAnalysisContext appContext, ulong address, int depth, HashSet<ulong> path)
    {
        if (address == 0 || depth >= MaxDepth || !path.Add(address))
            return null;

        var (dataReferences, callTargets) = appContext.InstructionSet is NewArmV8InstructionSet arm64
            ? arm64.InspectPotentialThrowHelper(appContext, address, true)
            : appContext.InstructionSet.InspectPotentialThrowHelper(appContext, address);

        var name = FindExceptionName(appContext, dataReferences);

        if (name == null)
        {
            foreach (var target in callTargets)
            {
                name = ResolveName(appContext, target, depth + 1, path);

                if (name != null)
                    break;
            }
        }

        path.Remove(address);
        return name;
    }

    private static string? FindExceptionName(ApplicationAnalysisContext appContext, IReadOnlyList<ulong> dataReferences)
    {
        foreach (var address in dataReferences)
            if (ReadCStringAtVirtualAddress(appContext, address) is { } text && text.EndsWith("Exception", StringComparison.Ordinal))
                return text;

        return null;
    }

    //TODO didn't we have a helper for this somewhere? Can't find it. Maybe got deleted. Maybe it's just too late
    internal static string? ReadCStringAtVirtualAddress(ApplicationAnalysisContext appContext, ulong address, int maxLength = MaxStringLength)
    {
        long offset;

        try
        {
            offset = appContext.Binary.MapVirtualAddressToRaw(address, false);
        }
        catch
        {
            return null;
        }

        if (offset <= 0)
            return null;

        var content = appContext.Binary.GetRawBinaryContent();
        var end = offset;

        while (end < content.Length && end - offset < maxLength && content[(int)end] != 0)
        {
            var c = content[(int)end];

            if (c < 32 || c >= 127)
                return null;

            end++;
        }

        if (end == offset || end >= content.Length || content[(int)end] != 0)
            return null;

        var characters = new char[end - offset];

        for (var i = 0; i < characters.Length; i++)
            characters[i] = (char)content[(int)offset + i];

        return new string(characters);
    }
}