using System;
using System.Collections.Generic;
using System.Linq;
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
        var boxedType = ResolveBoxedType(method, instruction.Operands[2]);
        if (boxedType == null)
        {
            Trace($"REJECT typeArgumentClrType={instruction.Operands[2].GetType().FullName}; "
                + $"typeArgument={instruction.Operands[2]}; inferredType="
                + $"{(instruction.Operands[2] as LocalVariable)?.Type?.GetType().Name ?? "<none>"}:"
                + $"{(instruction.Operands[2] as LocalVariable)?.Type?.FullName ?? "<none>"}");
            return false;
        }

        var value = instruction.Operands[3] switch
        {
            AddressOf { Target: LocalVariable addressed } => addressed,
            LocalVariable addressLocal => ResolveAddressedStorageLocal(method, addressLocal),
            _ => null
        };
        if (value == null)
        {
            Trace($"REJECT sourceClrType={instruction.Operands[3].GetType().FullName}; "
                + $"source={instruction.Operands[3]}; sourceType="
                + $"{(instruction.Operands[3] as LocalVariable)?.Type?.GetType().Name ?? "<none>"}:"
                + $"{(instruction.Operands[3] as LocalVariable)?.Type?.FullName ?? "<none>"}; "
                + "no unique Move-to-AddressOf storage target was proven.");
            return false;
        }

        var sourceType = ResolveStoredValueType(method, value, new HashSet<LocalVariable>(), 0);
        var destinationType = destination.Type;
        Trace($"SHAPE destinationType={destinationType?.GetType().Name}:{destinationType?.FullName}; "
            + $"boxedType={boxedType.GetType().Name}:{boxedType.FullName}; boxedIsValue={boxedType.IsValueType}; "
            + $"sourceStorage={value}; sourceType={sourceType?.GetType().Name}:{sourceType?.FullName}; "
            + $"sourceIsValue={sourceType?.IsValueType}; declaredStorageType={value.Type?.FullName ?? "<unknown>"}");

        // This helper can also return a reference unchanged. Only rewrite the
        // observed value-type form, where the original byref register is proven
        // to point at a stack/local slot of the exact value type being boxed.
        if (!boxedType.IsValueType)
        {
            Trace("REJECT represented boxed type is not a value type.");
            return false;
        }
        if (sourceType is not { IsValueType: true }
            || !string.Equals(sourceType.FullName, boxedType.FullName, StringComparison.Ordinal))
        {
            Trace("REJECT resolved storage slot does not carry the exact boxed value type.");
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
        // A stack slot can be emitted without its own type even though its only
        // reaching write is a typed Move from the recovered ResourceID array element.
        // Preserve the proven type on that slot before emitting the box operation.
        value.Type ??= sourceType;
        instruction.OpCode = OpCode.Box;
        instruction.SetOperands([destination, boxedType, new AddressOf(value)]);
        Trace($"ACCEPT Box type={boxedType.FullName}; sourceStorage={value}; destination={destination}.");
        return true;
    }

    private static TypeAnalysisContext? ResolveStoredValueType(
        MethodAnalysisContext method,
        LocalVariable storage,
        HashSet<LocalVariable> visiting,
        int depth)
    {
        if (storage.Type != null)
            return storage.Type;
        if (depth >= 16 || !visiting.Add(storage))
            return null;

        try
        {
            var definitions = method.ControlFlowGraph!.Instructions
                .Where(instruction => ReferenceEquals(instruction.Destination, storage))
                .ToArray();
            if (definitions.Length == 0)
                return null;

            TypeAnalysisContext? resolved = null;
            foreach (var definition in definitions)
            {
                if (definition is not { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                    return null;

                var candidate = ResolveStoredValueType(method, source, visiting, depth + 1);
                if (candidate == null)
                    return null;
                if (resolved != null
                    && !string.Equals(resolved.FullName, candidate.FullName, StringComparison.Ordinal))
                    return null;
                resolved ??= candidate;
            }

            return resolved;
        }
        finally
        {
            visiting.Remove(storage);
        }
    }

    internal static TypeAnalysisContext? UnwrapRuntimeClassType(TypeAnalysisContext? type)
    {
        var visited = new HashSet<RuntimeClassTypeAnalysisContext>();
        while (type is RuntimeClassTypeAnalysisContext runtimeClass)
        {
            // An object-header class pointer is only a dispatch upper bound. It is
            // not a typeof/Il2CppClass token and must not become an isinst/cctor target.
            if (runtimeClass.IsVirtualDispatchOnly || !visited.Add(runtimeClass))
                return null;

            type = runtimeClass.RepresentedType;
        }

        return type;
    }

    internal static TypeAnalysisContext? ResolveBoxedType(MethodAnalysisContext method, IOperand typeOperand)
        => ResolveBoxedType(
            method, typeOperand, new HashSet<LocalVariable>(), 0);

    private static TypeAnalysisContext? ResolveBoxedType(
        MethodAnalysisContext method,
        IOperand typeOperand,
        HashSet<LocalVariable> visiting,
        int depth)
    {
        if (depth >= 16)
            return null;

        switch (typeOperand)
        {
            case RuntimeClassTypeAnalysisContext runtimeClass:
                return UnwrapRuntimeClassType(runtimeClass);

            case TypeAnalysisContext type when type is not RuntimeClassTypeAnalysisContext:
                return UnwrapRuntimeClassType(type);

            case LocalVariable local:
            {
                if (local.Type is RuntimeClassTypeAnalysisContext localRuntimeClass)
                    return UnwrapRuntimeClassType(localRuntimeClass);
                if (local.Type is { } knownType)
                    return UnwrapRuntimeClassType(knownType);

                // The native typeof lowering creates an explicit Move from the
                // RuntimeClassTypeAnalysisContext into a temporary. Resolve that
                // exact definition even when the local's type has not converged
                // yet. Loop/SSA Phi aliases are accepted only when every input
                // resolves to the same represented managed type.
                if (!visiting.Add(local))
                    return null;

                try
                {
                    var definitions = method.ControlFlowGraph!.Instructions
                        .Where(instruction => ReferenceEquals(instruction.Destination, local))
                        .ToArray();
                    if (definitions.Length == 0)
                        return null;

                    TypeAnalysisContext? resolved = null;
                    foreach (var definition in definitions)
                    {
                        if (definition.OpCode is not (OpCode.Move or OpCode.Phi)
                            || definition.Operands.Count < 2
                            || !ReferenceEquals(definition.Operands[0], local))
                            return null;

                        for (var i = 1; i < definition.Operands.Count; i++)
                        {
                            var candidate = ResolveBoxedType(
                                method, definition.Operands[i], visiting, depth + 1);
                            if (candidate == null)
                                return null;

                            if (resolved != null
                                && (!string.Equals(resolved.FullName, candidate.FullName, StringComparison.Ordinal)
                                    || resolved.IsValueType != candidate.IsValueType))
                                return null;

                            resolved ??= candidate;
                        }
                    }

                    return resolved;
                }
                finally
                {
                    visiting.Remove(local);
                }
            }

            default:
                return null;
        }
    }

    private static LocalVariable? ResolveAddressedStorageLocal(MethodAnalysisContext method, LocalVariable addressLocal)
    {
        return ResolveAddressedStorageLocal(
            method.ControlFlowGraph!.Instructions,
            addressLocal,
            new HashSet<LocalVariable>(),
            0);
    }

    private static LocalVariable? ResolveAddressedStorageLocal(
        IReadOnlyList<Instruction> instructions,
        LocalVariable current,
        HashSet<LocalVariable> path,
        int depth)
    {
        if (depth >= 16 || !path.Add(current))
            return null;

        var definitions = instructions
            .Where(instruction => instruction.Destination is LocalVariable destination
                && ReferenceEquals(destination, current))
            .ToArray();
        if (definitions.Length == 0)
            return null;

        LocalVariable? resolved = null;
        foreach (var definition in definitions)
        {
            if (definition.OpCode != OpCode.Move || definition.Operands.Count < 2)
                return null;

            var source = definition.Operands[1];
            var candidate = source switch
            {
                AddressOf { Target: LocalVariable storage } => storage,
                LocalVariable alias => ResolveAddressedStorageLocal(
                    instructions, alias, new HashSet<LocalVariable>(path), depth + 1),
                _ => null
            };

            if (candidate == null)
                return null;
            if (resolved != null && !ReferenceEquals(resolved, candidate))
                return null;

            resolved = candidate;
        }

        return resolved;
    }
}
