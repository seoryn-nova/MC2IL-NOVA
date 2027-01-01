using System.Collections.Generic;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Analysis;

/// <summary>
/// Follows the runtime generic context chain and maps to actual values.
/// </summary>
public static class RgctxResolver
{
    public static bool Run(MethodAnalysisContext method)
        => Run(method, method.ControlFlowGraph!.Instructions);

    internal static int GetMethodRgctxOffset(bool is32Bit, float metadataVersion)
    {
        // Unity 2018.4 / metadata 24.1 ARMv7 MethodInfo layout places
        // MethodInfo::rgctx_data at +0x18. The following pointer at +0x1C
        // is genericMethod/genericContainer, not the RGCTX table.
        if (is32Bit && metadataVersion == 24.1f)
            return 0x18;

        return is32Bit ? 0x1C : 0x38;
    }

    internal static bool Run(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var is32Bit = method.AppContext.Binary.is32Bit;
        var klassOffset = is32Bit ? 0x10 : 0x20;
        var rgctxOffset = is32Bit ? 0x60 : 0xC0;
        var methodRgctxOffset = GetMethodRgctxOffset(is32Bit, method.AppContext.MetadataVersion);
        var pointerSize = is32Bit ? 4 : 8;

        var changed = false;

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Move || instruction.Operands.Count < 2)
                continue;

            if (instruction.Operands[0] is not LocalVariable destination)
                continue;

            if (instruction.Operands[1] is not MemoryOperand { Index: null, Scale: 0, Base: LocalVariable source } memory)
                continue;

            var resolved = source.Type switch
            {
                // MethodInfo::klass - the instance the method belongs to, which is what carries the RGCTX
                RuntimeMethodInfoAnalysisContext info when memory.Addend == klassOffset && info.RepresentedMethod.DeclaringType is { } declaring
                    => new RuntimeClassTypeAnalysisContext(declaring, declaring.DeclaringAssembly),
                
                RuntimeMethodInfoAnalysisContext { RepresentedMethod: { } owningMethod } when memory.Addend == methodRgctxOffset && HasMethodRgctx(owningMethod)
                    => new MethodRgctxTableTypeAnalysisContext(owningMethod, owningMethod.CustomAttributeAssembly),

                RuntimeClassTypeAnalysisContext { RepresentedType: var owner } when memory.Addend == rgctxOffset
                    => new RgctxTableTypeAnalysisContext(owner, owner.DeclaringAssembly),

                // Metadata may expose a synthetic RGCTX table through an Il2CppClass
                // handle. Unwrap that handle before resolving the pointer-sized slot.
                RuntimeClassTypeAnalysisContext
                {
                    RepresentedType: RgctxTableTypeAnalysisContext table,
                    IsVirtualDispatchOnly: false
                } when memory.Addend % pointerSize == 0
                    => ResolveWrappedTypeRgctxEntry(table, memory.Addend, pointerSize),

                RuntimeClassTypeAnalysisContext
                {
                    RepresentedType: MethodRgctxTableTypeAnalysisContext table,
                    IsVirtualDispatchOnly: false
                } when memory.Addend % pointerSize == 0
                    => ResolveWrappedMethodRgctxEntry(table, memory.Addend, pointerSize),

                // Il2CppClass::element_class is at +0x20 in this Unity 2018.4
                // ARMv7 layout. Replace the raw class-pointer read with the
                // represented array element type only when the owner is known
                // to be an actual managed array type.
                RuntimeClassTypeAnalysisContext
                {
                    RepresentedType: WrappedTypeAnalysisContext arrayType
                } when is32Bit
                    && method.AppContext.MetadataVersion == 24.1f
                    && memory.Addend == 0x20
                    && arrayType is ArrayTypeAnalysisContext or SzArrayTypeAnalysisContext
                    => new RuntimeClassTypeAnalysisContext(
                        arrayType.ElementType, arrayType.ElementType.DeclaringAssembly),

                RgctxTableTypeAnalysisContext table when memory.Addend % pointerSize == 0
                    => GetOrResolveEntry(table.ResolvedEntries, (int)(memory.Addend / pointerSize), () => ResolveTypeEntry(table.OwnerType, (int)(memory.Addend / pointerSize))),

                MethodRgctxTableTypeAnalysisContext table when memory.Addend % pointerSize == 0
                    => GetOrResolveEntry(table.ResolvedEntries, (int)(memory.Addend / pointerSize), () => ResolveMethodEntry(table.OwnerMethod, (int)(memory.Addend / pointerSize))),

                _ => null,
            };

            if (resolved == null)
                continue;

            // Wrappers are not unique objects, so compare what they contain, not references
            if (!DescribesSameThing(destination.Type, resolved))
                destination.Type = resolved;

            // The address read is meaningless in managed, so replace it
            instruction.SetOperand(1, resolved);
            changed = true;
        }

        return changed;
    }

    private static bool DescribesSameThing(TypeAnalysisContext? existing, TypeAnalysisContext candidate) =>
        (existing, candidate) switch
        {
            (RuntimeClassTypeAnalysisContext a, RuntimeClassTypeAnalysisContext b) => ReferenceEquals(a.RepresentedType, b.RepresentedType),
            (RgctxTableTypeAnalysisContext a, RgctxTableTypeAnalysisContext b) => ReferenceEquals(a.OwnerType, b.OwnerType),
            (MethodRgctxTableTypeAnalysisContext a, MethodRgctxTableTypeAnalysisContext b) => ReferenceEquals(a.OwnerMethod, b.OwnerMethod),
            _ => ReferenceEquals(existing, candidate),
        };

    private static TypeAnalysisContext? GetOrResolveEntry(Dictionary<int, TypeAnalysisContext?> cache, int index, System.Func<TypeAnalysisContext?> resolve)
    {
        if (cache.TryGetValue(index, out var cached) && cached != null)
            return cached;

        // RGCTX resolution runs inside a type-inference fixpoint. A slot that cannot be resolved
        // on an early pass may become resolvable after its owner or generic arguments are typed,
        // so keep successful entries stable but retry failures on later passes.
        var resolved = resolve();
        if (resolved != null)
            cache[index] = resolved;

        return resolved;
    }

    private static TypeAnalysisContext? ResolveWrappedTypeRgctxEntry(
        RgctxTableTypeAnalysisContext table, long offset, int pointerSize)
    {
        var index = (int)(offset / pointerSize);
        return GetOrResolveEntry(
            table.ResolvedEntries, index,
            () => ResolveTypeEntry(table.OwnerType, index));
    }

    private static TypeAnalysisContext? ResolveWrappedMethodRgctxEntry(
        MethodRgctxTableTypeAnalysisContext table, long offset, int pointerSize)
    {
        var index = (int)(offset / pointerSize);
        var resolved = GetOrResolveEntry(
            table.ResolvedEntries, index,
            () => ResolveMethodEntry(table.OwnerMethod, index));

        if (resolved != null && table.OwnerMethod.ShouldTraceFfnovaSemantic)
        {
            System.Console.WriteLine(
                $"[FFNOVA_WRAPPED_METHOD_RGCTX_ENTRY_RESOLVED] owner={table.OwnerMethod.FullName}; "
                + $"offset=0x{offset:X}; index={index}; type={resolved.FullName}");
        }

        return resolved;
    }

    private static TypeAnalysisContext? ResolveTypeEntry(TypeAnalysisContext instance, int index)
    {
        var definition = (instance as GenericInstanceTypeAnalysisContext)?.GenericType ?? instance;

        if (definition.Definition is not { } typeDefinition)
            return null;

        IReadOnlyList<TypeAnalysisContext> typeArguments = instance is GenericInstanceTypeAnalysisContext generic
            ? generic.GenericArguments
            : definition.GenericParameters;

        return ResolveEntry(typeDefinition.RgctXs, index, typeArguments, [], instance.AppContext);
    }

    // Only a generic method (or one on a generic type) gets a per-method rgctx table
    private static bool HasMethodRgctx(MethodAnalysisContext method) => method switch
    {
        ConcreteGenericMethodAnalysisContext concrete => concrete.MethodGenericParameters.Count > 0,
        _ => method.GenericParameters.Count > 0 || method.DeclaringType?.GenericParameters.Count > 0,
    };

    private static TypeAnalysisContext? ResolveMethodEntry(MethodAnalysisContext owner, int index)
    {
        // an uninflated definition is shared generic code, so its own parameters stand in for the arguments
        if (owner is not ConcreteGenericMethodAnalysisContext concrete)
        {
            return owner.Definition is not { } ownDefinition
                ? null
                : ResolveEntry(ownDefinition.RgctXs, index, owner.DeclaringType?.GenericParameters ?? [], owner.GenericParameters, owner.AppContext);
        }

        if (concrete.IsPartialInstantiation || concrete.BaseMethodContext.Definition is not { } definition)
            return null;

        return ResolveEntry(definition.RgctXs, index, concrete.TypeGenericParameters, concrete.MethodGenericParameters, concrete.AppContext);
    }

    private static TypeAnalysisContext? ResolveEntry(Il2CppRGCTXDefinition[] entries, int index, IReadOnlyList<TypeAnalysisContext> typeArguments, IReadOnlyList<TypeAnalysisContext> methodArguments, ApplicationAnalysisContext appContext)
    {
        if (index < 0 || index >= entries.Length)
            return null;

        var entry = entries[index];

        // malformed/exotic metadata can make any of the lookups or inflations below throw, treat that as unresolvable
        try
        {
            switch (entry.type)
            {
                case Il2CppRGCTXDataType.IL2CPP_RGCTX_DATA_CLASS or Il2CppRGCTXDataType.IL2CPP_RGCTX_DATA_TYPE:
                {
                    var inflated = GenericInstantiation.Instantiate(appContext.ResolveIl2CppType(entry.Type), typeArguments, methodArguments);
                    return new RuntimeClassTypeAnalysisContext(inflated, inflated.DeclaringAssembly);
                }

                case Il2CppRGCTXDataType.IL2CPP_RGCTX_DATA_METHOD:
                {
                    var spec = entry.MethodSpec;

                    if (spec.MethodDefinition is not { } baseDefinition
                        || appContext.ResolveContextForMethod(baseDefinition) is not { DeclaringType: { } declaringType } baseContext)
                        return null;

                    var specTypeArguments = InflateAll(spec.GenericClassParams, typeArguments, methodArguments, appContext);
                    var specMethodArguments = InflateAll(spec.GenericMethodParams, typeArguments, methodArguments, appContext);

                    var inflatedMethod = specTypeArguments.Length == 0 && specMethodArguments.Length == 0
                        ? baseContext
                        : new ConcreteGenericMethodAnalysisContext(baseContext, specTypeArguments, specMethodArguments);

                    return new RuntimeMethodInfoAnalysisContext(inflatedMethod, declaringType.DeclaringAssembly);
                }

                default:
                    return null;
            }
        }
        catch
        {
            return null;
        }
    }

    private static TypeAnalysisContext[] InflateAll(Il2CppType[] types, IReadOnlyList<TypeAnalysisContext> typeArguments, IReadOnlyList<TypeAnalysisContext> methodArguments, ApplicationAnalysisContext appContext)
    {
        var result = new TypeAnalysisContext[types.Length];

        for (var i = 0; i < types.Length; i++)
        {
            result[i] = GenericInstantiation.Instantiate(appContext.ResolveIl2CppType(types[i]), typeArguments, methodArguments);
        }

        return result;
    }
}
