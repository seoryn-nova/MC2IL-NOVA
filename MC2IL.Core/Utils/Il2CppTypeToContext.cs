using System;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using MC2IL.Core.Model.Contexts;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Utils;

public static class Il2CppTypeToContext
{
    [return: NotNullIfNotNull(nameof(type))]
    public static TypeAnalysisContext? ResolveIl2CppType(this ApplicationAnalysisContext context, Il2CppType? type)
    {
        if (type == null)
            return null;

        TypeAnalysisContext ret;

        Debug.Assert(type.Type is not Il2CppTypeEnum.IL2CPP_TYPE_BYREF, $"ByRef types should be indicated separately with the {nameof(type.Byref)} flag");

        if (type.Type.IsIl2CppPrimitive())
        {
            if (context.LibMC2ILContext.ReflectionCache.PrimitiveTypeDefinitions.TryGetValue(type.Type, out var primitiveDefinition))
            {
                ret = context.ResolveContextForType(primitiveDefinition)
                      ?? context.SystemTypes.GetPrimitive(type.Type);
            }
            else
            {
                // Some stripped Unity titles omit unused primitive TypeDefinitions
                // from metadata even though methods still reference their IL2CPP
                // primitive tags. Resolve these through mscorlib's canonical
                // System type rather than aborting all generic-method analysis.
                MC2IL.Core.Logging.Logger.WarnNewline(
                    $"Primitive type definition {type.Type} is absent from metadata; using the canonical System type.",
                    nameof(Il2CppTypeToContext));
                ret = context.SystemTypes.GetPrimitive(type.Type);
            }
        }
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_CLASS or Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE)
            ret = context.ResolveContextForType(type.AsClass()) ?? throw new($"Could not resolve type context for type {type.AsClass().FullName}");
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST)
            ret = GenericInstanceTypeAnalysisContext.GetOrCreate(type, context);
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_PTR or Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY or Il2CppTypeEnum.IL2CPP_TYPE_ARRAY)
            ret = WrappedTypeAnalysisContext.Create(type, context);
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_VAR or Il2CppTypeEnum.IL2CPP_TYPE_MVAR)
        {
            var genericParameter = type.GetGenericParameterDef();
            ret = context.ResolveContextForGenericParameter(genericParameter)
                  ?? throw new($"Could not resolve generic parameter {genericParameter.Name} (type tag 0x{(uint)type.Type:X2})");
        }
        else if (type.Type == Il2CppTypeEnum.IL2CPP_TYPE_FNPTR)
        {
            // Diagnostic only: FFNOVA 1.62.2 repeatedly reports the same FNPTR
            // datapoint. Validate it as a bounded XOR-encoded type-table index
            // before considering any future signature decoding. Never dereference
            // the raw value as a native pointer here.
            var rawDatapoint = type.Datapoint;
            var decodedIndex = rawDatapoint ^ (uint)0x1F1F1F1Fu;
            if (context.Binary.PointerSizeBytes == 4
                && context.MetadataVersion == 24.1f
                && decodedIndex < (ulong)context.Binary.NumTypes)
            {
                var indexedType = context.Binary.AllTypes[(int)decodedIndex];
                var genericClassSummary = "not-genericinst";
                if (indexedType.Type == Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST)
                {
                    try
                    {
                        var genericClass = indexedType.GetGenericClass();
                        var definition = genericClass.TypeDefinition;
                        var classArgumentCount = genericClass.Context.ClassInst?.pointerCount ?? 0;
                        var methodArgumentCount = genericClass.Context.MethodInst?.pointerCount ?? 0;
                        genericClassSummary =
                            $"definition={definition.Namespace}.{definition.Name}, token=0x{definition.Token:X8}, typeDefIndexRaw={genericClass.TypeDefinitionIndex}, methods={definition.MethodCount}, fields={definition.FieldCount}, classArgs={classArgumentCount}, methodArgs={methodArgumentCount}";
                    }
                    catch (Exception ex)
                    {
                        genericClassSummary = $"generic-class-resolution-failed={ex.GetType().Name}";
                    }
                }
                MC2IL.Core.Logging.Logger.WarnNewline(
                    $"FNPTR bounded-index probe: raw=0x{rawDatapoint:X}, xor-index={decodedIndex}, table-type=0x{(uint)indexedType.Type:X2}, table-datapoint=0x{indexedType.Datapoint:X}, table-byref={indexedType.Byref}, {genericClassSummary}",
                    nameof(Il2CppTypeToContext));
            }
            else
            {
                MC2IL.Core.Logging.Logger.WarnNewline(
                    $"FNPTR bounded-index probe: raw=0x{rawDatapoint:X}, xor-index=0x{decodedIndex:X} is outside the loaded type table (count={context.Binary.NumTypes}).",
                    nameof(Il2CppTypeToContext));
            }

            // Preserve the current fallback until the function-pointer signature layout is proven.
            ret = context.SystemTypes.SystemObjectType;
        }
        else
        {
            // Preserve analysis progress when a title emits a type tag that this MC2IL version does not model (observed in FFNOVA 1.62.2 as 0x17)..62.2 as 0x17).
            // System.Object is the least-specific valid managed fallback; keep a
            // warning with the raw tag and datapoint so the original can be
            // reverse-engineered without aborting the complete assembly scan.
            MC2IL.Core.Logging.Logger.WarnNewline(
                $"Unsupported IL2CPP type tag 0x{(uint)type.Type:X2} (datapoint 0x{type.Datapoint:X}); using System.Object as a recovery placeholder.",
                nameof(Il2CppTypeToContext));
            ret = context.SystemTypes.SystemObjectType;
        }

        if (type.Byref == 1)
            //Byref types need to be wrapped in a byref context so that we don't have incorrect method signatures.
            ret = ret.MakeByReferenceType();

        return ret;
    }
}
