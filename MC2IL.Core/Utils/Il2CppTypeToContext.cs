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
                if (context.LibMC2ILContext.TryMarkMissingPrimitiveTypeWarning(type.Type))
                    MC2IL.Core.Logging.Logger.WarnNewline(
                        $"Primitive type definition {type.Type} is absent from metadata; using the canonical System type. Further occurrences are suppressed.",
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
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_FNPTR)
        {
            // A CLI function pointer is a native pointer value, not an object
            // reference. Unity 2018/C# 7.3 cannot express the original
            // function-pointer signature, but using IntPtr preserves the
            // evaluation-stack category and avoids introducing an invalid
            // object-reference type into method signatures and CIL analysis.
            // This deliberately does NOT claim the pointed-to signature has
            // been reconstructed.
            if (context.LibMC2ILContext.TryMarkFunctionPointerWarning(type.Datapoint))
                MC2IL.Core.Logging.Logger.WarnNewline(
                    $"Function-pointer signature for datapoint 0x{type.Datapoint:X} is not reconstructed; preserving native-pointer storage as System.IntPtr. Further occurrences are suppressed.",
                    nameof(Il2CppTypeToContext));
            ret = context.SystemTypes.SystemIntPtrType;
        }
        else if (type.Type is Il2CppTypeEnum.IL2CPP_TYPE_VAR or Il2CppTypeEnum.IL2CPP_TYPE_MVAR)
        {
            var genericParameter = type.GetGenericParameterDef();
            ret = context.ResolveContextForGenericParameter(genericParameter)
                  ?? throw new($"Could not resolve generic parameter {genericParameter.Name} (type tag 0x{(uint)type.Type:X2})");
        }
        else
        {
            // Preserve analysis progress when a title emits a type tag that this
            // MC2IL version does not model (observed in FFNOVA 1.62.2 as 0x17).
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
