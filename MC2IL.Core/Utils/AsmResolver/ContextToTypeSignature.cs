using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Signatures;
using MC2IL.Core.Model.Contexts;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Utils.AsmResolver;

public static class ContextToTypeSignature
{
    private static readonly ConcurrentDictionary<string, byte> ReportedRecursiveGenericTypes = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, byte> ReportedRecursiveTypeFallbacks = new(StringComparer.Ordinal);
    private sealed class TypeContextReferenceComparer : IEqualityComparer<TypeAnalysisContext>
    {
        internal static readonly TypeContextReferenceComparer Instance = new();

        public bool Equals(TypeAnalysisContext? x, TypeAnalysisContext? y) => ReferenceEquals(x, y);

        public int GetHashCode(TypeAnalysisContext obj) => RuntimeHelpers.GetHashCode(obj);
    }

    private static HashSet<TypeAnalysisContext> NewActivePath()
        => new(TypeContextReferenceComparer.Instance);

    private static TypeDefinition GetTypeDefinition(this TypeAnalysisContext context)
    {
        return context.GetExtraData<TypeDefinition>("AsmResolverType")
               ?? throw new($"AsmResolver type not found in type analysis context for {context.FullName}");
    }

    public static TypeSignature ToTypeSignature(this TypeAnalysisContext context)
        => ToTypeSignature(context, NewActivePath());

    public static TypeSignature ToTypeSignature(this ReferencedTypeAnalysisContext context)
        => ToTypeSignature((TypeAnalysisContext)context, NewActivePath());

    private static TypeSignature ToTypeSignature(TypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
    {
        if (!activePath.Add(context))
            return ResolveCycleFallback(context, activePath);

        try
        {
            return context is ReferencedTypeAnalysisContext referenced
                ? ToTypeSignatureCore(referenced, activePath)
                : context.GetTypeDefinition().ToTypeSignature(context.IsValueType);
        }
        finally
        {
            activePath.Remove(context);
        }
    }

    private static TypeSignature ResolveCycleFallback(TypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
    {
        if (context is GenericInstanceTypeAnalysisContext genericInstance
            && !activePath.Contains(genericInstance.GenericType))
        {
            var genericTypeName = genericInstance.GenericType.DefaultFullName;
            if (ReportedRecursiveGenericTypes.TryAdd(genericTypeName, 0))
                MC2IL.Core.Logging.Logger.WarnNewline(
                    $"Recursive generic type signature detected for {genericTypeName}; emitting the generic type definition without recursive arguments. Further identical warnings are suppressed.",
                    nameof(ContextToTypeSignature));
            return ToTypeSignature(genericInstance.GenericType, activePath);
        }

        var recursiveTypeName = context.GetType().FullName ?? context.GetType().Name;
        if (ReportedRecursiveTypeFallbacks.TryAdd(recursiveTypeName, 0))
            MC2IL.Core.Logging.Logger.WarnNewline(
                $"Recursive type signature detected for {recursiveTypeName}; using System.Object at the recursive edge. Further identical warnings are suppressed.",
                nameof(ContextToTypeSignature));
        return ToTypeSignature(context.AppContext.SystemTypes.SystemObjectType, activePath);
    }

    private static TypeSignature ToTypeSignatureCore(
        ReferencedTypeAnalysisContext context,
        HashSet<TypeAnalysisContext> activePath)
        => context switch
        {
            GenericParameterTypeAnalysisContext genericParameter =>
                new GenericParameterSignature(
                    genericParameter.Type == Il2CppTypeEnum.IL2CPP_TYPE_VAR
                        ? GenericParameterType.Type
                        : GenericParameterType.Method,
                    genericParameter.Index),
            GenericInstanceTypeAnalysisContext genericInstance =>
                ToTypeSignatureCore(genericInstance, activePath),
            WrappedTypeAnalysisContext wrapped =>
                ToTypeSignatureCore(wrapped, activePath),
            SentinelTypeAnalysisContext => SentinelTypeSignature.Instance,
            // Runtime handles have no distinct managed type; lower them to a pointer-sized value.
            RuntimeClassTypeAnalysisContext or RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext
                or StaticFieldStorageTypeAnalysisContext or RgctxTableTypeAnalysisContext or MethodRgctxTableTypeAnalysisContext
                => ToTypeSignature(context.AppContext.SystemTypes.SystemIntPtrType, activePath),
            _ => throw new ArgumentException($"Unknown referenced type context {context.GetType()}", nameof(context))
        };

    private static GenericInstanceTypeSignature ToTypeSignatureCore(
        GenericInstanceTypeAnalysisContext context,
        HashSet<TypeAnalysisContext> activePath)
    {
        var genericType = ToTypeSignature(context.GenericType, activePath).ToTypeDefOrRef();
        var genericArguments = context.GenericArguments.Select(argument => ToTypeSignature(argument, activePath));
        return new GenericInstanceTypeSignature(genericType, context.IsValueType, genericArguments);
    }

    private static TypeSpecificationSignature ToTypeSignatureCore(
        WrappedTypeAnalysisContext context,
        HashSet<TypeAnalysisContext> activePath)
        => context switch
        {
            SzArrayTypeAnalysisContext array => ToTypeSignatureCore(array, activePath),
            PointerTypeAnalysisContext pointer => ToTypeSignatureCore(pointer, activePath),
            ByRefTypeAnalysisContext byRef => ToTypeSignatureCore(byRef, activePath),
            ArrayTypeAnalysisContext array => ToTypeSignatureCore(array, activePath),
            PinnedTypeAnalysisContext pinned => ToTypeSignatureCore(pinned, activePath),
            BoxedTypeAnalysisContext boxed => ToTypeSignatureCore(boxed, activePath),
            CustomModifierTypeAnalysisContext modifier => ToTypeSignatureCore(modifier, activePath),
            _ => throw new ArgumentException($"Unknown wrapped type context {context.GetType()}", nameof(context))
        };

    private static SzArrayTypeSignature ToTypeSignatureCore(SzArrayTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath).MakeSzArrayType();

    private static PointerTypeSignature ToTypeSignatureCore(PointerTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath).MakePointerType();

    private static ByReferenceTypeSignature ToTypeSignatureCore(ByRefTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath).MakeByReferenceType();

    private static ArrayTypeSignature ToTypeSignatureCore(ArrayTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
    {
        var result = new ArrayTypeSignature(ToTypeSignature(context.ElementType, activePath), context.Rank);
        for (var i = 0; i < context.Rank; i++)
            result.Dimensions[i] = new(null, 0);
        return result;
    }

    private static PinnedTypeSignature ToTypeSignatureCore(PinnedTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath).MakePinnedType();

    private static BoxedTypeSignature ToTypeSignatureCore(BoxedTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath).MakeBoxedType();

    private static CustomModifierTypeSignature ToTypeSignatureCore(CustomModifierTypeAnalysisContext context, HashSet<TypeAnalysisContext> activePath)
        => ToTypeSignature(context.ElementType, activePath)
            .MakeModifierType(ToTypeSignature(context.ModifierType, activePath).ToTypeDefOrRef(), context.Required);

    // Preserve the public extension surface used elsewhere in MC2IL.
    public static GenericInstanceTypeSignature ToTypeSignature(this GenericInstanceTypeAnalysisContext context)
        => (GenericInstanceTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static GenericParameterSignature ToTypeSignature(this GenericParameterTypeAnalysisContext context)
        => (GenericParameterSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static TypeSpecificationSignature ToTypeSignature(this WrappedTypeAnalysisContext context)
        => (TypeSpecificationSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static SzArrayTypeSignature ToTypeSignature(this SzArrayTypeAnalysisContext context)
        => (SzArrayTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static PointerTypeSignature ToTypeSignature(this PointerTypeAnalysisContext context)
        => (PointerTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static ByReferenceTypeSignature ToTypeSignature(this ByRefTypeAnalysisContext context)
        => (ByReferenceTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static ArrayTypeSignature ToTypeSignature(this ArrayTypeAnalysisContext context)
        => (ArrayTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static PinnedTypeSignature ToTypeSignature(this PinnedTypeAnalysisContext context)
        => (PinnedTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static BoxedTypeSignature ToTypeSignature(this BoxedTypeAnalysisContext context)
        => (BoxedTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static CustomModifierTypeSignature ToTypeSignature(this CustomModifierTypeAnalysisContext context)
        => (CustomModifierTypeSignature)ToTypeSignature((TypeAnalysisContext)context);

    public static TypeSignature ToTypeSignature(this ParameterAnalysisContext context)
        => context.ParameterType.ToTypeSignature();

    public static TypeSignature ToTypeSignature(this FieldAnalysisContext context)
        => context.FieldType.ToTypeSignature();

    public static TypeSignature ToTypeSignature(this EventAnalysisContext context)
        => context.EventType.ToTypeSignature();

    public static TypeSignature ToTypeSignature(this PropertyAnalysisContext context)
        => context.PropertyType.ToTypeSignature();
}
