using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Model.Contexts;

/// <summary>
/// Formats recovered type names without recursively following malformed or
/// self-referential IL2CPP generic graphs forever.
/// </summary>
internal static class TypeAnalysisContextNameFormatter
{
    private sealed class ReferenceComparer : IEqualityComparer<TypeAnalysisContext>
    {
        internal static readonly ReferenceComparer Instance = new();
        public bool Equals(TypeAnalysisContext? x, TypeAnalysisContext? y) => ReferenceEquals(x, y);
        public int GetHashCode(TypeAnalysisContext obj) => RuntimeHelpers.GetHashCode(obj);
    }

    internal static string GetName(TypeAnalysisContext context)
        => FormatName(context, new HashSet<TypeAnalysisContext>(ReferenceComparer.Instance));

    internal static string GetFullName(TypeAnalysisContext context)
        => FormatFullName(context, new HashSet<TypeAnalysisContext>(ReferenceComparer.Instance));

    private static string FormatName(TypeAnalysisContext context, HashSet<TypeAnalysisContext> active)
    {
        if (!active.Add(context))
            return "<recursive>";

        try
        {
            if (context is GenericInstanceTypeAnalysisContext generic)
            {
                var args = string.Join(", ", generic.GenericArguments.SelectSafe(a => FormatFullName(a, active)));
                return $"{FormatName(generic.GenericType, active)}<{args}>";
            }

            if (context is WrappedTypeAnalysisContext wrapped)
                return FormatWrappedName(wrapped, active, fullName: false);

            if (context is GenericParameterTypeAnalysisContext parameter)
                return parameter.DefaultName;

            return context.DefaultName;
        }
        finally
        {
            active.Remove(context);
        }
    }

    private static string FormatFullName(TypeAnalysisContext context, HashSet<TypeAnalysisContext> active)
    {
        if (!active.Add(context))
            return "<recursive>";

        try
        {
            if (context is GenericInstanceTypeAnalysisContext generic)
            {
                var genericName = FormatFullName(generic.GenericType, active);
                var args = string.Join(", ", generic.GenericArguments.SelectSafe(a => FormatFullName(a, active)));
                return $"{genericName}<{args}>";
            }

            if (context is WrappedTypeAnalysisContext wrapped)
                return FormatWrappedName(wrapped, active, fullName: true);

            if (context is GenericParameterTypeAnalysisContext parameter)
                return parameter.DefaultName;

            if (context.DeclaringType is { } declaringType)
                return $"{FormatFullName(declaringType, active)}+{context.DefaultName}";

            var ns = context.DefaultNamespace;
            return string.IsNullOrEmpty(ns) ? context.DefaultName : $"{ns}.{context.DefaultName}";
        }
        finally
        {
            active.Remove(context);
        }
    }

    private static string FormatWrappedName(
        WrappedTypeAnalysisContext wrapped,
        HashSet<TypeAnalysisContext> active,
        bool fullName)
    {
        var elementName = fullName
            ? FormatFullName(wrapped.ElementType, active)
            : FormatName(wrapped.ElementType, active);

        return wrapped.Type switch
        {
            Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY => elementName + "[]",
            Il2CppTypeEnum.IL2CPP_TYPE_ARRAY when wrapped is ArrayTypeAnalysisContext array => elementName + $"[{array.Rank}]",
            Il2CppTypeEnum.IL2CPP_TYPE_PTR => elementName + "*",
            Il2CppTypeEnum.IL2CPP_TYPE_BYREF => elementName + "&",
            _ => elementName
        };
    }
}

internal static class SafeTypeNameEnumerableExtensions
{
    internal static IEnumerable<TResult> SelectSafe<TSource, TResult>(
        this IEnumerable<TSource> source,
        Func<TSource, TResult> selector)
    {
        foreach (var item in source)
            yield return selector(item);
    }
}
