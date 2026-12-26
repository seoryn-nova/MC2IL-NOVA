using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Linq;
using System.Runtime.CompilerServices;
using MC2IL.Core.Model.Contexts;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Utils;

internal static class GenericInstantiation
{
    private sealed class TypeReferenceComparer : IEqualityComparer<TypeAnalysisContext>
    {
        public static readonly TypeReferenceComparer Instance = new();

        public bool Equals(TypeAnalysisContext? x, TypeAnalysisContext? y) => ReferenceEquals(x, y);

        public int GetHashCode(TypeAnalysisContext obj) => RuntimeHelpers.GetHashCode(obj);
    }

    private sealed class TypeContextReferenceComparer : IEqualityComparer<TypeAnalysisContext>
    {
        public static readonly TypeContextReferenceComparer Instance = new();

        public bool Equals(TypeAnalysisContext? left, TypeAnalysisContext? right)
            => ReferenceEquals(left, right);

        public int GetHashCode(TypeAnalysisContext value)
            => RuntimeHelpers.GetHashCode(value);
    }

    public static TypeAnalysisContext Instantiate(TypeAnalysisContext type, IReadOnlyList<TypeAnalysisContext> genericTypeParameters, IReadOnlyList<TypeAnalysisContext> genericMethodParameters)
        => Instantiate(type, genericTypeParameters, genericMethodParameters, new HashSet<TypeAnalysisContext>(TypeContextReferenceComparer.Instance));

    private static TypeAnalysisContext Instantiate(
        TypeAnalysisContext type,
        IReadOnlyList<TypeAnalysisContext> genericTypeParameters,
        IReadOnlyList<TypeAnalysisContext> genericMethodParameters,
        HashSet<TypeAnalysisContext> active)
    {
        // IL2CPP type graphs can contain cycles (including malformed or synthetic
        // self-referential wrappers). On a back-edge, preserve the original node;
        // there is no safe new wrapper to construct until its parent is resolved.
        if (!active.Add(type))
            return type;

        try
        {
            switch (type)
            {
                case GenericParameterTypeAnalysisContext genericParameterTypeAnalysisContext:
                {
                    var index = genericParameterTypeAnalysisContext.Index;
                    return genericParameterTypeAnalysisContext.Type switch
                    {
                        Il2CppTypeEnum.IL2CPP_TYPE_VAR => genericTypeParameters[index],
                        _ => genericMethodParameters[index],
                    };
                }
                case SzArrayTypeAnalysisContext szArrayTypeAnalysisContext:
                {
                    var elementType = Instantiate(szArrayTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == szArrayTypeAnalysisContext.ElementType
                        ? szArrayTypeAnalysisContext
                        : new SzArrayTypeAnalysisContext(elementType);
                }
                case ArrayTypeAnalysisContext arrayTypeAnalysisContext:
                {
                    var elementType = Instantiate(arrayTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == arrayTypeAnalysisContext.ElementType
                        ? arrayTypeAnalysisContext
                        : new ArrayTypeAnalysisContext(elementType, arrayTypeAnalysisContext.Rank);
                }
                case ByRefTypeAnalysisContext byReferenceTypeAnalysisContext:
                {
                    var elementType = Instantiate(byReferenceTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == byReferenceTypeAnalysisContext.ElementType
                        ? byReferenceTypeAnalysisContext
                        : new ByRefTypeAnalysisContext(elementType);
                }
                case PointerTypeAnalysisContext pointerTypeAnalysisContext:
                {
                    var elementType = Instantiate(pointerTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == pointerTypeAnalysisContext.ElementType
                        ? pointerTypeAnalysisContext
                        : new PointerTypeAnalysisContext(elementType);
                }
                case PinnedTypeAnalysisContext pinnedTypeAnalysisContext:
                {
                    var elementType = Instantiate(pinnedTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == pinnedTypeAnalysisContext.ElementType
                        ? pinnedTypeAnalysisContext
                        : new PinnedTypeAnalysisContext(elementType);
                }
                case BoxedTypeAnalysisContext boxedTypeAnalysisContext:
                {
                    var elementType = Instantiate(boxedTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    return elementType == boxedTypeAnalysisContext.ElementType
                        ? boxedTypeAnalysisContext
                        : new BoxedTypeAnalysisContext(elementType);
                }
                case CustomModifierTypeAnalysisContext customModifierTypeAnalysisContext:
                {
                    var elementType = Instantiate(customModifierTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, active);
                    var modifierType = Instantiate(customModifierTypeAnalysisContext.ModifierType, genericTypeParameters, genericMethodParameters, active);
                    return (elementType == customModifierTypeAnalysisContext.ElementType && modifierType == customModifierTypeAnalysisContext.ModifierType)
                        ? customModifierTypeAnalysisContext
                        : new CustomModifierTypeAnalysisContext(elementType, modifierType, customModifierTypeAnalysisContext.Required);
                }
                case GenericInstanceTypeAnalysisContext genericInstanceTypeAnalysisContext:
                {
                    var genericType = Instantiate(genericInstanceTypeAnalysisContext.GenericType, genericTypeParameters, genericMethodParameters, active);

                    var createNew = genericType != genericInstanceTypeAnalysisContext.GenericType;

                    var genericArguments = new TypeAnalysisContext[genericInstanceTypeAnalysisContext.GenericArguments.Count];
                    for (var i = 0; i < genericInstanceTypeAnalysisContext.GenericArguments.Count; i++)
                    {
                        var genericArgument = genericInstanceTypeAnalysisContext.GenericArguments[i];
                        var instantiatedGenericArgument = Instantiate(genericArgument, genericTypeParameters, genericMethodParameters, active);
                        genericArguments[i] = instantiatedGenericArgument;
                        createNew |= instantiatedGenericArgument != genericArgument;
                    }

                    return createNew
                        ? new GenericInstanceTypeAnalysisContext(genericType, genericArguments)
                        : genericInstanceTypeAnalysisContext;
                }
                default:
                    return type;
            }
        }
        finally
        {
            active.Remove(type);
        }
    }

    public static bool HasAnyGenericParameters(this TypeAnalysisContext type)
        => HasAnyGenericParameters(type, new HashSet<TypeAnalysisContext>(TypeContextReferenceComparer.Instance));

    private static bool HasAnyGenericParameters(TypeAnalysisContext type, HashSet<TypeAnalysisContext> visited)
    {
        // Revisiting a node means this path contains a cycle. The node has already
        // been inspected, so it cannot add a new generic parameter to the result.
        if (!visited.Add(type))
            return false;

        return type switch
        {
            GenericParameterTypeAnalysisContext => true,
            SzArrayTypeAnalysisContext szArrayTypeAnalysisContext => HasAnyGenericParameters(szArrayTypeAnalysisContext.ElementType, visited),
            ArrayTypeAnalysisContext arrayTypeAnalysisContext => HasAnyGenericParameters(arrayTypeAnalysisContext.ElementType, visited),
            ByRefTypeAnalysisContext byReferenceTypeAnalysisContext => HasAnyGenericParameters(byReferenceTypeAnalysisContext.ElementType, visited),
            PointerTypeAnalysisContext pointerTypeAnalysisContext => HasAnyGenericParameters(pointerTypeAnalysisContext.ElementType, visited),
            PinnedTypeAnalysisContext pinnedTypeAnalysisContext => HasAnyGenericParameters(pinnedTypeAnalysisContext.ElementType, visited),
            BoxedTypeAnalysisContext boxedTypeAnalysisContext => HasAnyGenericParameters(boxedTypeAnalysisContext.ElementType, visited),
            CustomModifierTypeAnalysisContext customModifierTypeAnalysisContext =>
                HasAnyGenericParameters(customModifierTypeAnalysisContext.ElementType, visited)
                || HasAnyGenericParameters(customModifierTypeAnalysisContext.ModifierType, visited),
            GenericInstanceTypeAnalysisContext genericInstanceTypeAnalysisContext =>
                genericInstanceTypeAnalysisContext.GenericArguments.Any(argument => HasAnyGenericParameters(argument, visited)),
            _ => false,
        };
    }
}
