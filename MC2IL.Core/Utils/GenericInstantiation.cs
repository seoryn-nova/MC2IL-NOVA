using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Linq;
using MC2IL.Core.Model.Contexts;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Utils;

internal static class GenericInstantiation
{
    public static TypeAnalysisContext Instantiate(TypeAnalysisContext type, IReadOnlyList<TypeAnalysisContext> genericTypeParameters, IReadOnlyList<TypeAnalysisContext> genericMethodParameters)
        => Instantiate(type, genericTypeParameters, genericMethodParameters, new HashSet<TypeAnalysisContext>(TypeAnalysisContextReferenceComparer.Instance));

    private static TypeAnalysisContext Instantiate(
        TypeAnalysisContext type,
        IReadOnlyList<TypeAnalysisContext> genericTypeParameters,
        IReadOnlyList<TypeAnalysisContext> genericMethodParameters,
        HashSet<TypeAnalysisContext> activePath)
    {
        // Some Unity metadata contains recursive generic graphs (for example,
        // nested generic types whose arguments refer back to the enclosing
        // constructed type). Preserve the original node when a traversal
        // returns to a node already on the active recursion path.
        if (!activePath.Add(type))
            return type;

        try
        {
            return InstantiateCore(type, genericTypeParameters, genericMethodParameters, activePath);
        }
        finally
        {
            activePath.Remove(type);
        }
    }

    private static TypeAnalysisContext InstantiateCore(
        TypeAnalysisContext type,
        IReadOnlyList<TypeAnalysisContext> genericTypeParameters,
        IReadOnlyList<TypeAnalysisContext> genericMethodParameters,
        HashSet<TypeAnalysisContext> activePath)
    {
        switch (type)
        {
            case GenericParameterTypeAnalysisContext genericParameterTypeAnalysisContext:
            {
                var index = genericParameterTypeAnalysisContext.Index;
                var arguments = genericParameterTypeAnalysisContext.Type switch
                {
                    Il2CppTypeEnum.IL2CPP_TYPE_VAR => genericTypeParameters,
                    Il2CppTypeEnum.IL2CPP_TYPE_MVAR => genericMethodParameters,
                    _ => null
                };

                if (arguments == null || index < 0 || index >= arguments.Count)
                {
                    MC2IL.Core.Logging.Logger.WarnNewline(
                        $"Generic parameter {genericParameterTypeAnalysisContext.Name} (kind {genericParameterTypeAnalysisContext.Type}, index {index}) has no matching instantiation argument (type args: {genericTypeParameters.Count}, method args: {genericMethodParameters.Count}); preserving the open generic parameter.",
                        nameof(GenericInstantiation));
                    return genericParameterTypeAnalysisContext;
                }

                return arguments[index];
            }
            case SzArrayTypeAnalysisContext szArrayTypeAnalysisContext:
            {
                var elementType = Instantiate(szArrayTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == szArrayTypeAnalysisContext.ElementType
                    ? szArrayTypeAnalysisContext
                    : new SzArrayTypeAnalysisContext(elementType);
            }
            case ArrayTypeAnalysisContext arrayTypeAnalysisContext:
            {
                var elementType = Instantiate(arrayTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == arrayTypeAnalysisContext.ElementType
                    ? arrayTypeAnalysisContext
                    : new ArrayTypeAnalysisContext(elementType, arrayTypeAnalysisContext.Rank);
            }
            case ByRefTypeAnalysisContext byReferenceTypeAnalysisContext:
            {
                var elementType = Instantiate(byReferenceTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == byReferenceTypeAnalysisContext.ElementType
                    ? byReferenceTypeAnalysisContext
                    : new ByRefTypeAnalysisContext(elementType);
            }
            case PointerTypeAnalysisContext pointerTypeAnalysisContext:
            {
                var elementType = Instantiate(pointerTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == pointerTypeAnalysisContext.ElementType
                    ? pointerTypeAnalysisContext
                    : new PointerTypeAnalysisContext(elementType);
            }
            case PinnedTypeAnalysisContext pinnedTypeAnalysisContext:
            {
                var elementType = Instantiate(pinnedTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == pinnedTypeAnalysisContext.ElementType
                    ? pinnedTypeAnalysisContext
                    : new PinnedTypeAnalysisContext(elementType);
            }
            case BoxedTypeAnalysisContext boxedTypeAnalysisContext:
            {
                var elementType = Instantiate(boxedTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                return elementType == boxedTypeAnalysisContext.ElementType
                    ? boxedTypeAnalysisContext
                    : new BoxedTypeAnalysisContext(elementType);
            }
            case CustomModifierTypeAnalysisContext customModifierTypeAnalysisContext:
            {
                var elementType = Instantiate(customModifierTypeAnalysisContext.ElementType, genericTypeParameters, genericMethodParameters, activePath);
                var modifierType = Instantiate(customModifierTypeAnalysisContext.ModifierType, genericTypeParameters, genericMethodParameters, activePath);
                return (elementType == customModifierTypeAnalysisContext.ElementType && modifierType == customModifierTypeAnalysisContext.ModifierType)
                    ? customModifierTypeAnalysisContext
                    : new CustomModifierTypeAnalysisContext(elementType, modifierType, customModifierTypeAnalysisContext.Required);
            }
            case GenericInstanceTypeAnalysisContext genericInstanceTypeAnalysisContext:
            {
                var genericType = Instantiate(genericInstanceTypeAnalysisContext.GenericType, genericTypeParameters, genericMethodParameters, activePath);

                var createNew = genericType != genericInstanceTypeAnalysisContext.GenericType;

                var genericArguments = new TypeAnalysisContext[genericInstanceTypeAnalysisContext.GenericArguments.Count];
                for (var i = 0; i < genericInstanceTypeAnalysisContext.GenericArguments.Count; i++)
                {
                    var genericArgument = genericInstanceTypeAnalysisContext.GenericArguments[i];
                    var instantiatedGenericArgument = Instantiate(genericArgument, genericTypeParameters, genericMethodParameters, activePath);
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

    public static bool HasAnyGenericParameters(this TypeAnalysisContext type)
        => HasAnyGenericParameters(type, new HashSet<TypeAnalysisContext>(TypeAnalysisContextReferenceComparer.Instance));

    private static bool HasAnyGenericParameters(TypeAnalysisContext type, HashSet<TypeAnalysisContext> activePath)
    {
        if (!activePath.Add(type))
            return false;

        try
        {
            return type switch
            {
                GenericParameterTypeAnalysisContext => true,
                SzArrayTypeAnalysisContext szArrayTypeAnalysisContext => HasAnyGenericParameters(szArrayTypeAnalysisContext.ElementType, activePath),
                ArrayTypeAnalysisContext arrayTypeAnalysisContext => HasAnyGenericParameters(arrayTypeAnalysisContext.ElementType, activePath),
                ByRefTypeAnalysisContext byReferenceTypeAnalysisContext => HasAnyGenericParameters(byReferenceTypeAnalysisContext.ElementType, activePath),
                PointerTypeAnalysisContext pointerTypeAnalysisContext => HasAnyGenericParameters(pointerTypeAnalysisContext.ElementType, activePath),
                PinnedTypeAnalysisContext pinnedTypeAnalysisContext => HasAnyGenericParameters(pinnedTypeAnalysisContext.ElementType, activePath),
                BoxedTypeAnalysisContext boxedTypeAnalysisContext => HasAnyGenericParameters(boxedTypeAnalysisContext.ElementType, activePath),
                CustomModifierTypeAnalysisContext customModifierTypeAnalysisContext =>
                    HasAnyGenericParameters(customModifierTypeAnalysisContext.ElementType, activePath)
                    || HasAnyGenericParameters(customModifierTypeAnalysisContext.ModifierType, activePath),
                GenericInstanceTypeAnalysisContext genericInstanceTypeAnalysisContext =>
                    genericInstanceTypeAnalysisContext.GenericArguments.Any(argument => HasAnyGenericParameters(argument, activePath)),
                _ => false,
            };
        }
        finally
        {
            activePath.Remove(type);
        }
    }

    private sealed class TypeAnalysisContextReferenceComparer : IEqualityComparer<TypeAnalysisContext>
    {
        internal static readonly TypeAnalysisContextReferenceComparer Instance = new();

        public bool Equals(TypeAnalysisContext? x, TypeAnalysisContext? y) => ReferenceEquals(x, y);

        public int GetHashCode(TypeAnalysisContext obj) => RuntimeHelpers.GetHashCode(obj);
    }
}
