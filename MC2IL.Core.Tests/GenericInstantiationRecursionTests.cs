using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.CompilerServices;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using LibMC2IL.BinaryStructures;

namespace MC2IL.Core.Tests;

public class GenericInstantiationRecursionTests
{
    private static ArrayTypeAnalysisContext CreateSelfReferencingArrayType()
    {
        var array = (ArrayTypeAnalysisContext)RuntimeHelpers.GetUninitializedObject(typeof(ArrayTypeAnalysisContext));
        var elementTypeField = typeof(WrappedTypeAnalysisContext).GetField(
            "<ElementType>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic);

        Assert.That(elementTypeField, Is.Not.Null);
        elementTypeField!.SetValue(array, array);
        return array;
    }

    [Test]
    public void InstantiateReturnsOriginalNodeForRecursiveArrayGraph()
    {
        var recursive = CreateSelfReferencingArrayType();

        var result = GenericInstantiation.Instantiate(
            recursive,
            Array.Empty<TypeAnalysisContext>(),
            Array.Empty<TypeAnalysisContext>());

        Assert.That(result, Is.SameAs(recursive));
    }


    [Test]
    public void InstantiatePreservesUnboundMethodGenericParameter()
    {
        var parameter = (GenericParameterTypeAnalysisContext)RuntimeHelpers.GetUninitializedObject(
            typeof(GenericParameterTypeAnalysisContext));
        var parameterType = typeof(GenericParameterTypeAnalysisContext);
        parameterType.GetField("<DefaultName>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(parameter, "T");
        parameterType.GetField("<Index>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(parameter, 3);
        parameterType.GetField("<Type>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(parameter, Il2CppTypeEnum.IL2CPP_TYPE_MVAR);

        var result = GenericInstantiation.Instantiate(
            parameter,
            Array.Empty<TypeAnalysisContext>(),
            Array.Empty<TypeAnalysisContext>());

        Assert.That(result, Is.SameAs(parameter));
    }

    [Test]
    public void FullNameFormattingStopsForRecursiveArrayGraph()
    {
        var recursive = CreateSelfReferencingArrayType();

        var name = recursive.FullName;

        Assert.That(name, Does.Contain("<recursive>"));
    }

    [Test]
    public void FullNameFormattingStopsForRecursiveGenericInstanceGraph()
    {
        var genericType = (GenericInstanceTypeAnalysisContext)RuntimeHelpers.GetUninitializedObject(
            typeof(GenericInstanceTypeAnalysisContext));
        var genericTypeContext = typeof(GenericInstanceTypeAnalysisContext);
        genericTypeContext.GetField("<GenericType>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(genericType, genericType);
        genericTypeContext.GetField("<GenericArguments>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(genericType, new List<TypeAnalysisContext> { genericType });

        var name = genericType.FullName;

        Assert.That(name, Does.Contain("<recursive>"));
    }

    [Test]
    public void HasAnyGenericParametersStopsForRecursiveArrayGraph()
    {
        var recursive = CreateSelfReferencingArrayType();

        Assert.That(recursive.HasAnyGenericParameters(), Is.False);
    }
}
