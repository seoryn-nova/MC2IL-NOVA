using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;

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
    public void HasAnyGenericParametersStopsForRecursiveArrayGraph()
    {
        var recursive = CreateSelfReferencingArrayType();

        Assert.That(recursive.HasAnyGenericParameters(), Is.False);
    }
}
