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
        var owner = new TestGenericOwner();
        var parameter = new GenericParameterTypeAnalysisContext(
            "T", 3, Il2CppTypeEnum.IL2CPP_TYPE_MVAR,
            System.Reflection.GenericParameterAttributes.None, owner);

        var result = GenericInstantiation.Instantiate(
            parameter,
            Array.Empty<TypeAnalysisContext>(),
            Array.Empty<TypeAnalysisContext>());

        Assert.That(result, Is.SameAs(parameter));
    }

    private sealed class TestGenericOwner : HasGenericParameters
    {
        public TestGenericOwner() : base(0, null!) { }

        public override List<GenericParameterTypeAnalysisContext> GenericParameters => [];
        public override string DefaultName => "TestOwner";
        public override AssemblyAnalysisContext CustomAttributeAssembly => null!;
        protected override int CustomAttributeIndex => -1;
    }

    [Test]
    public void HasAnyGenericParametersStopsForRecursiveArrayGraph()
    {
        var recursive = CreateSelfReferencingArrayType();

        Assert.That(recursive.HasAnyGenericParameters(), Is.False);
    }
}
