using System.Reflection;
using LibMC2IL.BinaryStructures;
using LibMC2IL.Metadata;
using MC2IL.Core.Analysis;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class IlGeneratorGenericReferenceTests
{
    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        TestGameLoader.LoadSimple2022Game();
    }

    [Test]
    public void IsManagedReferenceAcceptsExplicitClassConstraint()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var owner = app.SystemTypes.SystemObjectType;
        var parameter = CreateGenericParameter(owner, "T", 0,
            GenericParameterAttributes.ReferenceTypeConstraint);

        Assert.That(IlGenerator.IsManagedReference(parameter), Is.True);
    }

    [Test]
    public void IsManagedReferenceAcceptsConcreteClassConstraint()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var owner = app.SystemTypes.SystemObjectType;
        var parameter = CreateGenericParameter(owner, "T", 0, GenericParameterAttributes.None);
        parameter.ConstraintTypes.Add(app.SystemTypes.SystemStringType);

        Assert.That(IlGenerator.IsManagedReference(parameter), Is.True);
    }

    [Test]
    public void IsManagedReferenceFollowsNestedClassConstraints()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var owner = app.SystemTypes.SystemObjectType;
        var inner = CreateGenericParameter(owner, "P", 0, GenericParameterAttributes.None);
        inner.ConstraintTypes.Add(app.SystemTypes.SystemStringType);
        var outer = CreateGenericParameter(owner, "T", 1, GenericParameterAttributes.None);
        outer.ConstraintTypes.Add(inner);

        Assert.That(IlGenerator.IsManagedReference(outer), Is.True);
        Assert.That(MetadataResolver.GetVTableLookupType(outer), Is.SameAs(app.SystemTypes.SystemStringType));
    }

    [Test]
    public void InterfaceOnlyConstraintDoesNotProveManagedReference()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var owner = app.SystemTypes.SystemObjectType;
        var interfaceType = new InjectedTypeAnalysisContext(
            owner.DeclaringAssembly,
            "TestContracts",
            "IOnly",
            null,
            TypeAttributes.Public | TypeAttributes.Interface);
        var parameter = CreateGenericParameter(owner, "T", 0, GenericParameterAttributes.None);
        parameter.ConstraintTypes.Add(interfaceType);

        Assert.That(IlGenerator.IsManagedReference(parameter), Is.False);
        Assert.That(MetadataResolver.GetVTableLookupType(parameter), Is.Null);
    }

    [Test]
    public void ValueTypeConstraintDoesNotProveManagedReference()
    {
        var app = MC2ILApi.CurrentAppContext!;
        var owner = app.SystemTypes.SystemObjectType;
        var parameter = CreateGenericParameter(
            owner, "T", 0, GenericParameterAttributes.NotNullableValueTypeConstraint);

        Assert.That(IlGenerator.IsManagedReference(parameter), Is.False);
        Assert.That(MetadataResolver.GetVTableLookupType(parameter), Is.Null);
    }

    private static GenericParameterTypeAnalysisContext CreateGenericParameter(
        HasGenericParameters owner,
        string name,
        int index,
        GenericParameterAttributes attributes)
        => new(name, index, Il2CppTypeEnum.IL2CPP_TYPE_VAR, attributes, owner);
}
