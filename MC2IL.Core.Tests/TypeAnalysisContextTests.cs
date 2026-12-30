using System.Reflection;
using LibMC2IL.BinaryStructures;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class TypeAnalysisContextTests
{
    [Test]
    public void GenericReceiverCompatibilityFollowsExplicitClassConstraint()
    {
        var appContext = TestGameLoader.LoadSimple2022Game();
        var componentAssembly = appContext.GetAssemblyByName("UnityEngine.CoreModule");
        var componentType = componentAssembly?.GetTypeByFullName("UnityEngine.Component");
        Assert.That(componentType, Is.Not.Null,
            "The Unity CoreModule fixture must expose UnityEngine.Component.");

        // Construct the constraint directly instead of depending on the small
        // test binary to contain a particular Unity generic method signature.
        var constrainedParameter = new GenericParameterTypeAnalysisContext(
            "T", 0, Il2CppTypeEnum.IL2CPP_TYPE_VAR,
            GenericParameterAttributes.None, componentType!);
        constrainedParameter.ConstraintTypes.Add(componentType!);

        Assert.That(MetadataResolver.IsReceiverTypeCompatible(constrainedParameter, componentType!), Is.True,
            "A generic receiver with an explicit Component constraint may call Component members.");
        Assert.That(MetadataResolver.IsReceiverTypeCompatible(
            constrainedParameter, appContext.SystemTypes.SystemStringType), Is.False,
            "A Component constraint must not make T compatible with an unrelated reference type.");
    }

    [Test]
    public void DistinctGenericParameterContextsMatchOnlyForTheSameOwnerAndSlot()
    {
        var appContext = TestGameLoader.LoadSimple2022Game();
        var componentType = appContext.GetAssemblyByName("UnityEngine.CoreModule")!
            .GetTypeByFullName("UnityEngine.Component")!;
        var stringType = appContext.SystemTypes.SystemStringType;

        Assert.That(componentType.Methods.Count, Is.GreaterThan(0));
        var methodOwner = componentType.Methods[0];
        Assert.That(methodOwner.Definition, Is.Not.Null);
        var equivalentMethodOwner = new MethodAnalysisContext(methodOwner.Definition, componentType);

        var sourceType = new GenericParameterTypeAnalysisContext(
            "T", 0, Il2CppTypeEnum.IL2CPP_TYPE_MVAR,
            GenericParameterAttributes.None, methodOwner);
        sourceType.ConstraintTypes.Add(componentType);
        var equivalentTargetType = new GenericParameterTypeAnalysisContext(
            "T", 0, Il2CppTypeEnum.IL2CPP_TYPE_MVAR,
            GenericParameterAttributes.None, equivalentMethodOwner);
        equivalentTargetType.ConstraintTypes.Add(componentType);
        var differentOwnerType = new GenericParameterTypeAnalysisContext(
            "T", 0, Il2CppTypeEnum.IL2CPP_TYPE_MVAR,
            GenericParameterAttributes.None, stringType);
        differentOwnerType.ConstraintTypes.Add(componentType);

        Assert.That(MetadataResolver.IsSameType(sourceType, equivalentTargetType), Is.True);
        Assert.That(MetadataResolver.IsSameType(sourceType, differentOwnerType), Is.False);

        var source = new LocalVariable("source", new Register(null, "r0"), sourceType);
        var destination = new LocalVariable("castResult", new Register(null, "r1"));
        var sameParameterCast = new Instruction(
            1, OpCode.IsInstance, destination, source, equivalentTargetType);
        Assert.That(MetadataResolver.TryRewriteIdentityIsInstance(sameParameterCast), Is.True);
        Assert.That(sameParameterCast.OpCode, Is.EqualTo(OpCode.Move));

        var otherDestination = new LocalVariable("otherResult", new Register(null, "r2"));
        var differentOwnerCast = new Instruction(
            2, OpCode.IsInstance, otherDestination, source, differentOwnerType);
        Assert.That(MetadataResolver.TryRewriteIdentityIsInstance(differentOwnerCast), Is.False);
        Assert.That(differentOwnerCast.OpCode, Is.EqualTo(OpCode.IsInstance));
    }

    [Test]
    public void InterfacesHaveNoBaseType()
    {
        var appContext = TestGameLoader.LoadSimple2019Game();

        using (Assert.EnterMultipleScope())
        {
            var count = 0;
            foreach (var assembly in appContext.Assemblies)
            {
                foreach (var type in assembly.Types)
                {
                    if (!type.IsInterface)
                        continue;

                    Assert.That(type.DefaultBaseType, Is.Null);
                    Assert.That(type.BaseType, Is.Null);
                    count++;
                }
            }
            Assert.That(count, Is.GreaterThan(0));
        }
    }

    [Test]
    public void StaticClassesHaveObjectBaseType()
    {
        var appContext = TestGameLoader.LoadSimple2019Game();

        using (Assert.EnterMultipleScope())
        {
            var count = 0;
            foreach (var assembly in appContext.Assemblies)
            {
                foreach (var type in assembly.Types)
                {
                    if (!type.IsStatic)
                        continue;

                    Assert.That(type.DefaultBaseType, Is.EqualTo(appContext.SystemTypes.SystemObjectType));
                    Assert.That(type.BaseType, Is.EqualTo(appContext.SystemTypes.SystemObjectType));
                    count++;
                }
            }
            Assert.That(count, Is.GreaterThan(0));
        }
    }
}
