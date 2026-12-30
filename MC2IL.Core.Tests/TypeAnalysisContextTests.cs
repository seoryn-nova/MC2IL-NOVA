using System.Reflection;
using LibMC2IL.BinaryStructures;
using MC2IL.Core.Analysis;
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
