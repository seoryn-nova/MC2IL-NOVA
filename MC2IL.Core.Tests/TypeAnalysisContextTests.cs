using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class TypeAnalysisContextTests
{
    [Test]
    public void GenericReceiverCompatibilityFollowsExplicitUnityComponentConstraint()
    {
        var appContext = TestGameLoader.LoadSimple2022Game();
        var componentAssembly = appContext.GetAssemblyByName("UnityEngine.CoreModule");
        var componentType = componentAssembly?.GetTypeByFullName("UnityEngine.Component");
        Assert.That(componentType, Is.Not.Null,
            "The Unity CoreModule fixture must expose UnityEngine.Component.");

        var constrainedParameter = appContext.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .SelectMany(method => method.GenericParameters)
            .FirstOrDefault(parameter => parameter.ConstraintTypes.Any(constraint =>
                MetadataResolver.IsSameType(constraint, componentType)));

        Assert.That(constrainedParameter, Is.Not.Null,
            "The Unity fixture must contain a generic method parameter constrained to Component.");
        Assert.That(MetadataResolver.IsReceiverTypeCompatible(constrainedParameter!, componentType!), Is.True,
            "A generic receiver with a Component constraint may call Component members.");
        Assert.That(MetadataResolver.IsReceiverTypeCompatible(
            constrainedParameter!, appContext.SystemTypes.SystemStringType), Is.False,
            "An explicit Component constraint must not make T compatible with an unrelated reference type.");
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
