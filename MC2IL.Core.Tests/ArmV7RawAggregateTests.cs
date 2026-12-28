using System;
using System.Linq;
using System.Reflection;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7RawAggregateTests
{
    private static ApplicationAnalysisContext CreateAppContext()
    {
        MC2ILApi.ResetInternalState();
        var app = TestGameLoader.LoadSimple2019Game();
        app.Binary.is32Bit = true;
        app.InstructionSet = new ArmV7InstructionSet();
        return app;
    }

    [Test]
    public void SequentialPrimitiveValueTypeIsRecoveredFromAapcsWordLanes()
    {
        var app = CreateAppContext();
        var timeSpan = app.Assemblies.SelectMany(assembly => assembly.Types)
            .FirstOrDefault(type => type.FullName == "System.TimeSpan");

        Assert.That(timeSpan, Is.Not.Null,
            "The simple Unity metadata fixture must contain System.TimeSpan.");
        Assert.That(timeSpan!.IsValueType, Is.True);
        Assert.That(ArmV7CallingConventionResolver.GetRawAggregateWordCount(timeSpan, 4), Is.EqualTo(2));

        var method = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "AcceptTimeSpan",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [timeSpan]);

        IOperand[]? capturedLanes = null;
        var resolved = ((ArmV7CallingConventionResolver)app.InstructionSet.CallingConventionResolver!)
            .ResolveForManagedEntry(method,
                bindRawAggregateLanes: (_, _, lanes) => capturedLanes = lanes);

        Assert.That(capturedLanes, Is.Not.Null);
        Assert.That(capturedLanes!, Has.Length.EqualTo(2));
        Assert.That(((Register)capturedLanes[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)capturedLanes[1]).Name, Is.EqualTo("r1"));
        Assert.That(((Register)resolved[0]).Name, Is.EqualTo("ARG_ARMV7_RAW_AGGREGATE_0"));
        Assert.That(((Register)resolved[^1]).Name, Is.EqualTo("r2"),
            "The hidden MethodInfo pointer must follow the two aggregate words.");
    }

    [Test]
    public void RawAggregateTypeRejectsReferenceFieldsAndExplicitLayout()
    {
        var app = CreateAppContext();
        var timeSpan = app.Assemblies.SelectMany(assembly => assembly.Types)
            .FirstOrDefault(type => type.FullName == "System.TimeSpan");
        Assert.That(timeSpan, Is.Not.Null);

        var objectType = app.SystemTypes.SystemObjectType;
        var valueType = app.Assemblies.SelectMany(assembly => assembly.Types)
            .FirstOrDefault(type => type.FullName == "System.ValueType");
        Assert.That(valueType, Is.Not.Null);

        var referenceAggregate = new InjectedTypeAnalysisContext(
            objectType.DeclaringAssembly,
            "Tests",
            "ReferenceAggregate",
            valueType,
            TypeAttributes.Public | TypeAttributes.SequentialLayout | TypeAttributes.Sealed);
        referenceAggregate.InjectFieldContext(
            "Reference",
            objectType,
            FieldAttributes.Public,
            offset: 0);

        Assert.That(ArmV7CallingConventionResolver.GetRawAggregateWordCount(referenceAggregate, 4), Is.Zero);
    }
}
