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
    public void IncomingRawAggregateRemainsTheTypedManagedParameter()
    {
        var app = CreateAppContext();
        var timeSpan = app.Assemblies.SelectMany(assembly => assembly.Types)
            .FirstOrDefault(type => type.FullName == "System.TimeSpan");

        Assert.That(timeSpan, Is.Not.Null);
        var method = new InjectedMethodAnalysisContext(
            app.SystemTypes.SystemObjectType,
            "AcceptTimeSpan",
            app.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [timeSpan!]);

        // The generated CIL method already has this typed value parameter. Its
        // incoming ABI lanes must not replace it with an uninitialized raw-register pack.
        var operands = new ArmV7InstructionSet().GetParameterOperandsFromMethod(method);
        Assert.That(operands, Has.Count.EqualTo(1));
        Assert.That(operands[0], Is.TypeOf<Register>());
        Assert.That(((Register)operands[0]).Name, Is.EqualTo("ARG_ARMV7_RAW_AGGREGATE_0"));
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
        var wordCount = ArmV7CallingConventionResolver.GetRawAggregateWordCount(timeSpan, 4);
        Assert.That(wordCount, Is.GreaterThan(1));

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
        Assert.That(capturedLanes!, Has.Length.EqualTo(wordCount));
        for (var i = 0; i < wordCount; i++)
        {
            var expected = i < 4 ? $"r{i}" : $"stack_{(i - 4) * 4:X}";
            Assert.That(((Register)capturedLanes[i]).Name, Is.EqualTo(expected));
        }
        Assert.That(((Register)resolved[0]).Name, Is.EqualTo("ARG_ARMV7_RAW_AGGREGATE_0"));

        var methodInfoIndex = wordCount < 4 ? $"r{wordCount}" : $"stack_{(wordCount - 4) * 4:X}";
        Assert.That(((Register)resolved[^1]).Name, Is.EqualTo(methodInfoIndex),
            "The hidden MethodInfo pointer must follow the aggregate's AAPCS32 slots.");
    }

}
