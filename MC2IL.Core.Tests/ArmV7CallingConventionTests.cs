using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7CallingConventionTests
{
    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }

    [Test]
    public void MapsInstanceUInt32ParameterToSecondCoreArgumentRegister()
    {
        var types = _appContext.SystemTypes;
        var callee = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "ContainsKey",
            types.SystemBooleanType,
            MethodAttributes.Public,
            [types.SystemUInt32Type]);
        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "Caller",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var rawR0 = new Register(null, "r0");
        var rawR1 = new Register(null, "r1");
        var rawR2 = new Register(null, "r2");
        var rawR3 = new Register(null, "r3");
        var call = new Instruction(0, OpCode.Call,
        [
            new Immediate(0x1000),
            new Register(null, "r0"), // return value
            rawR0, rawR1, rawR2, rawR3
        ]);

        new ArmV7CallingConventionResolver().RemapRawArguments(call, callee, caller);

        Assert.That(call.Operands.Count, Is.EqualTo(5));
        Assert.That(call.Operands[2], Is.EqualTo(rawR0)); // this
        Assert.That(call.Operands[3], Is.EqualTo(rawR1)); // uint key
        Assert.That(call.Operands[4], Is.EqualTo(rawR2)); // MethodInfo*
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void MapsFloatParameterToCoreRegisterForBaseAapcs()
    {
        var types = _appContext.SystemTypes;
        var callee = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "ConsumeSingle",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [types.SystemSingleType]);
        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "Caller",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var rawR0 = new Register(null, "r0");
        var rawR1 = new Register(null, "r1");
        var rawR2 = new Register(null, "r2");
        var rawR3 = new Register(null, "r3");
        var call = new Instruction(0, OpCode.CallVoid,
        [
            new Immediate(0x2000),
            rawR0, rawR1, rawR2, rawR3
        ]);

        new ArmV7CallingConventionResolver().RemapRawArguments(call, callee, caller);

        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[1], Is.EqualTo(rawR0)); // float argument in r0
        Assert.That(call.Operands[2], Is.EqualTo(rawR1)); // MethodInfo*
        Assert.That(call.Operands.Any(operand => operand is UnrecoveredCallArgument), Is.False);
    }

    [Test]
    public void PreservesExplicitlyUnrecoveredStackArguments()
    {
        var types = _appContext.SystemTypes;
        var callee = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "ManyArguments",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            [
                types.SystemUInt32Type,
                types.SystemUInt32Type,
                types.SystemUInt32Type,
                types.SystemUInt32Type,
                types.SystemUInt32Type
            ]);
        var caller = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "Caller",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var call = new Instruction(0, OpCode.CallVoid,
        [
            new Immediate(0x3000),
            new Register(null, "r0"),
            new Register(null, "r1"),
            new Register(null, "r2"),
            new Register(null, "r3")
        ]);

        new ArmV7CallingConventionResolver().RemapRawArguments(call, callee, caller);

        Assert.That(call.Operands.Count(operand => operand is UnrecoveredCallArgument), Is.EqualTo(1));
        Assert.That(
            ((UnrecoveredCallArgument)call.Operands[5]).ExpectedType.FullName,
            Is.EqualTo(types.SystemUInt32Type.FullName));
    }
}
