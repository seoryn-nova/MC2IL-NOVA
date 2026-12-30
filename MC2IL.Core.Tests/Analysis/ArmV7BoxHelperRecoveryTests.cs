using System;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7BoxHelperRecoveryTests
{
    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }

    private static byte[] OriginalFreeFire1622Helper => Convert.FromHexString(
        "6F5332F60FAF92FD1E5FBFFE1F4FBFFE68F3E1F4A11FCAFA1D1F0FFC1E1F1F051F4F8BFA071F1FF51A1FBFFEFAF0E1F41E1F4FFC171F1F051A1FBFFEEEF0E1F41F4FBFFE75F3E1F49B1F8AFA1F1F9BFF171F4FFA1F1F4FFC151F1F151A1FBFFE6EF2E1F41F7FBFFE1A1FBFFEFA1F1FF41F4FBFFE173F59FD171F9AFD1B0FBFFE169AE8F41F1F1FF51F4FBFFC1A1FBFFE6F93A2F7");

    [Test]
    public void AcceptsExactOriginalFreeFire1622ArmV7BoxHelper()
    {
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, OriginalFreeFire1622Helper),
            Is.True);
    }

    [Test]
    public void RejectsWrongMetadataVersionArchitectureEndianOrAddress()
    {
        var bytes = OriginalFreeFire1622Helper;

        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.0f, true, true, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, false, true, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, false, 0x0079DD8CUL, bytes),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8DUL, bytes),
            Is.False);
    }

    [Test]
    public void RejectsChangedOrTruncatedOriginalNativeBytes()
    {
        var changed = OriginalFreeFire1622Helper;
        changed[0x38] ^= 0x01;

        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, changed),
            Is.False);
        Assert.That(
            ArmV7BoxHelperRecovery.MatchesFreeFire1622BoxHelperFingerprint(
                24.1f, true, true, 0x0079DD8CUL, changed.AsSpan(0, changed.Length - 1)),
            Is.False);
    }
    [Test]
    public void ResolvesBoxedRuntimeClassHandleFromUninferredMoveDefinition()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var method = new InjectedMethodAnalysisContext(
            owner, "ResolveBoxType", _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var typeHandle = new LocalVariable("typeHandle", new Register(0, "r0"));
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            _appContext.SystemTypes.SystemSingleType, owner.DeclaringAssembly);
        method.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, typeHandle, runtimeClass)
        ]);

        Assert.That(typeHandle.Type, Is.Null);
        Assert.That(
            ArmV7BoxHelperRecovery.ResolveBoxedType(method, typeHandle),
            Is.SameAs(_appContext.SystemTypes.SystemSingleType));
    }

    [Test]
    public void ResolvesBoxedRuntimeClassPhiOnlyWhenEveryInputAgrees()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var method = new InjectedMethodAnalysisContext(
            owner, "ResolveBoxTypePhi", _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static, ReadOnlySpan<TypeAnalysisContext>.Empty);
        var firstHandle = new LocalVariable("firstHandle", new Register(0, "r0"));
        var secondHandle = new LocalVariable("secondHandle", new Register(1, "r1"));
        var mergedHandle = new LocalVariable("mergedHandle", new Register(2, "r2"));
        var singleClass = new RuntimeClassTypeAnalysisContext(
            _appContext.SystemTypes.SystemSingleType, owner.DeclaringAssembly);
        var sameSingleClass = new RuntimeClassTypeAnalysisContext(
            _appContext.SystemTypes.SystemSingleType, owner.DeclaringAssembly);
        var doubleClass = new RuntimeClassTypeAnalysisContext(
            _appContext.SystemTypes.SystemDoubleType, owner.DeclaringAssembly);
        method.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, firstHandle, singleClass),
            new Instruction(1, OpCode.Move, secondHandle, sameSingleClass),
            new Instruction(2, OpCode.Phi, mergedHandle, firstHandle, secondHandle)
        ]);

        Assert.That(
            ArmV7BoxHelperRecovery.ResolveBoxedType(method, mergedHandle),
            Is.SameAs(_appContext.SystemTypes.SystemSingleType));

        method.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.Move, firstHandle, singleClass),
            new Instruction(1, OpCode.Move, secondHandle, doubleClass),
            new Instruction(2, OpCode.Phi, mergedHandle, firstHandle, secondHandle)
        ]);
        Assert.That(
            ArmV7BoxHelperRecovery.ResolveBoxedType(method, mergedHandle),
            Is.Null,
            "different represented class types must not be merged");
    }

}