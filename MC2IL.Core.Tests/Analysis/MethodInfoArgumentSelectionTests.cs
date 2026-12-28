using System;
using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.ISIL;

namespace MC2IL.Core.Tests;

public class MethodInfoArgumentSelectionTests
{
    private ApplicationAnalysisContext _context = null!;
    private MethodAnalysisContext _caller = null!;
    private MethodAnalysisContext _callee = null!;
    private AssemblyAnalysisContext _assembly = null!;

    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2022Game();
        _assembly = _context.Assemblies[0];

        var methods = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .Take(2)
            .ToArray();

        Assert.That(methods, Has.Length.EqualTo(2));
        _caller = methods[0];
        _callee = methods[1];
        Assert.That(_callee, Is.Not.SameAs(_caller));
    }

    [Test]
    public void AcceptsCalleeMethodInfoOnlyAtItsComputedHiddenArgumentSlot()
    {
        var calleeInfo = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 4, hiddenSlotMethodInfo: calleeInfo),
            Is.True);
    }

    [Test]
    public void RejectsCallerMethodInfoEvenWhenItsOwnHiddenSlotMatches()
    {
        var callerInfo = new RuntimeMethodInfoAnalysisContext(_caller, _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                callerInfo, _caller, candidateOperandIndex: 5,
                expectedHiddenOperandIndex: 5, hiddenSlotMethodInfo: callerInfo),
            Is.False);
    }

    [Test]
    public void RejectsMethodInfoOutsideExpectedSlotOrWithDifferentHiddenHandle()
    {
        var calleeInfo = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);
        var otherInfo = new RuntimeMethodInfoAnalysisContext(_context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .First(method => !ReferenceEquals(method, _caller) && !ReferenceEquals(method, _callee)),
            _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 5, hiddenSlotMethodInfo: calleeInfo),
            Is.False);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 4, hiddenSlotMethodInfo: otherInfo),
            Is.False);
    }


    [Test]
    public void PostSsaReceiverMismatchRestoresOriginalNativeCallAndStackSlots()
    {
        var callee = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => !method.IsStatic && method.IsVoid
                && method.DeclaringType?.FullName != "System.Object");
        var objectType = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .First(type => type.FullName == "System.Object");
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), objectType);
        var argument = new LocalVariable("argument", new Register(null, "r1"), objectType);
        var call = new Instruction(10, OpCode.CallVoid,
            new Immediate(0x0057F0A0), receiver, argument);
        call.CapturedStackArgumentOperandIndices[0x20] = 2;

        call.CaptureOriginalUnresolvedCall();
        call.SetOperand(0, callee);
        call.SetOperands(callee, receiver, argument);
        Assert.That(call.CapturedStackArgumentOperandIndices, Is.Empty);

        var rejected = MetadataResolver.RevalidatePostSsaInstanceCallReceivers(
            _caller, new() { call });

        Assert.That(rejected, Is.EqualTo(1));
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
        Assert.That(((Immediate)call.Operands[0]).UnsignedValue, Is.EqualTo(0x0057F0A0));
        Assert.That(call.Operands[1], Is.SameAs(receiver));
        Assert.That(call.Operands[2], Is.SameAs(argument));
        Assert.That(call.CapturedStackArgumentOperandIndices[0x20], Is.EqualTo(2));
    }

    [Test]
    public void PostSsaReceiverValidationKeepsCompatibleInstanceCallsBound()
    {
        var callee = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => !method.IsStatic && method.IsVoid
                && method.DeclaringType?.FullName != "System.Object");
        var receiver = new LocalVariable("receiver",
            new Register(null, "r0"), callee.DeclaringType!);
        var call = new Instruction(11, OpCode.CallVoid,
            new Immediate(0x0057F0A0), receiver);

        call.CaptureOriginalUnresolvedCall();
        call.SetOperand(0, callee);

        var rejected = MetadataResolver.RevalidatePostSsaInstanceCallReceivers(
            _caller, new() { call });

        Assert.That(rejected, Is.Zero);
        Assert.That(call.Operands[0], Is.SameAs(callee));
    }


    [Test]
    public void RejectsMethodInfoWhenItsReturnTypeConflictsWithCallDestination()
    {
        var booleanMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.ReturnType?.FullName == "System.Boolean");
        var booleanResult = new LocalVariable(
            "booleanResult", new Register(null, "r0"), booleanMethod.ReturnType!);
        var intResult = new LocalVariable(
            "intResult", new Register(null, "r0"),
            booleanMethod.AppContext.SystemTypes.SystemInt32Type);

        var compatibleCall = new Instruction(20, OpCode.Call,
            new Immediate(0x0079DE20), booleanResult);
        var incompatibleCall = new Instruction(21, OpCode.Call,
            new Immediate(0x0079DE20), intResult);

        Assert.That(
            MetadataResolver.IsMethodInfoCompatibleWithCallResult(compatibleCall, booleanMethod),
            Is.True);
        Assert.That(
            MetadataResolver.IsMethodInfoCompatibleWithCallResult(incompatibleCall, booleanMethod),
            Is.False);
    }

    [Test]
    public void RejectsVoidMethodForValueReturningCallButAllowsDiscardedReturn()
    {
        var voidMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.IsVoid);
        var booleanMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.ReturnType?.FullName == "System.Boolean");
        var result = new LocalVariable(
            "result", new Register(null, "r0"), booleanMethod.ReturnType!);

        var valueCall = new Instruction(22, OpCode.Call,
            new Immediate(0x01D054C8), result);
        var discardedReturnCall = new Instruction(23, OpCode.CallVoid,
            new Immediate(0x01D054C8));

        Assert.That(
            MetadataResolver.IsMethodInfoCompatibleWithCallResult(valueCall, voidMethod),
            Is.False);
        Assert.That(
            MetadataResolver.IsMethodInfoCompatibleWithCallResult(discardedReturnCall, booleanMethod),
            Is.True);
    }

    [Test]
    public void PostSsaReturnTypeMismatchRestoresOriginalNativeCall()
    {
        var booleanMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.ReturnType?.FullName == "System.Boolean");
        var actualResult = new LocalVariable(
            "actualResult", new Register(null, "r0"),
            _context.SystemTypes.SystemInt32Type);
        var call = new Instruction(30, OpCode.Call,
            new Immediate(0x0079DE20), actualResult);
        call.CapturedStackArgumentOperandIndices[0x20] = 2;

        call.CaptureOriginalUnresolvedCall();
        call.SetOperand(0, booleanMethod);
        call.SetOperands(booleanMethod, actualResult);
        Assert.That(call.CapturedStackArgumentOperandIndices, Is.Empty);

        var rejected = MetadataResolver.RevalidatePostSsaCallReturnTypes(
            _caller, new() { call });

        Assert.That(rejected, Is.EqualTo(1));
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
        Assert.That(((Immediate)call.Operands[0]).UnsignedValue, Is.EqualTo(0x0079DE20));
        Assert.That(call.Operands[1], Is.SameAs(actualResult));
        Assert.That(call.CapturedStackArgumentOperandIndices[0x20], Is.EqualTo(2));
        Assert.That(_caller.AnalysisWarnings.Any(warning =>
            warning.Contains("POST_SSA_CALL_RETURN_REJECTED", StringComparison.Ordinal)), Is.True);
    }

    [Test]
    public void PostSsaReturnTypeValidationKeepsMatchingAndHiddenBufferCalls()
    {
        var booleanMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.ReturnType?.FullName == "System.Boolean");
        var booleanResult = new LocalVariable(
            "booleanResult", new Register(null, "r0"), booleanMethod.ReturnType!);
        var matchingCall = new Instruction(31, OpCode.Call,
            new Immediate(0x0079DE20), booleanResult);
        matchingCall.CaptureOriginalUnresolvedCall();
        matchingCall.SetOperand(0, booleanMethod);

        var rejected = MetadataResolver.RevalidatePostSsaCallReturnTypes(
            _caller, new() { matchingCall });

        Assert.That(rejected, Is.Zero);
        Assert.That(matchingCall.Operands[0], Is.SameAs(booleanMethod));
    }

}
