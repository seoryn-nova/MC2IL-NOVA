using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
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
    public void RecognizesOnlyTheExactZeroOffsetMethodPointerReadFromRuntimeMethodInfo()
    {
        var methodInfoType = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);
        var methodInfoLocal = new LocalVariable(
            "methodInfo", new Register(null, "r0"), methodInfoType);
        var entryLocal = new LocalVariable(
            "entry", new Register(null, "r1"), _context.SystemTypes.SystemUInt32Type);
        var entryRead = new Instruction(1, OpCode.Move, entryLocal,
            new MemoryOperand(methodInfoLocal));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [entryLocal] = entryRead
        };

        Assert.That(MetadataResolver.TryGetRuntimeMethodPointerLoad(
            entryLocal, new MemoryOperand(methodInfoLocal), definitions, 4,
            out var recognized), Is.True);
        Assert.That(recognized, Is.SameAs(entryRead));
    }

    [Test]
    public void DoesNotTreatMethodInfoInvokerOrAnotherMetadataBaseAsMethodPointerRead()
    {
        var methodInfoType = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);
        var methodInfoLocal = new LocalVariable(
            "methodInfo", new Register(null, "r0"), methodInfoType);
        var otherMethodInfoLocal = new LocalVariable(
            "otherMethodInfo", new Register(null, "r2"), methodInfoType);
        var entryLocal = new LocalVariable(
            "entry", new Register(null, "r1"), _context.SystemTypes.SystemUInt32Type);
        var invokerRead = new Instruction(2, OpCode.Move, entryLocal,
            new MemoryOperand(methodInfoLocal, addend: 8));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [entryLocal] = invokerRead
        };

        Assert.That(MetadataResolver.TryGetRuntimeMethodPointerLoad(
            entryLocal, new MemoryOperand(methodInfoLocal, addend: 8),
            definitions, 4, out _), Is.False);

        var wrongBaseRead = new Instruction(3, OpCode.Move, entryLocal,
            new MemoryOperand(otherMethodInfoLocal));
        definitions[entryLocal] = wrongBaseRead;
        Assert.That(MetadataResolver.TryGetRuntimeMethodPointerLoad(
            entryLocal, new MemoryOperand(methodInfoLocal), definitions, 4,
            out _), Is.False);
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
    public void MethodInfoCandidateMustMatchKnownNativeCallTarget()
    {
        var methods = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .Where(method => method.UnderlyingPointer != 0)
            .GroupBy(method => method.UnderlyingPointer)
            .Select(group => group.First())
            .Take(2)
            .ToArray();
        Assert.That(methods, Has.Length.EqualTo(2));
        Assert.That(methods[0].UnderlyingPointer, Is.Not.EqualTo(methods[1].UnderlyingPointer));

        Assert.That(
            MetadataResolver.IsMethodInfoCandidateCompatibleWithNativeTarget(
                _context, new Immediate(checked((long)methods[0].UnderlyingPointer)), methods[0]),
            Is.True);
        Assert.That(
            MetadataResolver.IsMethodInfoCandidateCompatibleWithNativeTarget(
                _context, new Immediate(checked((long)methods[0].UnderlyingPointer)), methods[1]),
            Is.False);
    }

    [Test]
    public void RejectsZeroPointerStaleMethodInfoWhenNativeAddressIsIndexedToOtherGenericFamily()
    {
        var targetCandidate = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .First(method => method.UnderlyingPointer != 0);
        var targetAddress = targetCandidate.UnderlyingPointer;
        Assert.That(_context.MethodsByAddress.TryGetValue(targetAddress, out var indexed), Is.True);
        Assert.That(indexed, Does.Contain(targetCandidate));

        var stale = new InjectedMethodAnalysisContext(
            _context.SystemTypes.SystemObjectType,
            "UnindexedStaleGenericCandidate",
            _context.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);
        Assert.That(stale.UnderlyingPointer, Is.Zero);

        Assert.That(
            MetadataResolver.IsMethodInfoCandidateCompatibleWithNativeTarget(
                _context, new Immediate(checked((long)targetAddress)), targetCandidate),
            Is.True);
        Assert.That(
            MetadataResolver.IsMethodInfoCandidateCompatibleWithNativeTarget(
                _context, new Immediate(checked((long)targetAddress)), stale),
            Is.False,
            "a stale MethodInfo from a different method family must not resolve a known native call target");

        var unindexedAddress = 0x7F0F0F0FUL;
        while (_context.MethodsByAddress.ContainsKey(unindexedAddress))
            unindexedAddress += 4;
        Assert.That(
            MetadataResolver.IsMethodInfoCandidateCompatibleWithNativeTarget(
                _context, new Immediate(checked((long)unindexedAddress)), stale),
            Is.True,
            "unindexed shared generic bodies may still use the ABI-proven hidden MethodInfo slot");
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
    public void RefinesBooleanResultFromClosedGenericReferenceReturnMethodInfo()
    {
        var genericMethod = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .First(method => method.DeclaringType?.GenericParameters.Count > 0
                && method.GenericParameters.Count == 0
                && method.DefaultReturnType is GenericParameterTypeAnalysisContext);

        var concrete = new ConcreteGenericMethodAnalysisContext(
            genericMethod,
            genericMethod.DeclaringType!.GenericParameters
                .Select(_ => _context.SystemTypes.SystemObjectType),
            Array.Empty<TypeAnalysisContext>());
        var wrongResult = new LocalVariable(
            "wrongResult", new Register(null, "r0"),
            _context.SystemTypes.SystemBooleanType);
        var call = new Instruction(24, OpCode.Call, concrete, wrongResult);

        Assert.That(MetadataResolver.IsMethodInfoCompatibleWithCallResult(call, concrete), Is.False);
        Assert.That(MetadataResolver.TryRefineConcreteGenericCallResultType(call, concrete), Is.True);
        Assert.That(wrongResult.Type, Is.SameAs(concrete.ReturnType));
        Assert.That(wrongResult.Type, Is.Not.SameAs(_context.SystemTypes.SystemBooleanType));
    }

    [Test]
    public void DoesNotRefineNonGenericReturnTypeMismatch()
    {
        var booleanMethod = _assembly.Types
            .SelectMany(type => type.Methods)
            .First(method => method.ReturnType?.FullName == "System.Boolean");
        var actualResult = new LocalVariable(
            "actualResult", new Register(null, "r0"), _context.SystemTypes.SystemObjectType);
        var call = new Instruction(25, OpCode.Call, booleanMethod, actualResult);

        Assert.That(MetadataResolver.TryRefineConcreteGenericCallResultType(call, booleanMethod), Is.False);
        Assert.That(actualResult.Type, Is.SameAs(_context.SystemTypes.SystemObjectType));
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
