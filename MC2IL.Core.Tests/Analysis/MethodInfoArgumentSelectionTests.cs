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

}
