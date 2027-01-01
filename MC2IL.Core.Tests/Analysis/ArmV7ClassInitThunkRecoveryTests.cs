using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using System;
using System.Linq;
using ReflectionMethodAttributes = System.Reflection.MethodAttributes;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;
using System.Linq;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ClassInitThunkRecoveryTests
{
    private ApplicationAnalysisContext _context = null!;
    private AssemblyAnalysisContext _assembly = null!;
    private RuntimeClassTypeAnalysisContext _runtimeClass = null!;

    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2022Game();
        _assembly = _context.Assemblies[0];
        var representedType = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .First(type => !type.IsValueType);
        _runtimeClass = new RuntimeClassTypeAnalysisContext(representedType, _assembly);
    }

    [Test]
    public void DoesNotApplyPinnedUnity2018ClassInitFingerprintToLaterMetadata()
    {
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperTarget(
            _context, 0x00775150), Is.False);
    }

    [Test]
    public void DoesNotInventUnavailableRunClassConstructorRuntimeApi()
    {
        var klass = new LocalVariable("klass", new Register(null, "r0"), _runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var call = new Instruction(12, OpCode.Call,
            new Immediate(0x00775150), result, klass,
            new LocalVariable("staleR1", new Register(null, "r1")),
            new Immediate(3),
            new LocalVariable("staleStack", new Register(null, "stack_4")));

        Assert.That(MetadataResolver.TryRewriteArmV7ClassInitCall(call, _context), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
        Assert.That(call.Operands, Has.Count.EqualTo(6));
    }

    [Test]
    public void ElidesClassInitOnlyWhenNextObservableAccessIsStaticFieldOnSameType()
    {
        var owner = _context.Assemblies.SelectMany(assembly => assembly.Types)
            .First(type => type.Fields.Any(field => field.IsStatic));
        var field = owner.Fields.First(candidate => candidate.IsStatic);
        var runtimeClass = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var classPointer = new LocalVariable("klass", new Register(null, "r0"), runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var staticOwner = new LocalVariable("staticOwner", new Register(null, "r2"), owner);
        var call = new Instruction(20, OpCode.Call,
            new Immediate(0x00775150), result, classPointer, new Immediate(0));
        var typeToken = new Instruction(22, OpCode.Move,
            new LocalVariable("typeToken", new Register(null, "r1")), owner);
        var staticRead = new Instruction(23, OpCode.Move,
            new LocalVariable("value", new Register(null, "r3")),
            new FieldReference(field, staticOwner, field.Offset));
        var instructions = new[]
        {
            call,
            new Instruction(21, OpCode.Nop),
            typeToken,
            staticRead
        };

        Assert.That(MetadataResolver.TryElideArmV7ClassInitCallBeforeStaticField(
            call, instructions), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Nop));
        Assert.That(call.Operands, Is.Empty);
    }

    [Test]
    public void DoesNotElideClassInitAcrossObservableCall()
    {
        var owner = _context.Assemblies.SelectMany(assembly => assembly.Types)
            .First(type => type.Fields.Any(field => field.IsStatic));
        var field = owner.Fields.First(candidate => candidate.IsStatic);
        var runtimeClass = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var classPointer = new LocalVariable("klass", new Register(null, "r0"), runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var staticOwner = new LocalVariable("staticOwner", new Register(null, "r2"), owner);
        var call = new Instruction(30, OpCode.Call,
            new Immediate(0x00775150), result, classPointer, new Immediate(0));
        var staticRead = new Instruction(33, OpCode.Move,
            new LocalVariable("value", new Register(null, "r3")),
            new FieldReference(field, staticOwner, field.Offset));
        var instructions = new[]
        {
            call,
            new Instruction(31, OpCode.Nop),
            new Instruction(32, OpCode.CallVoid, new Immediate(0x12345678)),
            staticRead
        };

        Assert.That(MetadataResolver.TryElideArmV7ClassInitCallBeforeStaticField(
            call, instructions), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void DoesNotElideClassInitWhenRuntimeClassIsOnlyVirtualDispatchUpperBound()
    {
        var owner = _context.Assemblies.SelectMany(assembly => assembly.Types)
            .First(type => type.Fields.Any(field => field.IsStatic));
        var field = owner.Fields.First(candidate => candidate.IsStatic);
        var runtimeClass = new RuntimeClassTypeAnalysisContext(
            owner, owner.DeclaringAssembly, isVirtualDispatchOnly: true);
        var classPointer = new LocalVariable("klass", new Register(null, "r0"), runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var staticOwner = new LocalVariable("staticOwner", new Register(null, "r2"), owner);
        var call = new Instruction(40, OpCode.Call,
            new Immediate(0x00775150), result, classPointer, new Immediate(0));
        var staticRead = new Instruction(42, OpCode.Move,
            new LocalVariable("value", new Register(null, "r3")),
            new FieldReference(field, staticOwner, field.Offset));
        var instructions = new[] { call, staticRead };

        Assert.That(MetadataResolver.TryElideArmV7ClassInitCallBeforeStaticField(
            call, instructions), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void DoesNotElideClassInitWhenNativeResultIsObserved()
    {
        var owner = _context.Assemblies.SelectMany(assembly => assembly.Types)
            .First(type => type.Fields.Any(field => field.IsStatic));
        var field = owner.Fields.First(candidate => candidate.IsStatic);
        var runtimeClass = new RuntimeClassTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var classPointer = new LocalVariable("klass", new Register(null, "r0"), runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var staticOwner = new LocalVariable("staticOwner", new Register(null, "r2"), owner);
        var call = new Instruction(50, OpCode.Call,
            new Immediate(0x00775150), result, classPointer, new Immediate(0));
        var resultUse = new Instruction(51, OpCode.Move,
            new LocalVariable("observed", new Register(null, "r1")), result);
        var staticRead = new Instruction(52, OpCode.Move,
            new LocalVariable("value", new Register(null, "r3")),
            new FieldReference(field, staticOwner, field.Offset));
        var instructions = new[] { call, resultUse, staticRead };

        Assert.That(MetadataResolver.TryElideArmV7ClassInitCallBeforeStaticField(
            call, instructions), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void RejectsClassInitRewriteWhenClassPointerIsNotProven()
    {
        var ordinaryObject = new LocalVariable("ordinaryObject",
            new Register(null, "r0"), _context.SystemTypes.SystemObjectType);
        var call = new Instruction(14, OpCode.CallVoid,
            new Immediate(0x00775150), ordinaryObject, new Immediate(1));

        Assert.That(MetadataResolver.TryRewriteArmV7ClassInitCall(call, _context), Is.False);
        Assert.That(call.Operands, Has.Count.EqualTo(3));
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
    }


    [Test]
    public void RemovesVerifiedHasCctorGuardForAlreadyLoweredRuntimeHelpersCall()
    {
        var representedType = _context.SystemTypes.SystemStringType;
        var runtimeClass = new RuntimeClassTypeAnalysisContext(representedType, _assembly);
        var klass = new LocalVariable("klass", new Register(null, "r5"), runtimeClass);
        var flag = new LocalVariable("flag", new Register(null, "r0"));
        var masked = new LocalVariable("masked", new Register(null, "r1"));
        var compare = new LocalVariable("compare", new Register(null, "r2"));
        var predicate = new LocalVariable("predicate", new Register(null, "r3"));

        var entry = new Block { ID = 0, BlockType = BlockType.Entry };
        var guard = new Block { ID = 2 };
        var slow = new Block { ID = 3 };
        var continuation = new Block { ID = 4 };
        var exit = new Block { ID = 1, BlockType = BlockType.Exit };

        var flagLoad = new Instruction(1, OpCode.Move, flag,
            new MemoryOperand(klass, null, 0xBE)) { MemoryAccessSize = 1 };
        var and = new Instruction(2, OpCode.And, masked, flag, new Immediate(1));
        var equalZero = new Instruction(3, OpCode.CheckEqual, compare, masked, new Immediate(0));
        var invert = new Instruction(4, OpCode.Not, predicate, compare);
        var branch = new Instruction(5, OpCode.ConditionalJump, continuation, predicate);
        guard.Instructions.AddRange([flagLoad, and, equalZero, invert, branch]);

        var classInitCall = new Instruction(6, OpCode.CallVoid,
            RuntimeHelpersRunClassConstructorReference.Instance, representedType);
        slow.Instructions.Add(classInitCall);
        continuation.Instructions.Add(new Instruction(7, OpCode.Return));

        entry.Successors.Add(guard);
        guard.Predecessors.Add(entry);
        guard.Successors.AddRange([slow, continuation]);
        slow.Predecessors.Add(guard);
        slow.Successors.Add(continuation);
        continuation.Predecessors.AddRange([guard, slow]);
        continuation.Successors.Add(exit);
        exit.Predecessors.Add(continuation);

        var graph = new ISILControlFlowGraph([new Instruction(0, OpCode.Return)]);
        graph.EntryBlock = entry;
        graph.ExitBlock = exit;
        graph.Blocks = [entry, guard, slow, continuation, exit];

        Assert.That(MetadataResolver.TryRemoveVerifiedArmV7InitializedFlagGuard(
            graph, classInitCall), Is.True,
            "A previously lowered, fingerprint-verified class-init call must still be eligible for its exact +0xBE has_cctor guard removal.");
        Assert.That(branch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(branch.Operands, Is.EqualTo(new IOperand[] { slow }));
        Assert.That(guard.Successors, Is.EqualTo(new[] { slow }));
        Assert.That(continuation.Predecessors, Is.EqualTo(new[] { slow }));
    }


}
