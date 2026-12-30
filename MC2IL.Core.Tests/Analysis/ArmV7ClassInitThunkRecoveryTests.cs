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


}
