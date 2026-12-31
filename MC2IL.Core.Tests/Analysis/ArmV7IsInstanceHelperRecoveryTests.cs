using System;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7IsInstanceHelperRecoveryTests
{
    private static byte[] OriginalHelperBytes => Convert.FromHexString(
        "F0482DE910B08DE208D04DE20040A0E10150A0E10060A0E3000054E32500000A007094E50500A0E10710A0E135EEFEEB000050E31E00001ABF00D7E5080010E31C00000A0500A0E101EFFEEB010050E31200001A380095E5000050E314109015000051130D00000A080094E5002090E5003092E504208DE233FF2FE1000050E3060000BA04009DE5000050E30300000A001090E5081091E531FF2FE1040000EA1C009FE500009FE7040090E5050050E10040A0130460A0E10600A0E110D04BE2F088BDE8FC2B9403");

    [Test]
    public void AcceptsExactFreeFire1622ArmV7IsInstanceHelperFingerprint()
    {
        Assert.That(
            ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
                24.1f, true, true, 0x0079E0CCUL, OriginalHelperBytes),
            Is.True);
    }

    [Test]
    public void RejectsWrongMetadataVersionArchitectureEndianAddressOrBytes()
    {
        var bytes = OriginalHelperBytes;
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.0f, true, true, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, false, true, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, false, 0x0079E0CCUL, bytes), Is.False);
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, true, 0x0079E0CDUL, bytes), Is.False);
        bytes[0x48] ^= 0x01;
        Assert.That(ArmV7IsInstanceHelperRecovery.MatchesFreeFire1622IsInstanceHelperFingerprint(
            24.1f, true, true, 0x0079E0CCUL, bytes), Is.False);
    }

    [Test]
    public void RewritesExactHelperCallToManagedIsInstance()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            7, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(call, targetType), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[0], Is.SameAs(destination));
        Assert.That(call.Operands[1], Is.SameAs(source));
        Assert.That(call.Operands[2], Is.SameAs(targetType));
        Assert.That(destination.Type, Is.SameAs(targetType));
    }

    [Test]
    public void RewritesVerifiedDirectArmV7HelperAddressCallToManagedIsInstance()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            11, OpCode.Call, new Immediate(0x0079E0CC), destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteVerifiedAddressCallShape(
            call, targetType), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(call.Operands.Count, Is.EqualTo(3));
        Assert.That(call.Operands[0], Is.SameAs(destination));
        Assert.That(call.Operands[1], Is.SameAs(source));
        Assert.That(call.Operands[2], Is.SameAs(targetType));
        Assert.That(destination.Type, Is.SameAs(targetType));
    }

    [Test]
    public void RejectsUnverifiedDirectAddressInVerifiedArmV7CallShape()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var targetType = app.SystemTypes.SystemObjectType;
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var call = new Instruction(
            12, OpCode.Call, new Immediate(0x0079E0D0), destination, source, new Immediate(0));

        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteVerifiedAddressCallShape(
            call, targetType), Is.False);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void RecursivelyUnwrapsNestedRuntimeClassHandlesToManagedType()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var managedType = app.SystemTypes.SystemObjectType;
        var inner = new RuntimeClassTypeAnalysisContext(
            managedType, managedType.DeclaringAssembly);
        var outer = new RuntimeClassTypeAnalysisContext(
            inner, managedType.DeclaringAssembly);

        Assert.That(
            ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(outer),
            Is.SameAs(managedType));
    }

    [Test]
    public void RejectsVirtualDispatchOnlyRuntimeClassAsTypeToken()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var managedType = app.SystemTypes.SystemObjectType;
        var receiverClass = new RuntimeClassTypeAnalysisContext(
            managedType, managedType.DeclaringAssembly, isVirtualDispatchOnly: true);

        Assert.That(
            ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(receiverClass),
            Is.Null);
    }

    [Test]
    public void RejectsOtherInternalCallsAndValueTypeTargets()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemObjectType);
        var wrongName = new Instruction(
            8, OpCode.Call, new StringLiteral("some_other_internal_call"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            wrongName, app.SystemTypes.SystemObjectType), Is.False);

        var isInst = new Instruction(
            9, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            isInst, app.SystemTypes.SystemSingleType), Is.False);
        Assert.That(isInst.OpCode, Is.EqualTo(OpCode.Call));
    }

    [Test]
    public void RejectsValueTypeSourceForReferenceIsInstanceHelper()
    {
        var app = TestGameLoader.LoadSimple2019Game();
        var destination = new LocalVariable("castResult", new Register(0, "r0"));
        var source = new LocalVariable("source", new Register(0, "r0"), app.SystemTypes.SystemSingleType);
        var call = new Instruction(
            10, OpCode.Call, new StringLiteral("il2cpp_vm_object_is_inst"),
            destination, source, new Immediate(0));
        Assert.That(ArmV7IsInstanceHelperRecovery.TryRewriteCallShape(
            call, app.SystemTypes.SystemObjectType), Is.False);
    }
}
