using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;

namespace MC2IL.Core.Tests.Analysis;

public class NullThrowHelperRecoveryTests
{
    private static LocalVariable Local(string name)
        => new(name, new Register(null, name));

    private static Immediate Imm(long value) => new(value);

    [Test]
    public void ResolvesZeroThroughSsaMoveCopies()
    {
        var first = Local("r0_v16");
        var second = Local("r0_v17");
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [first] = new(0, OpCode.Move, first, Imm(0)),
            [second] = new(1, OpCode.Move, second, first),
        };

        Assert.That(
            MetadataResolver.TryResolveImmediateOperand(second, definitions, out var value),
            Is.True);
        Assert.That(value, Is.Zero);
    }

    [Test]
    public void ResolvesNonZeroConstantsWithoutAcceptingThemAsNull()
    {
        var valueLocal = Local("r0_v8");
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [valueLocal] = new(0, OpCode.Move, valueLocal, Imm(1)),
        };

        Assert.That(
            MetadataResolver.TryResolveImmediateOperand(valueLocal, definitions, out var value),
            Is.True);
        Assert.That(value, Is.EqualTo(1));
    }

    [Test]
    public void DoesNotInferZeroThroughArithmeticOrUnknownDefinitions()
    {
        var source = Local("source");
        var computed = Local("computed");
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [source] = new(0, OpCode.Move, source, Imm(0)),
            [computed] = new(1, OpCode.Add, computed, source, Imm(0)),
        };

        Assert.That(
            MetadataResolver.TryResolveImmediateOperand(computed, definitions, out _),
            Is.False);
        Assert.That(
            MetadataResolver.TryResolveImmediateOperand(Local("missing"), definitions, out _),
            Is.False);
    }

    [Test]
    public void DefersInvalidCastRaiserForExactGameStartupTypedCreateUiBody()
    {
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                metadataVersion: 24.1f,
                isArmV7: true,
                methodPointer: 0x010E9904UL,
                target: 0x0078F670UL),
            Is.True);
    }

    [Test]
    public void DoesNotDeferOtherGameStartupHelpersOrOtherExceptionTargets()
    {
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                metadataVersion: 24.1f,
                isArmV7: true,
                methodPointer: 0x010E9904UL,
                target: 0x0078F71CUL),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                metadataVersion: 24.1f,
                isArmV7: false,
                methodPointer: 0x010E9904UL,
                target: 0x0078F670UL),
            Is.False);
        Assert.That(
            ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                metadataVersion: 24.1f,
                isArmV7: true,
                methodPointer: 0x010E9908UL,
                target: 0x0078F670UL),
            Is.False);
    }
}
