using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class SelectImmediateTypeTests
{
    private static readonly SystemTypesContext Types = TestGameLoader.LoadSimple2019Game().SystemTypes;

    private static (bool Changed, LocalVariable Destination) Infer(
        TypeAnalysisContext selectedType, IOperand trueValue, IOperand falseValue)
    {
        var destination = new LocalVariable("selected", new Register(null, "selected"));
        var condition = new LocalVariable("condition", new Register(null, "condition"), Types.SystemBooleanType);
        var select = new Instruction(-1, OpCode.Select, Ops(destination, condition, trueValue, falseValue));
        return (LocalVariables.PropagateSelect(select), destination);
    }

    [Test]
    public void BooleanSelectAcceptsZeroFalseBranch()
    {
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var (changed, destination) = Infer(Types.SystemBooleanType, flag, new Immediate(0));

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void BooleanSelectAcceptsOneTrueBranch()
    {
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var (changed, destination) = Infer(Types.SystemBooleanType, new Immediate(1), flag);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void Int32SelectAcceptsRepresentableNonZeroImmediate()
    {
        var value = new LocalVariable("value", new Register(null, "value"), Types.SystemInt32Type);
        var (changed, destination) = Infer(Types.SystemInt32Type, value, new Immediate(-7));

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void UInt32SelectAcceptsSignExtended32BitImmediate()
    {
        var value = new LocalVariable("value", new Register(null, "value"), Types.SystemUInt32Type);
        var (changed, destination) = Infer(Types.SystemUInt32Type, new Immediate(-1), value);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemUInt32Type));
    }

    [Test]
    public void ReferenceSelectAcceptsOnlyNullImmediate()
    {
        var value = new LocalVariable("value", new Register(null, "value"), Types.SystemStringType);
        var (changed, destination) = Infer(Types.SystemStringType, value, new Immediate(0));

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemStringType));
    }

    [Test]
    public void ReferenceSelectRejectsNonZeroImmediate()
    {
        var value = new LocalVariable("value", new Register(null, "value"), Types.SystemStringType);
        var (changed, destination) = Infer(Types.SystemStringType, value, new Immediate(1));

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void SelectJoinsRelatedReferenceTypesAtCommonBase()
    {
        var derived = new LocalVariable("derived", new Register(null, "derived"), Types.SystemStringType);
        var baseValue = new LocalVariable("base", new Register(null, "base"), Types.SystemObjectType);
        var (changed, destination) = Infer(Types.SystemObjectType, derived, baseValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void SelectDoesNotJoinUnrelatedValueAndReferenceTypes()
    {
        var number = new LocalVariable("number", new Register(null, "number"), Types.SystemInt32Type);
        var text = new LocalVariable("text", new Register(null, "text"), Types.SystemStringType);
        var (changed, destination) = Infer(Types.SystemInt32Type, number, text);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }
}
