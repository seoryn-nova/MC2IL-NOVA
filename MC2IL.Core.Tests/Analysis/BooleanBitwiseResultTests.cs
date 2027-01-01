using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class BooleanBitwiseResultTests
{
    private static readonly SystemTypesContext Types = TestGameLoader.LoadSimple2019Game().SystemTypes;

    private static (bool Changed, LocalVariable Destination) Infer(OpCode operation, TypeAnalysisContext inputType, long mask)
    {
        var destination = new LocalVariable("result", new Register(null, "result"));
        var flag = new LocalVariable("flag", new Register(null, "flag"), inputType);
        var instruction = new Instruction(0, operation, destination, flag, new Immediate(mask))
        {
            OperandWidth = 32
        };

        return (LocalVariables.PropagateBooleanResult(instruction, Types), destination);
    }

    [Test]
    public void AndBooleanWithLowByteAllOnesRefinesStaleObjectRegister()
    {
        var destination = new LocalVariable("result", new Register(null, "result"), Types.SystemObjectType);
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var instruction = new Instruction(0, OpCode.And, destination, flag, new Immediate(255))
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateBooleanResult(instruction, Types);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void OrBooleanWithAllOnesDoesNotRefineStaleObjectRegister()
    {
        var destination = new LocalVariable("result", new Register(null, "result"), Types.SystemObjectType);
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var instruction = new Instruction(0, OpCode.Or, destination, flag, new Immediate(255))
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateBooleanResult(instruction, Types);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.SameAs(Types.SystemObjectType));
    }

    [Test]
    public void NotBooleanRefinesStaleObjectRegister()
    {
        var destination = new LocalVariable("result", new Register(null, "result"), Types.SystemObjectType);
        var flag = new LocalVariable("flag", new Register(null, "flag"), Types.SystemBooleanType);
        var instruction = new Instruction(0, OpCode.Not, destination, flag)
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateBooleanResult(instruction, Types);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void BooleanBitwiseInferenceAcceptsEquivalentBooleanTypeFromAnotherContext()
    {
        var foreignTypes = TestGameLoader.LoadSimple2019Game().SystemTypes;
        var destination = new LocalVariable("result", new Register(null, "result"), Types.SystemObjectType);
        var flag = new LocalVariable("flag", new Register(null, "flag"), foreignTypes.SystemBooleanType);
        var instruction = new Instruction(0, OpCode.And, destination, flag, new Immediate(255))
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateBooleanResult(instruction, Types);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void BooleanNotInferenceAcceptsEquivalentBooleanTypeFromAnotherContext()
    {
        var foreignTypes = TestGameLoader.LoadSimple2019Game().SystemTypes;
        var destination = new LocalVariable("result", new Register(null, "result"));
        var flag = new LocalVariable("flag", new Register(null, "flag"), foreignTypes.SystemBooleanType);
        var instruction = new Instruction(0, OpCode.Not, destination, flag)
        {
            OperandWidth = 32
        };

        var changed = LocalVariables.PropagateBooleanResult(instruction, Types);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void AndBooleanWithLowByteAllOnesRemainsBoolean()
    {
        var (changed, destination) = Infer(OpCode.And, Types.SystemBooleanType, 255);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void AndBooleanWithFullWordAllOnesRemainsBoolean()
    {
        var (changed, destination) = Infer(OpCode.And, Types.SystemBooleanType, -1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(Types.SystemBooleanType));
    }

    [Test]
    public void OrBooleanWithAllOnesIsNotInferredAsBoolean()
    {
        var (changed, destination) = Infer(OpCode.Or, Types.SystemBooleanType, 255);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void XorBooleanWithAllOnesIsNotInferredAsBoolean()
    {
        var (changed, destination) = Infer(OpCode.Xor, Types.SystemBooleanType, 255);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void AndIntegerWithAllOnesIsNotInferredAsBoolean()
    {
        var (changed, destination) = Infer(OpCode.And, Types.SystemInt32Type, 255);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void AndBooleanWithPartialMaskIsConservativelyLeftUnknown()
    {
        var (changed, destination) = Infer(OpCode.And, Types.SystemBooleanType, 7);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }
}
