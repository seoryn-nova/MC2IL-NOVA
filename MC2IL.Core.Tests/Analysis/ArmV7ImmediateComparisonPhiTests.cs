using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ImmediateComparisonPhiTests
{
    private static readonly ApplicationAnalysisContext Context = TestGameLoader.LoadSimple2022Game();
    private static readonly SystemTypesContext Types = Context.SystemTypes;

    private static Instruction Compare(OpCode op, LocalVariable value, long constant)
        => new(100, op, new LocalVariable("flag", new Register(null, "flag")), value,
            new Immediate(constant)) { OperandWidth = 32 };

    [Test]
    public void InfersNestedPhiFromSmallImmediateDefinitionsUsedByArm32Comparisons()
    {
        var zero = new LocalVariable("zero", new Register(null, "zero"));
        var four = new LocalVariable("four", new Register(null, "four"));
        var three = new LocalVariable("three", new Register(null, "three"));
        var firstMerge = new LocalVariable("firstMerge", new Register(null, "firstMerge"));
        var state = new LocalVariable("state", new Register(null, "state"));

        var zeroMove = new Instruction(1, OpCode.Move, zero, new Immediate(0));
        var fourMove = new Instruction(2, OpCode.Move, four, new Immediate(4));
        var firstPhi = new Instruction(-1, OpCode.Phi, firstMerge, four, zero);
        var threeMove = new Instruction(3, OpCode.Move, three, new Immediate(3));
        var statePhi = new Instruction(-1, OpCode.Phi, state, three, firstMerge);
        var equalFour = Compare(OpCode.CheckEqual, state, 4);
        var notEqualThree = Compare(OpCode.CheckNotEqual, state, 3);
        var unsignedThree = Compare(OpCode.CheckGreaterOrEqualUnsigned, state, 3);

        var instructions = new List<Instruction>
        {
            zeroMove, fourMove, firstPhi, threeMove, statePhi,
            equalFour, notEqualThree, unsignedThree
        };
        var definitions = new Dictionary<LocalVariable, Instruction?>
        {
            [zero] = zeroMove,
            [four] = fourMove,
            [firstMerge] = firstPhi,
            [three] = threeMove,
            [state] = statePhi
        };

        Assert.That(LocalVariables.TryInferArmV7ImmediateComparisonPhi(
            statePhi, definitions, instructions, Types), Is.True);
        Assert.That(state.Type, Is.SameAs(Types.SystemInt32Type));
        Assert.That(firstMerge.Type, Is.SameAs(Types.SystemInt32Type));
        Assert.That(zero.Type, Is.SameAs(Types.SystemInt32Type));
        Assert.That(four.Type, Is.SameAs(Types.SystemInt32Type));
        Assert.That(three.Type, Is.SameAs(Types.SystemInt32Type));
    }

    [Test]
    public void RejectsZeroOnlyPhiBecauseItMayRepresentNull()
    {
        var zero = new LocalVariable("zero", new Register(null, "zero"));
        var state = new LocalVariable("state", new Register(null, "state"));
        var move = new Instruction(1, OpCode.Move, zero, new Immediate(0));
        var phi = new Instruction(-1, OpCode.Phi, state, zero, new Immediate(0));
        var comparison = Compare(OpCode.CheckEqual, state, 0);
        var definitions = new Dictionary<LocalVariable, Instruction?> { [zero] = move };

        Assert.That(LocalVariables.TryInferArmV7ImmediateComparisonPhi(
            phi, definitions, new List<Instruction> { move, phi, comparison }, Types), Is.False);
        Assert.That(state.Type, Is.Null);
    }

    [Test]
    public void RejectsPhiWithOpaqueMemoryDefinition()
    {
        var pointer = new LocalVariable("pointer", new Register(null, "pointer"));
        var address = new LocalVariable("address", new Register(null, "address"));
        var move = new Instruction(1, OpCode.Move, pointer,
            new MemoryOperand(null, null, 0x020E80E4)) { OperandWidth = 32 };
        var phi = new Instruction(-1, OpCode.Phi, address, pointer, new Immediate(4));
        var comparison = Compare(OpCode.CheckEqual, address, 4);
        var definitions = new Dictionary<LocalVariable, Instruction?> { [pointer] = move };

        Assert.That(LocalVariables.TryInferArmV7ImmediateComparisonPhi(
            phi, definitions, new List<Instruction> { move, phi, comparison }, Types), Is.False);
        Assert.That(address.Type, Is.Null);
    }

    [Test]
    public void RejectsPhiUsedByNonComparisonOperation()
    {
        var three = new LocalVariable("three", new Register(null, "three"));
        var state = new LocalVariable("state", new Register(null, "state"));
        var move = new Instruction(1, OpCode.Move, three, new Immediate(3));
        var phi = new Instruction(-1, OpCode.Phi, state, three, new Immediate(0));
        var comparison = Compare(OpCode.CheckEqual, state, 3);
        var useAsPointer = new Instruction(101, OpCode.Move,
            new LocalVariable("loaded", new Register(null, "loaded")),
            new MemoryOperand(state, null, 0));
        var definitions = new Dictionary<LocalVariable, Instruction?> { [three] = move };

        Assert.That(LocalVariables.TryInferArmV7ImmediateComparisonPhi(
            phi, definitions, new List<Instruction> { move, phi, comparison, useAsPointer }, Types), Is.False);
        Assert.That(state.Type, Is.Null);
    }

    [Test]
    public void RejectsNon32BitComparisonUse()
    {
        var three = new LocalVariable("three", new Register(null, "three"));
        var state = new LocalVariable("state", new Register(null, "state"));
        var move = new Instruction(1, OpCode.Move, three, new Immediate(3));
        var phi = new Instruction(-1, OpCode.Phi, state, three, new Immediate(0));
        var comparison = Compare(OpCode.CheckEqual, state, 3);
        comparison.OperandWidth = 64;
        var definitions = new Dictionary<LocalVariable, Instruction?> { [three] = move };

        Assert.That(LocalVariables.TryInferArmV7ImmediateComparisonPhi(
            phi, definitions, new List<Instruction> { move, phi, comparison }, Types), Is.False);
        Assert.That(state.Type, Is.Null);
    }
}
