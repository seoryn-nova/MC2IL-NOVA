using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class PhiParallelCopyTests
{
    [Test]
    public void TypedPhiCycleUsesATypePreservingTemporary()
    {
        MC2ILApi.ResetInternalState();
        var appContext = TestGameLoader.LoadSimple2019Game();
        var types = appContext.SystemTypes;
        var method = new InjectedMethodAnalysisContext(
            types.SystemObjectType,
            "PhiParallelCopy",
            types.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

        var uintType = types.SystemUInt32Type;
        var a = new LocalVariable("a", new Register(null, "a"), uintType);
        var b = new LocalVariable("b", new Register(null, "b"), uintType);
        method.Locals = [a, b];

        var instructions = new List<Instruction>
        {
            new(0, OpCode.Move, new Register(null, "seed"), new Immediate(0)),
            new(1, OpCode.ConditionalJump, new Immediate(4), new Register(null, "condition")),
            new(2, OpCode.Move, new Register(null, "seed"), new Immediate(1)),
            new(3, OpCode.Jump, new Immediate(5)),
            new(4, OpCode.Move, new Register(null, "seed"), new Immediate(2)),
            new(5, OpCode.Move, new Register(null, "result"), new Register(null, "seed")),
            new(6, OpCode.Return)
        };

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode is OpCode.Jump or OpCode.ConditionalJump)
                instruction.SetOperand(0, instructions[(int)((Immediate)instruction.Operands[0]).Value]);
        }

        var graph = new ISILControlFlowGraph(instructions);
        method.ControlFlowGraph = graph;
        var join = graph.Blocks.Single(block =>
            block.Instructions.Any(instruction =>
                instruction.OpCode == OpCode.Move
                && instruction.Operands[0] is Register { Name: "result" }));
        Assert.That(join.Predecessors, Has.Count.EqualTo(2));

        // On predecessor zero these two PHIs form a parallel-copy cycle:
        // a <- b, b <- a. The other predecessor supplies independent constants.
        join.Instructions.Insert(0, new Instruction(-1, OpCode.Phi, a, b, new Immediate(0)));
        join.Instructions.Insert(1, new Instruction(-1, OpCode.Phi, b, a, new Immediate(1)));

        SsaForm.Remove(method);

        var temporary = method.Locals.Single(local => local.Name.StartsWith("phiTemp"));
        Assert.That(temporary.Type, Is.SameAs(uintType));

        var temporarySave = graph.Blocks.SelectMany(block => block.Instructions)
            .Single(instruction =>
                instruction.OpCode == OpCode.Move
                && ReferenceEquals(instruction.Operands[0], temporary));
        Assert.That(temporarySave.Operands[1], Is.SameAs(a));
        Assert.That(graph.Blocks.SelectMany(block => block.Instructions)
            .Any(instruction => instruction.OpCode == OpCode.Phi), Is.False);
    }
}
