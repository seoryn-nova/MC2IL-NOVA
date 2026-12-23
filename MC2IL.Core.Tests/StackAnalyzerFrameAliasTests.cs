using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class StackAnalyzerFrameAliasTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public override ulong UnderlyingPointer => 0x1000;

        public SyntheticMethod() : base(null!)
        {
        }
    }

    [Test]
    public void ArmFramePointerDerivedPointersBecomeStackSlotsAndExpireOnClobber()
    {
        var fp = new Register(null, "fp");
        var r0 = new Register(null, "r0");
        var r5 = new Register(null, "r5");

        var value0 = new Register(null, "value0");
        var value1 = new Register(null, "value1");
        var value2 = new Register(null, "value2");

        var instructions = new List<Instruction>
        {
            // push {r4-r8, ...}: initial stack displacement -36.
            new(0, OpCode.ShiftStack, new Immediate(-36)),

            // fp = sp + 0x1c, captured as an address of a stack location.
            new(1, OpCode.Move, fp, new AddressOf(new StackOffset(0x1c))),

            // Allocate the rest of the frame.
            new(2, OpCode.ShiftStack, new Immediate(-0x144)),

            // r0 = fp - 0x58.
            new(3, OpCode.Subtract, r0, fp, new Immediate(0x58)),

            // First write through the derived pointer.
            new(4, OpCode.Move, new MemoryOperand(r0), value0)
                { MemoryAccessSize = 4 },

            // Model the post-index update from VST1.64 {d16,d17}, [r0]!.
            new(5, OpCode.Add, r0, r0, new Immediate(16)),

            // This write must resolve 16 bytes after the first address.
            new(6, OpCode.Move, new MemoryOperand(r0), value1)
                { MemoryAccessSize = 4 },

            // r0 is no longer a stack pointer after this assignment.
            new(7, OpCode.Move, r0, r5),

            // This access must remain an ordinary MemoryOperand.
            new(8, OpCode.Move, new MemoryOperand(r0), value2)
                { MemoryAccessSize = 4 },

            // Restore the stack before returning.
            new(9, OpCode.ShiftStack, new Immediate(0x144)),
            new(10, OpCode.ShiftStack, new Immediate(36)),
            new(11, OpCode.Return)
        };

        var method = new SyntheticMethod
        {
            ControlFlowGraph = new ISILControlFlowGraph(instructions)
        };

        StackAnalyzer.Analyze(method);

        var result = method.ControlFlowGraph!.Instructions;

        var firstStore = result.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[1] is Register { Name: "value0" });

        var secondStore = result.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[1] is Register { Name: "value1" });

        var afterClobber = result.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[1] is Register { Name: "value2" });

        Assert.That(((Register)firstStore.Operands[0]).Name, Is.EqualTo("stack_-60"));
        Assert.That(((Register)secondStore.Operands[0]).Name, Is.EqualTo("stack_-50"));
        Assert.That(afterClobber.Operands[0], Is.TypeOf<MemoryOperand>());
    }

    [Test]
    public void FrameAliasOnOnePathSurvivesAnUnrelatedSiblingPathClobber()
    {
        var fp = new Register(null, "fp");
        var r4 = new Register(null, "r4");
        var value = new Register(null, "value");

        var overwriteFp = new Instruction(6, OpCode.Move, fp, r4);
        var branch = new Instruction(3, OpCode.ConditionalJump, overwriteFp, new Immediate(1));

        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-36)),
            new(1, OpCode.Move, fp, new AddressOf(new StackOffset(0x1c))),
            new(2, OpCode.ShiftStack, new Immediate(-0x144)),
            branch,
            new(4, OpCode.Move, value, new MemoryOperand(fp, addend: -0x58)),
            new(5, OpCode.Return),
            overwriteFp,
            new(7, OpCode.Return)
        };

        var method = new SyntheticMethod { ControlFlowGraph = new ISILControlFlowGraph(instructions) };
        StackAnalyzer.Analyze(method);

        var load = method.ControlFlowGraph!.Instructions.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[0] is Register { Name: "value" });

        Assert.That(load.Operands[1], Is.TypeOf<Register>());
        Assert.That(((Register)load.Operands[1]).Name, Is.EqualTo("stack_-60"));
    }

    [Test]
    public void FrameAliasAtJoinSurvivesOnlyWhenEveryIncomingPathAgrees()
    {
        var fp = new Register(null, "fp");
        var r4 = new Register(null, "r4");
        var value = new Register(null, "value");

        var mergeLoad = new Instruction(8, OpCode.Move, value, new MemoryOperand(fp, addend: -0x58));
        var clobberFp = new Instruction(6, OpCode.Move, fp, r4);

        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-36)),
            new(1, OpCode.Move, fp, new AddressOf(new StackOffset(0x1c))),
            new(2, OpCode.ShiftStack, new Immediate(-0x144)),
            new(3, OpCode.ConditionalJump, clobberFp, new Immediate(1)),
            new(4, OpCode.Nop),
            new(5, OpCode.Jump, mergeLoad),
            clobberFp,
            new(7, OpCode.Jump, mergeLoad),
            mergeLoad,
            new(9, OpCode.Return)
        };

        var method = new SyntheticMethod { ControlFlowGraph = new ISILControlFlowGraph(instructions) };
        StackAnalyzer.Analyze(method);

        var load = method.ControlFlowGraph!.Instructions.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[0] is Register { Name: "value" });

        Assert.That(load.Operands[1], Is.TypeOf<MemoryOperand>());
    }

    [Test]
    public void CallsInvalidateCallerSavedFrameAliasesButPreserveFramePointer()
    {
        var fp = new Register(null, "fp");
        var r0 = new Register(null, "r0");
        var valueFromR0 = new Register(null, "valueFromR0");
        var valueFromFp = new Register(null, "valueFromFp");

        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-36)),
            new(1, OpCode.Move, fp, new AddressOf(new StackOffset(0x1c))),
            new(2, OpCode.ShiftStack, new Immediate(-0x144)),
            new(3, OpCode.Subtract, r0, fp, new Immediate(0x58)),
            new(4, OpCode.CallVoid, new Immediate(0x2000)),
            new(5, OpCode.Move, valueFromR0, new MemoryOperand(r0)),
            new(6, OpCode.Move, valueFromFp, new MemoryOperand(fp, addend: -0x58)),
            new(7, OpCode.Return)
        };

        var method = new SyntheticMethod { ControlFlowGraph = new ISILControlFlowGraph(instructions) };
        StackAnalyzer.Analyze(method);

        var r0Load = method.ControlFlowGraph!.Instructions.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[0] is Register { Name: "valueFromR0" });
        var fpLoad = method.ControlFlowGraph.Instructions.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[0] is Register { Name: "valueFromFp" });

        Assert.That(r0Load.Operands[1], Is.TypeOf<MemoryOperand>());
        Assert.That(fpLoad.Operands[1], Is.TypeOf<Register>());
        Assert.That(((Register)fpLoad.Operands[1]).Name, Is.EqualTo("stack_-60"));
    }


    [Test]
    public void UnbalancedStackLoopWidensToUnknownInsteadOfSpinningUntilVisitLimit()
    {
        var loopShift = new Instruction(1, OpCode.ShiftStack, new Immediate(-4));
        var branch = new Instruction(2, OpCode.ConditionalJump, loopShift, new Immediate(1));
        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-8)),
            loopShift,
            branch,
            new(3, OpCode.Return)
        };

        var method = new SyntheticMethod { ControlFlowGraph = new ISILControlFlowGraph(instructions) };
        StackAnalyzer.Analyze(method);

        Assert.That(method.ControlFlowGraph!.Instructions.Any(i => i.OpCode == OpCode.Return), Is.True);
        Assert.That(method.AnalysisWarnings.Any(w =>
            w.Contains("Stack height diverges", System.StringComparison.Ordinal)
            || w.Contains("stack-relative operands could not be normalized", System.StringComparison.Ordinal)), Is.True);
    }

    [Test]
    public void BalancedStackLoopConvergesAndPreservesNormalAnalysis()
    {
        var loop = new Instruction(1, OpCode.Nop);
        var branch = new Instruction(2, OpCode.ConditionalJump, loop, new Immediate(1));
        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-8)),
            loop,
            branch,
            new(3, OpCode.ShiftStack, new Immediate(8)),
            new(4, OpCode.Return)
        };

        var method = new SyntheticMethod { ControlFlowGraph = new ISILControlFlowGraph(instructions) };
        StackAnalyzer.Analyze(method);

        Assert.That(method.ControlFlowGraph!.Instructions.Any(i => i.OpCode == OpCode.Return), Is.True);
        Assert.That(method.AnalysisWarnings.Any(w =>
            w.Contains("Stack height diverges", System.StringComparison.Ordinal)), Is.False);
    }


    [TestCase(false, 0)]
    [TestCase(true, 8)]
    public void ArmStackPointerCanSeedFrameAliases(bool useAdd, int adjustment)
    {
        var sp = new Register(null, "sp");
        var fp = new Register(null, "fp");
        var value = new Register(null, "value");
        Instruction establishFrame = useAdd
            ? new Instruction(1, OpCode.Add, fp, sp, new Immediate(adjustment))
            : new Instruction(1, OpCode.Move, fp, sp);

        var instructions = new List<Instruction>
        {
            new(0, OpCode.ShiftStack, new Immediate(-36)),
            establishFrame,
            new(2, OpCode.ShiftStack, new Immediate(-0x144)),
            new(3, OpCode.Move, value, new MemoryOperand(fp, addend: -0x58)),
            new(4, OpCode.Return)
        };

        var method = new SyntheticMethod
        {
            ControlFlowGraph = new ISILControlFlowGraph(instructions)
        };

        StackAnalyzer.Analyze(method);

        var frameLoad = method.ControlFlowGraph!.Instructions.Single(i =>
            i.OpCode == OpCode.Move && i.Operands[0] is Register { Name: "value" });

        Assert.That(frameLoad.Operands[1], Is.TypeOf<Register>(),
            "an SP-derived frame access should be normalized into a stack local");
        Assert.That(((Register)frameLoad.Operands[1]).Name, Does.StartWith("stack_"));
    }

    [Test]
    public void FramePointerBasedStackRestoreBalancesTheNativeEpilogue()
    {
        var fp = new Register(null, "fp");
        var sp = new Register(null, "sp");
        var instructions = new List<Instruction>
        {
            // push {r4-r8, sb, sl, fp, lr}
            new(0, OpCode.ShiftStack, new Immediate(-36)),

            // fp = entry SP - 8.
            new(1, OpCode.Move, fp, new AddressOf(new StackOffset(0x1c))),

            // sub sp, sp, #0xc
            new(2, OpCode.ShiftStack, new Immediate(-0x0c)),

            // sub sp, fp, #0x1c restores SP to entry SP - 36.
            new(3, OpCode.Subtract, sp, fp, new Immediate(0x1c)),

            // pop {r4-r8, sb, sl, fp, pc}
            new(4, OpCode.ShiftStack, new Immediate(36)),
            new(5, OpCode.Return)
        };

        var method = new SyntheticMethod
        {
            ControlFlowGraph = new ISILControlFlowGraph(instructions)
        };

        StackAnalyzer.Analyze(method);

        Assert.That(method.AnalysisWarnings.Any(w =>
            w.Contains("Method ends with non empty stack", System.StringComparison.Ordinal)), Is.False);
    }
}
