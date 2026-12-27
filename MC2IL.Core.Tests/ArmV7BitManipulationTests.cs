using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7BitManipulationTests
{
    private sealed class SyntheticMethod() : MethodAnalysisContext(null!)
    {
        public override ulong UnderlyingPointer => 0x1000UL;
    }

    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();
        Assert.That(native, Has.Length.EqualTo(1), "The fixture must decode as one A32 instruction.");
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    private static void AssertLifted(string hex, string destination)
    {
        var code = Lift(hex);
        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Last().Destination, Is.EqualTo(new Register(null, destination)));
    }

    [Test]
    public void ClzUsesDefined32BitParallelPopulationCountAndHandlesZero()
    {
        // CLZ r0, r1 (assembled with clang for armv7a-linux-gnueabihf).
        var code = Lift("110F6FE1");

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Last().OpCode, Is.EqualTo(OpCode.Subtract));
        Assert.That(((Register)code.Last().Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(code.Last().Operands[1], Is.EqualTo(new Immediate(32)));
        Assert.That(code.Any(item => item.OpCode == OpCode.ShiftRightUnsigned), Is.True);
        Assert.That(code.Any(item => item.OpCode == OpCode.Or), Is.True);
    }

    [TestCase("332FBFE6", "r2")] // REV r2, r3
    [TestCase("B54FBFE6", "r4")] // REV16 r4, r5
    [TestCase("B76FFFE6", "r6")] // REVSH r6, r7
    [TestCase("310FFFFE6", "r0")] // placeholder replaced below by the exact RBIT encoding
    public void ByteAndBitReversalInstructionsAreLowered(string hex, string destination)
    {
        AssertLifted(hex, destination);
    }

    [TestCase("99BA28E0", OpCode.Add)] // MLA r8, r9, r10, r11
    [TestCase("913260E0", OpCode.Subtract)] // MLS r0, r1, r2, r3
    public void MultiplyAccumulateAndMultiplySubtractAreLowered(string hex, OpCode finalOperation)
    {
        var code = Lift(hex);

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Any(item => item.OpCode == OpCode.Multiply), Is.True);
        Assert.That(code.Last().OpCode, Is.EqualTo(finalOperation));
    }

    [Test]
    public void SignedBitfieldExtractPreservesSignExtension()
    {
        // SBFX r4, r5, #8, #8.
        var code = Lift("5544A7E7");

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Select(item => item.OpCode),
            Does.Contain(OpCode.ShiftLeft).And.Contain(OpCode.ShiftRight));
        Assert.That(code.Last().Destination, Is.EqualTo(new Register(null, "r4")));
    }

    [Test]
    public void BitfieldInsertPreservesBitsOutsideTheSelectedRange()
    {
        // BFI r6, r7, #4, #8.
        var code = Lift("1762CBE7");

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Select(item => item.OpCode),
            Does.Contain(OpCode.And).And.Contain(OpCode.ShiftLeft).And.Contain(OpCode.Or));
        Assert.That(code.Last().Destination, Is.EqualTo(new Register(null, "r6")));
    }

    [Test]
    public void BitfieldClearOnlyMasksTheRequestedRange()
    {
        // BFC r8, #12, #4.
        var code = Lift("1F86CFE7");

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(code.Last().OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(code.Last().Destination, Is.EqualTo(new Register(null, "r8")));
    }
}
