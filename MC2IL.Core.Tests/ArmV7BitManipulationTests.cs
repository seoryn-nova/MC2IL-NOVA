using System;
using System.Collections.Generic;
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

    private sealed class SyntheticThumbMethod() : MethodAnalysisContext(null!)
    {
        public override ulong UnderlyingPointer => 0x1001UL;
    }


    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();
        Assert.That(native, Has.Count.EqualTo(1), "The fixture must decode as one A32 instruction.");
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    private static Instruction[] LiftThumb(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticThumbMethod { RawBytes = new MC2IL.Core.BinarySlice(bytes) };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Thumb);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();
        Assert.That(native.Count, Is.GreaterThan(1), "Each Thumb fixture includes a BX LR return.");
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    // Execute the integer-only ISIL subset emitted by these ARMv7 lowerings.
    // This checks the actual transformations rather than only checking opcode names.
    private static string CanonicalRegisterName(string name) => name switch
    {
        "sb" => "r9",
        "sl" => "r10",
        "fp" => "r11",
        "ip" => "r12",
        "sp" => "r13",
        "lr" => "r14",
        "pc" => "r15",
        _ => name
    };

    private static uint ExecuteTo(Instruction[] code, string destination, params (string Name, uint Value)[] initial)
    {
        var registers = initial.ToDictionary(item => CanonicalRegisterName(item.Name), item => item.Value, StringComparer.Ordinal);

        uint Read(IOperand operand) => operand switch
        {
            Immediate immediate => unchecked((uint)immediate.Value),
            Register register when registers.TryGetValue(CanonicalRegisterName(register.Name), out var value) => value,
            Register register => throw new InvalidOperationException("Uninitialized register: " + register.Name),
            _ => throw new InvalidOperationException("Unsupported test operand: " + operand)
        };

        foreach (var instruction in code)
        {
            if (instruction.Destination is not Register target)
                continue;

            var operands = instruction.Operands;
            var left = operands.Count > 1 ? Read(operands[1]) : 0u;
            var right = operands.Count > 2 ? Read(operands[2]) : 0u;
            var shift = (int)(right & 31);
            var value = instruction.OpCode switch
            {
                OpCode.Move => Read(operands[1]),
                OpCode.Add => unchecked(left + right),
                OpCode.Subtract => unchecked(left - right),
                OpCode.Multiply => unchecked(left * right),
                OpCode.And => left & right,
                OpCode.Or => left | right,
                OpCode.Xor => left ^ right,
                OpCode.ShiftLeft => unchecked(left << shift),
                OpCode.ShiftRightUnsigned => left >> shift,
                OpCode.ShiftRight => unchecked((uint)(unchecked((int)left) >> shift)),
                _ => throw new InvalidOperationException("Unexpected ISIL opcode: " + instruction.OpCode)
            };
            registers[CanonicalRegisterName(target.Name)] = value;
        }

        var canonicalDestination = CanonicalRegisterName(destination);
        Assert.That(registers.ContainsKey(canonicalDestination), Is.True);
        return registers[canonicalDestination];
    }

    [TestCase(0x00000000u, 32u)]
    [TestCase(0x00000001u, 31u)]
    [TestCase(0x00000002u, 30u)]
    [TestCase(0x00008000u, 16u)]
    [TestCase(0x7FFFFFFFu, 1u)]
    [TestCase(0x80000000u, 0u)]
    [TestCase(0xFFFFFFFFu, 0u)]
    public void ClzMatchesTheArm32ResultIncludingZero(uint input, uint expected)
    {
        // CLZ r0, r1.
        var code = Lift("110F6FE1");

        Assert.That(code.Any(item => item.OpCode == OpCode.NotImplemented), Is.False);
        Assert.That(ExecuteTo(code, "r0", ("r1", input)), Is.EqualTo(expected));
    }

    [Test]
    public void RevReversesAllFourBytes()
    {
        // REV r2, r3.
        var code = Lift("332FBFE6");
        Assert.That(ExecuteTo(code, "r2", ("r3", 0x11223344u)), Is.EqualTo(0x44332211u));
    }

    [Test]
    public void Rev16ReversesBytesWithinEachHalfword()
    {
        // REV16 r4, r5.
        var code = Lift("B54FBFE6");
        Assert.That(ExecuteTo(code, "r4", ("r5", 0x11223344u)), Is.EqualTo(0x22114433u));
    }

    [TestCase(0x000080FFu, 0xFFFFFF80u)]
    [TestCase(0x00001234u, 0x00003412u)]
    public void RevshReversesLowHalfwordAndSignExtends(uint input, uint expected)
    {
        // REVSH r6, r7.
        var code = Lift("B76FFFE6");
        Assert.That(ExecuteTo(code, "r6", ("r7", input)), Is.EqualTo(expected));
    }

    [Test]
    public void RbitReversesAllThirtyTwoBitPositions()
    {
        // RBIT r0, r1.
        var code = Lift("310FFFE6");
        Assert.That(ExecuteTo(code, "r0", ("r1", 0x00000001u)), Is.EqualTo(0x80000000u));
        Assert.That(ExecuteTo(code, "r0", ("r1", 0x80000000u)), Is.EqualTo(0x00000001u));
    }

    [Test]
    public void SignedBitfieldExtractSignExtendsSelectedField()
    {
        // SBFX r4, r5, #8, #8.
        var code = Lift("5544A7E7");
        Assert.That(ExecuteTo(code, "r4", ("r5", 0x00008000u)), Is.EqualTo(0xFFFFFF80u));
        Assert.That(ExecuteTo(code, "r4", ("r5", 0x00007F00u)), Is.EqualTo(0x0000007Fu));
    }

    [Test]
    public void BitfieldInsertPreservesAllBitsOutsideTheSelectedRange()
    {
        // BFI r6, r7, #4, #8.
        var code = Lift("1762CBE7");
        var initial = 0xAAAAAAAAu;
        var inserted = 0x000000FFu;
        var expected = (initial & ~0x00000FF0u) | 0x00000FF0u;
        Assert.That(ExecuteTo(code, "r6", ("r6", initial), ("r7", inserted)), Is.EqualTo(expected));
    }

    [Test]
    public void BitfieldClearOnlyClearsTheRequestedRange()
    {
        // BFC r8, #12, #4.
        var code = Lift("1F86CFE7");
        Assert.That(ExecuteTo(code, "r8", ("r8", 0xFFFFFFFFu)), Is.EqualTo(0xFFFF0FFFu));
    }

    [Test]
    public void Thumb2ClzMatchesTheArm32Result()
    {
        // CLZ r0, r1; BX LR, assembled in Thumb-2 state.
        var code = LiftThumb("B1FA81F07047");
        Assert.That(ExecuteTo(code, "r0", ("r1", 1u)), Is.EqualTo(31u));
        Assert.That(ExecuteTo(code, "r0", ("r1", 0u)), Is.EqualTo(32u));
    }

    [Test]
    public void ThumbRevReversesAllFourBytes()
    {
        // REV r2, r3; BX LR.
        var code = LiftThumb("1ABA7047");
        Assert.That(ExecuteTo(code, "r2", ("r3", 0x11223344u)), Is.EqualTo(0x44332211u));
    }

    [Test]
    public void ThumbRev16ReversesBytesWithinEachHalfword()
    {
        // REV16 r4, r5; BX LR.
        var code = LiftThumb("6CBA7047");
        Assert.That(ExecuteTo(code, "r4", ("r5", 0x11223344u)), Is.EqualTo(0x22114433u));
    }

    [Test]
    public void ThumbRevshSignExtendsAfterReversingTheLowHalfword()
    {
        // REVSH r6, r7; BX LR.
        var code = LiftThumb("FEBA7047");
        Assert.That(ExecuteTo(code, "r6", ("r7", 0x000080FFu)), Is.EqualTo(0xFFFFFF80u));
    }

    [Test]
    public void ThumbRbitReversesAllThirtyTwoBitPositions()
    {
        // RBIT r0, r1; BX LR.
        var code = LiftThumb("91FAA1F07047");
        Assert.That(ExecuteTo(code, "r0", ("r1", 1u)), Is.EqualTo(0x80000000u));
    }

    [Test]
    public void ThumbSbfxSignExtendsTheSelectedField()
    {
        // SBFX r4, r5, #8, #8; BX LR.
        var code = LiftThumb("45F307247047");
        Assert.That(ExecuteTo(code, "r4", ("r5", 0x00008000u)), Is.EqualTo(0xFFFFFF80u));
    }

    [Test]
    public void ThumbBfiPreservesBitsOutsideTheInsertedField()
    {
        // BFI r6, r7, #4, #8; BX LR.
        var code = LiftThumb("67F30B167047");
        var initial = 0xAAAAAAAAu;
        var expected = (initial & ~0x00000FF0u) | 0x00000FF0u;
        Assert.That(ExecuteTo(code, "r6", ("r6", initial), ("r7", 0xFFu)), Is.EqualTo(expected));
    }

    [Test]
    public void ThumbBfcClearsOnlyTheRequestedField()
    {
        // BFC r8, #12, #4; BX LR.
        var code = LiftThumb("6FF30F387047");
        Assert.That(ExecuteTo(code, "r8", ("r8", 0xFFFFFFFFu)), Is.EqualTo(0xFFFF0FFFu));
    }

    [Test]
    public void MlaUsesTheThreeSourceOperandsInArchitecturalOrder()
    {
        // MLA r8, r9, r10, r11: r8 = (r9 * r10) + r11.
        var code = Lift("99BA28E0");
        Assert.That(ExecuteTo(code, "r8", ("r9", 7u), ("r10", 6u), ("r11", 5u)), Is.EqualTo(47u));
    }

    [Test]
    public void MlsSubtractsTheProductFromTheAccumulator()
    {
        // MLS r0, r1, r2, r3: r0 = r3 - (r1 * r2).
        var code = Lift("913260E0");
        Assert.That(ExecuteTo(code, "r0", ("r1", 7u), ("r2", 6u), ("r3", 50u)), Is.EqualTo(8u));
    }
}
