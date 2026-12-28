using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7SmmulTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    [TestCase("17F050E7", "r0", "r7", "r0")]
    [TestCase("15F050E7", "r0", "r5", "r0")]
    [TestCase("1AF850E7", "r0", "sl", "r8")]
    [TestCase("10F257E7", "r7", "r0", "r2")]
    [TestCase("15F256E7", "r6", "r5", "r2")]
    public void SmmulLiftsSignedHighWordProductFromRealGameBytes(
        string hex, string destination, string left, string right)
    {
        // All five encodings were recorded in the Free Fire 1.62.2
        // Assembly-CSharp shard-1 recovery audit.
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod
        {
            RawBytes = new MC2IL.Core.BinarySlice(bytes)
        };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.EqualTo(ArmInstructionId.ARM_INS_SMMUL));

        var code = new ArmV7InstructionSet.Lifter(method, native).Lift();
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);

        var conversions = code.Where(i => i.OpCode == OpCode.Convert).ToArray();
        Assert.That(conversions, Has.Length.EqualTo(3));
        Assert.That(((Register)conversions[0].Operands[0]).Name, Does.StartWith("armSmmulLeft64"));
        Assert.That(((Register)conversions[0].Operands[1]).Name, Is.EqualTo(left));
        Assert.That(conversions[0].Operands[2],
            Is.EqualTo(new NumericConversion(NumericConversionKind.I64ExtendI32Signed)));

        Assert.That(((Register)conversions[1].Operands[0]).Name, Does.StartWith("armSmmulRight64"));
        Assert.That(((Register)conversions[1].Operands[1]).Name, Is.EqualTo(right));
        Assert.That(conversions[1].Operands[2],
            Is.EqualTo(new NumericConversion(NumericConversionKind.I64ExtendI32Signed)));

        Assert.That(conversions[2].Operands[0], Is.EqualTo(new Register(null, destination)));
        Assert.That(((Register)conversions[2].Operands[1]).Name, Does.StartWith("armSmmulHigh64"));
        Assert.That(conversions[2].Operands[2],
            Is.EqualTo(new NumericConversion(NumericConversionKind.I32WrapI64)));

        var multiply = code.Single(i => i.OpCode == OpCode.Multiply);
        Assert.That(multiply.OperandWidth, Is.EqualTo(64));
        Assert.That(((Register)multiply.Operands[0]).Name, Does.StartWith("armSmmulProduct64"));
        Assert.That(((Register)multiply.Operands[1]).Name, Does.StartWith("armSmmulLeft64"));
        Assert.That(((Register)multiply.Operands[2]).Name, Does.StartWith("armSmmulRight64"));

        var shift = code.Single(i => i.OpCode == OpCode.ShiftRight);
        Assert.That(shift.OperandWidth, Is.EqualTo(64));
        Assert.That(((Register)shift.Operands[0]).Name, Does.StartWith("armSmmulHigh64"));
        Assert.That(((Register)shift.Operands[1]).Name, Does.StartWith("armSmmulProduct64"));
        Assert.That(shift.Operands[2], Is.EqualTo(new Immediate(32)));
    }
}
