using System;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7MultiplyAccumulateTests
{
    private sealed class SyntheticMethod : MethodAnalysisContext
    {
        public SyntheticMethod() : base(null!) { }
        public override ulong UnderlyingPointer => 0x1000;
    }

    private static Instruction[] Lift(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var method = new SyntheticMethod
        {
            RawBytes = new MC2IL.Core.BinarySlice(bytes)
        };

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var native = disassembler.Iterate(bytes, 0x1000).ToList();

        Assert.That(native, Has.Count.EqualTo(1));
        Assert.That(native[0].Id, Is.Not.EqualTo(ArmInstructionId.Invalid));
        return new ArmV7InstructionSet.Lifter(method, native).Lift().ToArray();
    }

    [Test]
    public void MlaAddsTheFourthOperandToTheLow32BitProduct()
    {
        // Exact assembled ARMv7 bytes: mla r0, r0, r2, r1.
        var code = Lift("901220E0");

        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Multiply, OpCode.Add }));
        Assert.That(code[0].OperandWidth, Is.EqualTo(32));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[0].Operands[2]).Name, Is.EqualTo("r2"));
        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(code[1].Operands[1], Is.EqualTo(code[0].Operands[0]));
        Assert.That(((Register)code[1].Operands[2]).Name, Is.EqualTo("r1"));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void MlsSubtractsTheLow32BitProductFromTheFourthOperand()
    {
        // Exact assembled ARMv7 bytes: mls r0, r1, r2, r0.
        var code = Lift("910260E0");

        Assert.That(code.Select(i => i.OpCode), Is.EqualTo(new[] { OpCode.Multiply, OpCode.Subtract }));
        Assert.That(code[0].OperandWidth, Is.EqualTo(32));
        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo("r1"));
        Assert.That(((Register)code[0].Operands[2]).Name, Is.EqualTo("r2"));
        Assert.That(((Register)code[1].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[1].Operands[2]).Name, Is.EqualTo("armMultiplyAccumulateProduct0"));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }

    [Test]
    public void UmullProducesBothHalvesOfTheUnsigned64BitProduct()
    {
        // Exact assembled ARMv7 bytes: umull r0, r1, r0, r1.
        // Both destinations alias the inputs, so source values must be extended first.
        var code = Lift("900181E0");

        Assert.That(
            code.Select(i => i.OpCode),
            Is.EqualTo(new[]
            {
                OpCode.Convert,
                OpCode.Convert,
                OpCode.Multiply,
                OpCode.Convert,
                OpCode.ShiftRightUnsigned,
                OpCode.Convert
            }));

        Assert.That(code[0].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.I64ExtendI32Unsigned)));
        Assert.That(code[1].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.I64ExtendI32Unsigned)));

        Assert.That(((Register)code[0].Operands[1]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[1].Operands[1]).Name, Is.EqualTo("r1"));

        Assert.That(code[2].OperandWidth, Is.EqualTo(64));
        Assert.That(((Register)code[2].Operands[1]).Name, Is.EqualTo("armUnsignedExtend64_0"));
        Assert.That(((Register)code[2].Operands[2]).Name, Is.EqualTo("armUnsignedExtend64_1"));

        Assert.That(code[3].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.U32WrapU64)));
        Assert.That(((Register)code[3].Operands[0]).Name, Is.EqualTo("r0"));
        Assert.That(((Register)code[3].Operands[1]).Name, Is.EqualTo("armUnsignedMultiplyLongProduct2"));

        Assert.That(code[4].OperandWidth, Is.EqualTo(64));
        Assert.That(((Register)code[4].Operands[1]).Name, Is.EqualTo("armUnsignedMultiplyLongProduct2"));
        Assert.That(code[4].Operands[2], Is.EqualTo(new Immediate(32)));

        Assert.That(code[5].Operands[2], Is.EqualTo(new NumericConversion(NumericConversionKind.U32WrapU64)));
        Assert.That(((Register)code[5].Operands[0]).Name, Is.EqualTo("r1"));
        Assert.That(((Register)code[5].Operands[1]).Name, Is.EqualTo("armUnsignedMultiplyLongHigh4"));
        Assert.That(code.Any(i => i.OpCode == OpCode.NotImplemented), Is.False);
    }
}
