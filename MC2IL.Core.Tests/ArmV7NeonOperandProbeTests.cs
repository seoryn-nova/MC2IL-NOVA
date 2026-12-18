using System;
using System.IO;
using System.Linq;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class ArmV7NeonOperandProbeTests
{
    private sealed class ProbeMethod : MethodAnalysisContext
    {
        public ProbeMethod() : base(null!) { }

        public override ulong UnderlyingPointer => 0x1000;
    }

    [Test]
    public void DumpTakeDamageNeonOperands()
    {
        var path = Environment.GetEnvironmentVariable("MC2IL_ARMV7_PROBE_BINARY");
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            Assert.Ignore("Set MC2IL_ARMV7_PROBE_BINARY to a local libil2cpp.so path to run this diagnostic probe.");

        var data = File.ReadAllBytes(path!);

        Probe(data, 0x00845E6C, "VMOV_I32_Q8");
        Probe(data, 0x00845E80, "VST1_64_D16_D17");
    }

    private static void Probe(byte[] data, int fileOffset, string label)
    {
        TestContext.Progress.WriteLine("");
        TestContext.Progress.WriteLine("========== " + label + " ==========");

        if (fileOffset < 0 || fileOffset > data.Length - 4)
            Assert.Fail($"Probe file offset 0x{fileOffset:X8} is outside the binary (length 0x{data.Length:X}).");

        var bytes = new byte[4];
        Array.Copy(data, fileOffset, bytes, 0, bytes.Length);

        TestContext.Progress.WriteLine("FILE_OFFSET=0x" + fileOffset.ToString("X8"));
        TestContext.Progress.WriteLine("BYTES=" + Convert.ToHexString(bytes));

        using var disassembler = CapstoneDisassembler.CreateArmDisassembler(ArmDisassembleMode.Arm);
        disassembler.EnableInstructionDetails = true;
        var decoded = disassembler.Iterate(bytes, fileOffset).ToList();

        Assert.That(decoded, Has.Count.EqualTo(1), $"Expected exactly one instruction at file offset 0x{fileOffset:X8}.");
        var instruction = decoded[0];
        var details = instruction.Details;

        TestContext.Progress.WriteLine($"INSTRUCTION={instruction.Mnemonic} {instruction.Operand}");
        TestContext.Progress.WriteLine($"ID={instruction.Id}");
        TestContext.Progress.WriteLine($"VECTOR_SIZE={details.VectorSize}");
        TestContext.Progress.WriteLine($"VECTOR_DATA_TYPE={details.VectorDataType}");
        TestContext.Progress.WriteLine($"WRITE_BACK={details.WriteBack}");
        TestContext.Progress.WriteLine($"CONDITION={details.ConditionCode}");

        for (var i = 0; i < details.Operands.Length; i++)
        {
            var operand = details.Operands[i];
            TestContext.Progress.WriteLine($"OPERAND[{i}] TYPE={operand.Type} ACCESS={operand.AccessType}");
            TestContext.Progress.WriteLine($"  VECTOR_INDEX={operand.VectorIndex} NEON_LANE={operand.NeonLane}");

            if (operand.Type == ArmOperandType.Register)
                TestContext.Progress.WriteLine($"  REGISTER={operand.Register.Name}");
            else if (operand.Type == ArmOperandType.Memory)
            {
                var memory = operand.Memory;
                TestContext.Progress.WriteLine($"  BASE={memory.Base?.Name}");
                TestContext.Progress.WriteLine($"  INDEX={memory.Index?.Name}");
                TestContext.Progress.WriteLine($"  DISPLACEMENT={memory.Displacement}");
                TestContext.Progress.WriteLine($"  SCALE={memory.Scale}");
                TestContext.Progress.WriteLine($"  LEFT_SHIFT={memory.LeftShit}");
            }
            else if (operand.Type is ArmOperandType.Immediate or ArmOperandType.CImmediate or ArmOperandType.PImmediate)
                TestContext.Progress.WriteLine($"  IMMEDIATE={operand.Immediate}");
            else if (operand.Type == ArmOperandType.FloatingPoint)
                TestContext.Progress.WriteLine($"  FLOAT={operand.FloatingPoint}");
        }

        var lifted = new ArmV7InstructionSet.Lifter(new ProbeMethod
        {
            RawBytes = new MC2IL.Core.BinarySlice(bytes)
        }, decoded).Lift();

        TestContext.Progress.WriteLine("LIFTED_ISIL");
        foreach (var item in lifted)
            TestContext.Progress.WriteLine(item.ToString());

        if (label == "VMOV_I32_Q8")
        {
            Assert.That(instruction.Id, Is.EqualTo(ArmInstructionId.ARM_INS_VMOV));
            Assert.That(details.VectorDataType.ToString(), Is.EqualTo("ARM_VECTORDATA_I32"));
            Assert.That(details.Operands, Has.Length.EqualTo(2));
            Assert.That(details.Operands[0].Register.Name, Is.EqualTo("q8"));
            Assert.That(details.Operands[1].Immediate, Is.Zero);

            Assert.That(lifted.Select(item => item.OpCode),
                Is.EqualTo(new[] { OpCode.Move, OpCode.Move }));
            Assert.That(lifted.Select(item => ((Register)item.Operands[0]).Name),
                Is.EqualTo(new[] { "d16", "d17" }));
            Assert.That(lifted.All(item => item.OperandWidth == 64), Is.True);
            Assert.That(lifted.All(item => item.Operands[1] is Immediate { Value: 0 }), Is.True);
        }
        else if (label == "VST1_64_D16_D17")
        {
            Assert.That(instruction.Id, Is.EqualTo(ArmInstructionId.ARM_INS_VST1));
            Assert.That(details.VectorSize, Is.EqualTo(64));
            Assert.That(details.WriteBack, Is.True);
            Assert.That(details.Operands, Has.Length.EqualTo(3));
            Assert.That(details.Operands[0].Register.Name, Is.EqualTo("d16"));
            Assert.That(details.Operands[1].Register.Name, Is.EqualTo("d17"));
            Assert.That(details.Operands[2].Type, Is.EqualTo(ArmOperandType.Memory));
            Assert.That(details.Operands[2].Memory.Base?.Name, Is.EqualTo("r0"));
            Assert.That(details.Operands[2].Memory.Index, Is.Null);
            Assert.That(details.Operands[2].Memory.Displacement, Is.Zero);

            Assert.That(lifted.Select(item => item.OpCode),
                Is.EqualTo(new[] { OpCode.Move, OpCode.Move, OpCode.Add }));
            var firstStore = (MemoryOperand)lifted[0].Operands[0];
            var secondStore = (MemoryOperand)lifted[1].Operands[0];
            Assert.That(firstStore.Addend, Is.Zero);
            Assert.That(secondStore.Addend, Is.EqualTo(8));
            Assert.That(lifted[0].MemoryAccessSize, Is.EqualTo(8));
            Assert.That(lifted[1].MemoryAccessSize, Is.EqualTo(8));
            Assert.That(((Register)lifted[2].Operands[0]).Name, Is.EqualTo("r0"));
            Assert.That(((Immediate)lifted[2].Operands[2]).Value, Is.EqualTo(16));
        }
        else
        {
            Assert.Fail($"Unexpected NEON probe label: {label}");
        }
    }
}
