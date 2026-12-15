using System;
using System.IO;
using Gee.External.Capstone;
using Gee.External.Capstone.Arm;

namespace MC2IL.Core.Tests;

public class ArmV7NeonOperandProbeTests
{
    [Test]
    public void DumpTakeDamageNeonOperands()
    {
        var path = Environment.GetEnvironmentVariable("MC2IL_ARMV7_PROBE_BINARY");
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            Assert.Ignore("Set MC2IL_ARMV7_PROBE_BINARY to a local libil2cpp.so path to run this diagnostic probe.");

        var data = File.ReadAllBytes(path!);

        Dump(data, 0x00845E6C, "VMOV_I32_Q8");
        Dump(data, 0x00845E80, "VST1_64_D16_D17");
    }

    private static void Dump(byte[] data, int address, string label)
    {
        TestContext.Progress.WriteLine("");
        TestContext.Progress.WriteLine("========== " + label + " ==========");

        var bytes = new byte[4];
        Array.Copy(data, address, bytes, 0, 4);

        TestContext.Progress.WriteLine(
            "ADDRESS=0x" + address.ToString("X8"));
        TestContext.Progress.WriteLine(
            "BYTES=" + Convert.ToHexString(bytes));

        using var disassembler =
            CapstoneDisassembler.CreateArmDisassembler(
                ArmDisassembleMode.Arm);

        disassembler.EnableInstructionDetails = true;

        foreach (var ins in disassembler.Iterate(bytes, address))
        {
            TestContext.Progress.WriteLine(
                $"INSTRUCTION={ins.Mnemonic} {ins.Operand}");
            TestContext.Progress.WriteLine(
                $"ID={ins.Id}");

            var details = ins.Details;

            TestContext.Progress.WriteLine(
                $"VECTOR_SIZE={details.VectorSize}");
            TestContext.Progress.WriteLine(
                $"VECTOR_DATA_TYPE={details.VectorDataType}");
            TestContext.Progress.WriteLine(
                $"WRITE_BACK={details.WriteBack}");
            TestContext.Progress.WriteLine(
                $"CONDITION={details.ConditionCode}");

            for (var i = 0; i < details.Operands.Length; i++)
            {
                var op = details.Operands[i];

                TestContext.Progress.WriteLine(
                    $"OPERAND[{i}] TYPE={op.Type} ACCESS={op.AccessType}");

                TestContext.Progress.WriteLine(
                    $"  VECTOR_INDEX={op.VectorIndex} NEON_LANE={op.NeonLane}");

                if (op.Type == ArmOperandType.Register)
                {
                    TestContext.Progress.WriteLine(
                        $"  REGISTER={op.Register.Name}");
                }
                else if (op.Type == ArmOperandType.Memory)
                {
                    var mem = op.Memory;

                    TestContext.Progress.WriteLine(
                        $"  BASE={mem.Base?.Name}");
                    TestContext.Progress.WriteLine(
                        $"  INDEX={mem.Index?.Name}");
                    TestContext.Progress.WriteLine(
                        $"  DISPLACEMENT={mem.Displacement}");
                    TestContext.Progress.WriteLine(
                        $"  SCALE={mem.Scale}");
                    TestContext.Progress.WriteLine(
                        $"  LEFT_SHIFT={mem.LeftShit}");
                }
                else if (op.Type is ArmOperandType.Immediate
                    or ArmOperandType.CImmediate
                    or ArmOperandType.PImmediate)
                {
                    TestContext.Progress.WriteLine(
                        $"  IMMEDIATE={op.Immediate}");
                }
                else if (op.Type == ArmOperandType.FloatingPoint)
                {
                    TestContext.Progress.WriteLine(
                        $"  FLOAT={op.FloatingPoint}");
                }
            }
        }
    }
}
