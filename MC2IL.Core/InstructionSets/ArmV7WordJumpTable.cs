using System;
using System.Collections.Generic;
using Gee.External.Capstone.Arm;
using LibMC2IL;
using LibMC2IL.Elf;

namespace MC2IL.Core.InstructionSets;

/// <summary>
/// Recovers the ARM-state word-offset switch dispatch emitted by Unity/IL2CPP.
/// The recognizer is intentionally strict: it requires the complete bounds-checked
/// CMP/BHI/ADD-PC/LSL/LDR/ADD-PC sequence and reads entries only from a read-only
/// ELF load segment. Every computed destination must be a decoded instruction
/// boundary in the same method.
/// </summary>
internal sealed record ArmV7WordJumpTable(
    ulong SetupAddress,
    ulong ScaleAddress,
    ulong LoadAddress,
    ulong DispatchAddress,
    ulong[] TableWordAddresses,
    string IndexRegister,
    string SelectorRegister,
    ulong[] Targets)
{
    internal static IReadOnlyList<ArmV7WordJumpTable> Find(
        IReadOnlyList<ArmInstruction> instructions,
        Il2CppBinary binary,
        bool thumb,
        ulong methodAddress)
    {
        var trace = methodAddress == 0x01F64B20;
        if (trace)
        {
            Console.WriteLine($"ARMV7_WORD_JUMPTABLE_TRACE method=0x{methodAddress:X} binary={binary.GetType().FullName} thumb={thumb} decoded={instructions.Count}");
            foreach (var instruction in instructions)
            {
                var address = unchecked((ulong)instruction.Address);
                if (address < 0x01F64B74 || address > 0x01F64B88)
                    continue;
                var operands = instruction.Details.Operands;
                var details = new string[operands.Length];
                for (var operandIndex = 0; operandIndex < operands.Length; operandIndex++)
                    details[operandIndex] = DescribeOperand(operands[operandIndex]);
                var operandText = string.Join("; ", details);
                Console.WriteLine($"ARMV7_WORD_JUMPTABLE_INSN address=0x{address:X} id={instruction.Id} mnemonic={instruction.Mnemonic} condition={instruction.Details.ConditionCode} operands=[{operandText}]");
            }
        }

        if (thumb)
        {
            if (trace) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT thumb-mode");
            return Array.Empty<ArmV7WordJumpTable>();
        }
        if (binary is not ElfFile elf)
        {
            if (trace) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT binary-is-not-ElfFile");
            return Array.Empty<ArmV7WordJumpTable>();
        }
        if (instructions.Count < 6)
        {
            if (trace) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT insufficient-decoded-instructions");
            return Array.Empty<ArmV7WordJumpTable>();
        }

        var byAddress = new Dictionary<ulong, ArmInstruction>(instructions.Count);
        foreach (var instruction in instructions)
            byAddress[unchecked((ulong)instruction.Address)] = instruction;

        var tables = new List<ArmV7WordJumpTable>();
        for (var i = 0; i + 5 < instructions.Count; i++)
        {
            var compare = instructions[i];
            var guard = instructions[i + 1];
            var setup = instructions[i + 2];
            var scale = instructions[i + 3];
            var load = instructions[i + 4];
            var dispatch = instructions[i + 5];

            var candidate = trace && compare.Address == 0x01F64B74;
            if (candidate)
                Console.WriteLine($"ARMV7_WORD_JUMPTABLE_CANDIDATE contiguous={AreContiguous(compare, guard, setup, scale, load, dispatch)} ids={compare.Id},{guard.Id},{setup.Id},{scale.Id},{load.Id},{dispatch.Id}");

            if (!AreContiguous(compare, guard, setup, scale, load, dispatch))
            {
                if (candidate) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT non-contiguous-sequence");
                continue;
            }
            if (compare.Id != ArmInstructionId.ARM_INS_CMP)
            {
                if (candidate) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT compare-id");
                continue;
            }
            if (compare.Details.Operands is not [{ Type: ArmOperandType.Register } compareIndex,
                { Type: ArmOperandType.Immediate } caseCount])
            {
                if (candidate) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT compare-operands");
                continue;
            }
            if (caseCount.Immediate is < 1 or > 63)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT case-count value={caseCount.Immediate}");
                continue;
            }
            if (guard.Id != ArmInstructionId.ARM_INS_B
                || guard.Details.ConditionCode != ArmConditionCode.ARM_CC_HI)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT guard id={guard.Id} condition={guard.Details.ConditionCode}");
                continue;
            }
            if (guard.Details.Operands is not [{ Type: ArmOperandType.Immediate } fallbackOperand])
            {
                if (candidate) Console.WriteLine("ARMV7_WORD_JUMPTABLE_REJECT fallback-operands");
                continue;
            }
            if (setup.Id != ArmInstructionId.ARM_INS_ADD
                || setup.Details.Operands is not [{ Type: ArmOperandType.Register } baseDestination,
                    { Type: ArmOperandType.Register, Register.Name: "pc" },
                    { Type: ArmOperandType.Immediate } tableDisplacement]
                || tableDisplacement.Immediate is < 0 or > 4095)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT setup id={setup.Id} operands={DescribeOperands(setup.Details.Operands)}");
                continue;
            }
            if (scale.Id != ArmInstructionId.ARM_INS_LSL
                || scale.Details.Operands is not [{ Type: ArmOperandType.Register } scaledDestination,
                    { Type: ArmOperandType.Register, ShiftOperation: ArmShiftOperation.ARM_SFT_LSL, ShiftValue: 2 } scaledSource])
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT scale id={scale.Id} operands={DescribeOperands(scale.Details.Operands)}");
                continue;
            }
            if (load.Id != ArmInstructionId.ARM_INS_LDR
                || load.Details.Operands is not [{ Type: ArmOperandType.Register } loadedOffset,
                    { Type: ArmOperandType.Memory } memoryOperand])
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT load id={load.Id} operands={DescribeOperands(load.Details.Operands)}");
                continue;
            }
            if (dispatch.Id != ArmInstructionId.ARM_INS_ADD
                || dispatch.Details.Operands is not [{ Type: ArmOperandType.Register, Register.Name: "pc" },
                    { Type: ArmOperandType.Register } dispatchOffset,
                    { Type: ArmOperandType.Register } dispatchBase])
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT dispatch id={dispatch.Id} operands={DescribeOperands(dispatch.Details.Operands)}");
                continue;
            }

            var indexName = compareIndex.Register.Name;
            var baseName = baseDestination.Register.Name;
            if (string.IsNullOrWhiteSpace(indexName) || string.IsNullOrWhiteSpace(baseName)
                || scaledDestination.Register.Name != indexName || scaledSource.Register.Name != indexName
                || dispatchOffset.Register.Name != loadedOffset.Register.Name
                || dispatchBase.Register.Name != baseName)
                continue;

            var memory = memoryOperand.Memory;
            var usesExpectedIndexAndBase =
                (memory.Base?.Name == baseName && memory.Index?.Name == indexName)
                || (memory.Base?.Name == indexName && memory.Index?.Name == baseName);
            if (!usesExpectedIndexAndBase || memory.Displacement != 0)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT memory base={memory.Base?.Name} index={memory.Index?.Name} displacement={memory.Displacement} expected={baseName}/{indexName}");
                continue;
            }

            var setupAddress = unchecked((ulong)setup.Address);
            var scaleAddress = unchecked((ulong)scale.Address);
            var loadAddress = unchecked((ulong)load.Address);
            var dispatchAddress = unchecked((ulong)dispatch.Address);
            var architecturalPc = unchecked((ulong)((setup.Address + 8) & ~3L));
            if (architecturalPc > ulong.MaxValue - unchecked((ulong)tableDisplacement.Immediate))
                continue;
            var tableAddress = architecturalPc + unchecked((ulong)tableDisplacement.Immediate);
            if (tableAddress != dispatchAddress + 4)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT table-address table=0x{tableAddress:X} dispatch-next=0x{dispatchAddress + 4:X}");
                continue;
            }

            var entryCount = checked((int)caseCount.Immediate + 1);
            if (tableAddress > ulong.MaxValue - unchecked((ulong)(entryCount * sizeof(uint))))
                continue;
            var tableEnd = tableAddress + unchecked((ulong)(entryCount * sizeof(uint)));
            var fallback = unchecked((ulong)fallbackOperand.Immediate);
            if (!byAddress.TryGetValue(fallback, out var fallbackInstruction)
                || fallbackInstruction.Id == ArmInstructionId.Invalid
                || fallback <= dispatchAddress)
            {
                if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT fallback target=0x{fallback:X} present={byAddress.ContainsKey(fallback)} dispatch=0x{dispatchAddress:X}");
                continue;
            }

            var targets = new ulong[entryCount];
            var dataAddresses = new ulong[entryCount];
            var valid = true;
            for (var entryIndex = 0; entryIndex < entryCount; entryIndex++)
            {
                var entryAddress = tableAddress + unchecked((ulong)(entryIndex * sizeof(uint)));
                dataAddresses[entryIndex] = entryAddress;
                if (!elf.TryReadReadOnlyScalar(entryAddress, sizeof(uint), out var encodedOffset)
                    || encodedOffset == 0 || encodedOffset > uint.MaxValue
                    || tableAddress > uint.MaxValue - encodedOffset)
                {
                    if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT table-read entry={entryIndex} address=0x{entryAddress:X} value=0x{encodedOffset:X}");
                    valid = false;
                    break;
                }

                var targetAddress = tableAddress + encodedOffset;
                if (targetAddress < tableEnd || (targetAddress & 3) != 0
                    || !byAddress.TryGetValue(targetAddress, out var targetInstruction)
                    || targetInstruction.Id == ArmInstructionId.Invalid)
                {
                    if (candidate) Console.WriteLine($"ARMV7_WORD_JUMPTABLE_REJECT target entry={entryIndex} target=0x{targetAddress:X} aligned={(targetAddress & 3) == 0} present={byAddress.ContainsKey(targetAddress)} id={(byAddress.TryGetValue(targetAddress, out var rejectedTarget) ? rejectedTarget.Id : ArmInstructionId.Invalid)} tableEnd=0x{tableEnd:X}");
                    valid = false;
                    break;
                }
                targets[entryIndex] = targetAddress;
            }

            if (!valid)
                continue;
            if (candidate)
            {
                var targetText = DescribeAddresses(targets);
                Console.WriteLine($"ARMV7_WORD_JUMPTABLE_TABLE_VALID base=0x{tableAddress:X} entries={targets.Length} fallback=0x{fallback:X} targets={targetText}");
            }

            // Destinations must not jump back into the machinery that snapshots
            // the selector or performs the indirect dispatch.
            if (Array.IndexOf(targets, setupAddress) >= 0 || Array.IndexOf(targets, scaleAddress) >= 0
                || Array.IndexOf(targets, loadAddress) >= 0 || Array.IndexOf(targets, dispatchAddress) >= 0)
                continue;

            tables.Add(new ArmV7WordJumpTable(
                setupAddress,
                scaleAddress,
                loadAddress,
                dispatchAddress,
                dataAddresses,
                indexName,
                $"armJumpTableSelector_{dispatchAddress:X}",
                targets));
            i += 5;
        }

        return tables;
    }

    private static string DescribeOperand(ArmOperand operand)
    {
        switch (operand.Type)
        {
            case ArmOperandType.Register:
                // ShiftValue throws when Capstone marks an operand shift as Invalid.
                // Diagnostics must never abort recovery of an otherwise valid method.
                return "register:" + operand.Register.Name;
            case ArmOperandType.Immediate:
                return "immediate:0x" + unchecked((ulong)operand.Immediate).ToString("X");
            case ArmOperandType.Memory:
                var baseName = operand.Memory.Base?.Name ?? "null";
                var indexName = operand.Memory.Index?.Name ?? "null";
                return "memory:base=" + baseName + ",index=" + indexName
                    + ",displacement=" + operand.Memory.Displacement
                    + ",scale=" + operand.Memory.Scale;
            default:
                return operand.Type.ToString();
        }
    }

    private static string DescribeOperands(ArmOperand[] operands)
    {
        var parts = new string[operands.Length];
        for (var i = 0; i < operands.Length; i++)
            parts[i] = DescribeOperand(operands[i]);
        return string.Join("; ", parts);
    }

    private static string DescribeAddresses(ulong[] addresses)
    {
        var parts = new string[addresses.Length];
        for (var i = 0; i < addresses.Length; i++)
            parts[i] = "0x" + addresses[i].ToString("X");
        return string.Join(",", parts);
    }

    private static bool AreContiguous(params ArmInstruction[] instructions)
    {
        for (var i = 1; i < instructions.Length; i++)
            if (instructions[i].Address != instructions[i - 1].Address + 4)
                return false;
        return true;
    }
}
