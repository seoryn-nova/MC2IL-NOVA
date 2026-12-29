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
        bool thumb)
    {
        if (thumb || binary is not ElfFile elf || instructions.Count < 6)
            return Array.Empty<ArmV7WordJumpTable>();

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

            if (!AreContiguous(compare, guard, setup, scale, load, dispatch)
                || compare.Id != ArmInstructionId.ARM_INS_CMP
                || compare.Details.Operands is not [{ Type: ArmOperandType.Register } compareIndex,
                    { Type: ArmOperandType.Immediate } caseCount]
                || caseCount.Immediate is < 1 or > 63
                || guard.Id != ArmInstructionId.ARM_INS_B
                || guard.Details.ConditionCode != ArmConditionCode.ARM_CC_HI
                || guard.Details.Operands is not [{ Type: ArmOperandType.Immediate } fallbackOperand]
                || setup.Id != ArmInstructionId.ARM_INS_ADD
                || setup.Details.Operands is not [{ Type: ArmOperandType.Register } baseDestination,
                    { Type: ArmOperandType.Register, Register.Name: "pc" },
                    { Type: ArmOperandType.Immediate } tableDisplacement]
                || tableDisplacement.Immediate is < 0 or > 4095
                || scale.Id != ArmInstructionId.ARM_INS_LSL
                || scale.Details.Operands is not [{ Type: ArmOperandType.Register } scaledDestination,
                    { Type: ArmOperandType.Register } scaledSource,
                    { Type: ArmOperandType.Immediate, Immediate: 2 }]
                || load.Id != ArmInstructionId.ARM_INS_LDR
                || load.Details.Operands is not [{ Type: ArmOperandType.Register } loadedOffset,
                    { Type: ArmOperandType.Memory } memoryOperand]
                || dispatch.Id != ArmInstructionId.ARM_INS_ADD
                || dispatch.Details.Operands is not [{ Type: ArmOperandType.Register, Register.Name: "pc" },
                    { Type: ArmOperandType.Register } dispatchOffset,
                    { Type: ArmOperandType.Register } dispatchBase])
                continue;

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
                continue;

            var setupAddress = unchecked((ulong)setup.Address);
            var scaleAddress = unchecked((ulong)scale.Address);
            var loadAddress = unchecked((ulong)load.Address);
            var dispatchAddress = unchecked((ulong)dispatch.Address);
            var architecturalPc = unchecked((ulong)((setup.Address + 8) & ~3L));
            if (architecturalPc > ulong.MaxValue - unchecked((ulong)tableDisplacement.Immediate))
                continue;
            var tableAddress = architecturalPc + unchecked((ulong)tableDisplacement.Immediate);
            if (tableAddress != dispatchAddress + 4)
                continue;

            var entryCount = checked((int)caseCount.Immediate + 1);
            if (tableAddress > ulong.MaxValue - unchecked((ulong)(entryCount * sizeof(uint))))
                continue;
            var tableEnd = tableAddress + unchecked((ulong)(entryCount * sizeof(uint)));
            var fallback = unchecked((ulong)fallbackOperand.Immediate);
            if (!byAddress.TryGetValue(fallback, out var fallbackInstruction)
                || fallbackInstruction.Id == ArmInstructionId.Invalid
                || fallback <= dispatchAddress)
                continue;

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
                    valid = false;
                    break;
                }

                var targetAddress = tableAddress + encodedOffset;
                if (targetAddress <= tableEnd || (targetAddress & 3) != 0
                    || !byAddress.TryGetValue(targetAddress, out var targetInstruction)
                    || targetInstruction.Id == ArmInstructionId.Invalid)
                {
                    valid = false;
                    break;
                }
                targets[entryIndex] = targetAddress;
            }

            if (!valid)
                continue;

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

    private static bool AreContiguous(params ArmInstruction[] instructions)
    {
        for (var i = 1; i < instructions.Length; i++)
            if (instructions[i].Address != instructions[i - 1].Address + 4)
                return false;
        return true;
    }
}
