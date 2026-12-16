using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Logging;
using MC2IL.Core.Utils;

namespace MC2IL.Core.Il2CppApiFunctions;

public class ArmV7KeyFunctionAddresses : BaseKeyFunctionAddresses
{
    private readonly ConcurrentDictionary<ulong, bool> _classInitThunks = new();

    internal bool IsClassInitThunk(ulong address) => il2cpp_runtime_class_init_actual != 0
        && _classInitThunks.GetOrAdd(address, IsClassInitBranch);

    private bool IsClassInitBranch(ulong address) =>
        FindFunctionThisIsAThunkOf(address) == il2cpp_runtime_class_init_actual;

    protected override ulong FindFirstCallTargetInMethod(ulong methodVa)
    {
        if (methodVa == 0)
            return 0;
        var first = ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(_appContext, methodVa, count: 32)
            .FirstOrDefault(i => i.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX);
        return first != null ? GetTarget(first, methodVa) : 0;
    }

    private static ulong GetTarget(ArmInstruction instruction, ulong source)
    {
        if (instruction.Details.Operands.FirstOrDefault() is not { Type: ArmOperandType.Immediate } operand)
            return 0;
        var mode = instruction.Id == ArmInstructionId.ARM_INS_BLX ? (source & 1UL) ^ 1UL : source & 1UL;
        return (unchecked((uint)operand.Immediate) & ~1U) | mode;
    }

    private bool TryResolveArmLdrIpAddPcVeneer(ulong address, out ulong targetAddress)
    {
        targetAddress = 0;
        if ((address & 3UL) != 0 || address > ulong.MaxValue - 11)
            return false;

        var binary = _appContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(address, out var rawStart)
            || rawStart < 0
            || rawStart > binary.RawLength - 12
            || !binary.TryMapVirtualAddressToRaw(address + 11, out var rawLastByte)
            || rawLastByte != rawStart + 11)
            return false;

        var bytes = binary.GetRawBinaryContent().Slice((int)rawStart, 12).ToArray();
        return ArmV7VeneerUtils.TryResolveArmLdrIpAddPcVeneer(
            address, bytes, binary.IsLittleEndian, out targetAddress);
    }

    private List<ArmInstruction> GetMethodBodyFollowingTailBranches(ulong methodVa)
    {
        const int maxTailBranches = 8;
        var visited = new HashSet<ulong>();
        var current = methodVa;

        for (var hop = 0; hop < maxTailBranches; hop++)
        {
            if (!visited.Add(current))
            {
                Logger.VerboseNewline(
                    $"Stopped IsInstanceOfType tail-branch traversal at repeated address 0x{current:X}.",
                    "ArmV7KeyFunctionAddresses");
                return [];
            }

            // Resolve the known ARM LDR-IP/ADD-PC/literal veneer before disassembly.
            // Its literal word is data, not an ARM instruction.
            if (TryResolveArmLdrIpAddPcVeneer(current, out var veneerTarget))
            {
                if (veneerTarget == 0 || visited.Contains(veneerTarget))
                {
                    Logger.VerboseNewline(
                        $"Stopped IsInstanceOfType veneer traversal at 0x{current:X}; target was invalid or repeated.",
                        "ArmV7KeyFunctionAddresses");
                    return [];
                }

                if (!_appContext.Binary.TryMapVirtualAddressToRaw(
                        veneerTarget, out var rawVeneerTarget)
                    || rawVeneerTarget < 0
                    || rawVeneerTarget >= _appContext.Binary.RawLength)
                {
                    Logger.VerboseNewline(
                        $"Stopped IsInstanceOfType veneer traversal at 0x{current:X}; " +
                        $"resolved target 0x{veneerTarget:X} is not file-backed.",
                        "ArmV7KeyFunctionAddresses");
                    return [];
                }

                Logger.VerboseNewline(
                    $"Following IsInstanceOfType ARM veneer 0x{current:X} -> 0x{veneerTarget:X}.",
                    "ArmV7KeyFunctionAddresses");
                current = veneerTarget;
                continue;
            }

            var body = ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(
                _appContext, current, managed: false);
            if (body.Count == 0)
            {
                Logger.VerboseNewline(
                    $"Stopped IsInstanceOfType tail-branch traversal at 0x{current:X}; no instructions decoded.",
                    "ArmV7KeyFunctionAddresses");
                return body;
            }

            // A one-instruction unconditional B is another tail thunk.
            if (body.Count == 1
                && body[0].Id == ArmInstructionId.ARM_INS_B
                && body[0].Details.ConditionCode == ArmConditionCode.ARM_CC_AL)
            {
                var target = GetTarget(body[0], current);
                if (target == 0 || visited.Contains(target))
                {
                    Logger.VerboseNewline(
                        $"Stopped IsInstanceOfType tail-branch traversal at 0x{current:X}; target was invalid or repeated.",
                        "ArmV7KeyFunctionAddresses");
                    return body;
                }

                Logger.VerboseNewline(
                    $"Following IsInstanceOfType tail branch 0x{current:X} -> 0x{target:X}.",
                    "ArmV7KeyFunctionAddresses");
                current = target;
                continue;
            }

            return body;
        }

        Logger.VerboseNewline(
            $"IsInstanceOfType tail-branch traversal reached its {maxTailBranches}-hop limit.",
            "ArmV7KeyFunctionAddresses");
        return [];
    }

    protected override ulong GetObjectIsInstFromSystemType()
    {
        Logger.Verbose("\tTrying to use System.Type::IsInstanceOfType to find il2cpp::vm::Object::IsInst...");

        var type = ReflectionCache.GetType("Type", "System");
        var method = type?.Methods?.FirstOrDefault(m => m.Name == "IsInstanceOfType");

        if (method == null || method.MethodPointer == 0)
        {
            Logger.VerboseNewline("Type or method not found, aborting.");
            return 0;
        }

        Logger.Verbose($"IsInstanceOfType found at 0x{method.MethodPointer:X}...");
        var instructions = GetMethodBodyFollowingTailBranches(method.MethodPointer);

        var instructionMode = (method.MethodPointer & 1UL) == 0 ? "ARM" : "Thumb";
        Logger.VerboseNewline(
            $"IsInstanceOfType native body decoded {instructions.Count} instruction(s); mode={instructionMode}.",
            "ArmV7KeyFunctionAddresses");
        foreach (var decodedInstruction in instructions.Take(128))
        {
            Logger.VerboseNewline(
                $"IsInstanceOfType native: 0x{decodedInstruction.Address:X}: " +
                $"{decodedInstruction.Mnemonic} {decodedInstruction.Operand}",
                "ArmV7KeyFunctionAddresses");
        }
        if (instructions.Count > 128)
            Logger.VerboseNewline(
                $"IsInstanceOfType native: omitted {instructions.Count - 128} trailing decoded instruction(s).",
                "ArmV7KeyFunctionAddresses");

        // In IL2CPP this icall resolves the Type to its Il2CppClass and then returns
        // the result of Object::IsInst. The final direct call is therefore the
        // most stable anchor; unlike the target body, the managed wrapper remains
        // discoverable through the metadata method pointer.
        foreach (var instruction in instructions.AsEnumerable().Reverse())
        {
            if (instruction.Id is not (ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX))
                continue;

            var target = GetTarget(instruction, method.MethodPointer);
            if (target == 0)
                continue;

            Logger.VerboseNewline($"Success. IsInst found at 0x{target:X}");
            return target;
        }

        Logger.VerboseNewline("Method does not contain a resolvable direct call. Aborting.");
        return 0;
    }

    protected override IEnumerable<ulong> FindAllThunkFunctions(ulong addr, uint maxBytesBack = 0, params ulong[] addressesToIgnore) => [];

    protected override ulong FindFunctionThisIsAThunkOf(ulong thunkPtr, bool prioritiseCall = false)
    {
        if (thunkPtr == 0)
            return 0;
        var body = ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(_appContext, thunkPtr, managed: false, count: 6);
        var branchIndex = 0;
        // il2cpp_raise_exception sets Exception::Raise's optional second argument to null.
        if (prioritiseCall && body.FirstOrDefault() is
            { Id: ArmInstructionId.ARM_INS_MOV, Details: { ConditionCode: ArmConditionCode.ARM_CC_AL,
                Operands: [{ Type: ArmOperandType.Register, Register.Name: "r1" },
                    { Type: ArmOperandType.Immediate, Immediate: 0 }] } })
            branchIndex = 1;

        if (body.ElementAtOrDefault(branchIndex) is
            { Id: ArmInstructionId.ARM_INS_B, Details.ConditionCode: ArmConditionCode.ARM_CC_AL } branch)
            return GetTarget(branch, thunkPtr);
        return 0;
    }

    protected override int GetCallerCount(ulong toWhere) => 0;
}
