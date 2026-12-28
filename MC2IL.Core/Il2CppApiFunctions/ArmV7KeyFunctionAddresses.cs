using System;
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

    private static readonly (string Namespace, string Type, ulong Pointer, int BodyBytes)[] ObjectNewAnchors =
    [
        ("COW", "RoomCreateRuleDataManager", 0x01049244, 920),
        ("COW", "UIModelCustomRoom", 0x01E245D0, 636),
        ("COW", "CSSharedItemDataManager", 0x00A1CC78, 584),
        ("COW", "TDMLikeShopConfigDataManager", 0x01062D40, 192),
    ];

    internal static ulong SelectCorroboratedObjectNewCandidate(
        IEnumerable<(ulong MethodPointer, ulong[] CallTargets)> evidence)
    {
        var votes = new Dictionary<ulong, HashSet<ulong>>();
        var totals = new Dictionary<ulong, int>();
        foreach (var (methodPointer, callTargets) in evidence)
        {
            foreach (var target in callTargets.Where(target => target != 0).Distinct())
            {
                if (!votes.TryGetValue(target, out var callers))
                    votes.Add(target, callers = []);
                callers.Add(methodPointer);
                totals[target] = totals.GetValueOrDefault(target) + callTargets.Count(item => item == target);
            }
        }

        var ranked = votes
            .Where(pair => pair.Value.Count >= 2 && totals[pair.Key] >= 4)
            .OrderByDescending(pair => pair.Value.Count)
            .ThenByDescending(pair => totals[pair.Key])
            .ThenBy(pair => pair.Key)
            .ToArray();

        if (ranked.Length == 0)
            return 0;
        if (ranked.Length > 1
            && ranked[0].Value.Count == ranked[1].Value.Count
            && totals[ranked[0].Key] == totals[ranked[1].Key])
            return 0;

        return ranked[0].Key;
    }

    protected override void AttemptInstructionAnalysisToFillGaps()
    {
        base.AttemptInstructionAnalysisToFillGaps();

        if (!_appContext.Binary.is32Bit || _appContext.MetadataVersion != 24.1f)
            return;

        var evidence = new List<(ulong MethodPointer, ulong[] CallTargets)>();
        foreach (var (typeNamespace, typeName, pointer, expectedBytes) in ObjectNewAnchors)
        {
            var type = ReflectionCache.GetType(typeName, typeNamespace);
            var method = type?.Methods?.FirstOrDefault(candidate =>
                candidate.Name == ".ctor" && candidate.MethodPointer == pointer);
            if (method == null)
                continue;

            var bytes = ArmV7Utils.TryGetMethodBodyBytesFast(
                _appContext, method.MethodPointer, isCAGen: false);
            if (bytes.Length != expectedBytes)
            {
                Logger.VerboseNewline(
                    $"Skipping object-new anchor {typeName}::.ctor at 0x{pointer:X}: " +
                    $"expected {expectedBytes} bytes, recovered {bytes.Length}.");
                continue;
            }

            var body = ArmV7Utils.Decode(_appContext, method.MethodPointer, bytes);
            var targets = body
                .Where(instruction => instruction.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                .Select(instruction => GetTarget(instruction, method.MethodPointer))
                .Where(target => target != 0)
                .ToArray();

            evidence.Add((method.MethodPointer, targets));
            Logger.VerboseNewline(
                $"ARMv7 object-new anchor {typeName}::.ctor at 0x{pointer:X}: " +
                $"{targets.Length} direct calls from a {bytes.Length}-byte unwind-bounded body.");
        }

        var candidate = SelectCorroboratedObjectNewCandidate(evidence);
        if (candidate == 0)
        {
            Logger.VerboseNewline(
                $"ARMv7 il2cpp_codegen_object_new not identified: no target was called " +
                $"at least four times across two independent pinned constructor bodies.");
            return;
        }

        var helperBody = ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(
            _appContext, candidate, managed: false, count: 16);
        if (helperBody.Count < 4)
        {
            Logger.WarnNewline(
                $"Rejected ARMv7 object-new candidate 0x{candidate:X}: target body decoded only {helperBody.Count} instructions.");
            return;
        }

        il2cpp_codegen_object_new = candidate;
        Logger.InfoNewline(
            $"[MC2IL_ARMV7_OBJECT_NEW] Resolved il2cpp_codegen_object_new=0x{candidate:X} " +
            $"from {evidence.Count} unwind-bounded Free Fire 1.62.2 constructor anchors " +
            $"and {helperBody.Count} decoded target instructions.");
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



    /// <summary>
    /// Some stripped ARMv7 IL2CPP builds omit the exported il2cpp_object_new
    /// symbol. Recover the generated-code object allocator from a managed
    /// constructor that repeatedly allocates an object and immediately invokes
    /// a constructor on the returned pointer.
    /// </summary>
    protected override void AttemptInstructionAnalysisToFillGaps()
    {
        base.AttemptInstructionAnalysisToFillGaps();

        if (il2cpp_object_new != 0 || il2cpp_vm_object_new != 0 || il2cpp_codegen_object_new != 0)
            return;

        // This anchor is present in the Free Fire 1.62.2 metadata profile. A
        // single allocator candidate must explain multiple independent newobj
        // sequences in the actual managed constructor body.
        var anchorType = ReflectionCache.GetType("RoomCreateRuleDataManager", "COW");
        var constructors = anchorType?.Methods?
            .Where(method => method.Name == ".ctor" && method.MethodPointer != 0)
            .ToArray() ?? [];

        var votes = new Dictionary<ulong, Dictionary<ulong, int>>();
        foreach (var constructor in constructors)
        {
            var bytes = ArmV7Utils.TryGetMethodBodyBytesFast(
                _appContext, constructor.MethodPointer, isCAGen: false);
            if (bytes.Length == 0)
                continue;

            var body = ArmV7Utils.Decode(_appContext, constructor.MethodPointer, bytes);
            for (var index = 1; index < body.Count; index++)
            {
                var instruction = body[index];
                if (instruction.Id is not (ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                    || !IsObjectNewConstructorCallSite(body, index))
                    continue;

                var target = GetTarget(instruction, constructor.MethodPointer);
                if (target == 0
                    || !_appContext.Binary.TryMapVirtualAddressToRaw(target & ~1UL, out var rawTarget)
                    || rawTarget < 0
                    || rawTarget >= _appContext.Binary.RawLength)
                    continue;

                if (!votes.TryGetValue(target, out var callers))
                {
                    callers = [];
                    votes.Add(target, callers);
                }

                callers.TryGetValue(constructor.MethodPointer, out var count);
                callers[constructor.MethodPointer] = count + 1;
            }
        }

        var ranked = votes
            .Select(pair => new
            {
                Target = pair.Key,
                Sites = pair.Value.Values.Sum(),
                Anchors = pair.Value.Count,
                MaxSitesInOneAnchor = pair.Value.Values.DefaultIfEmpty().Max()
            })
            .OrderByDescending(candidate => candidate.Sites)
            .ThenBy(candidate => candidate.Target)
            .ToArray();

        if (ranked.Length == 0 || ranked[0].MaxSitesInOneAnchor < 4)
        {
            Logger.VerboseNewline(
                "Could not infer il2cpp_codegen_object_new: no constructor anchor had four corroborating allocation/constructor sequences.",
                "ArmV7KeyFunctionAddresses");
            return;
        }

        if (ranked.Length > 1 && ranked[1].Sites == ranked[0].Sites)
        {
            Logger.WarnNewline(
                $"Ambiguous ARMv7 object-new candidates: 0x{ranked[0].Target:X} and 0x{ranked[1].Target:X} both had {ranked[0].Sites} corroborating sites.",
                "ArmV7KeyFunctionAddresses");
            return;
        }

        il2cpp_codegen_object_new = ranked[0].Target;
        Logger.InfoNewline(
            $"[FFNOVA_KEY_FUNCTION_PROFILE] il2cpp_codegen_object_new=0x{il2cpp_codegen_object_new:X}; " +
            $"anchor=COW.RoomCreateRuleDataManager::.ctor; allocationConstructorSites={ranked[0].Sites}; " +
            $"anchorMethods={ranked[0].Anchors}.",
            "ArmV7KeyFunctionAddresses");
    }

    private static bool IsObjectNewConstructorCallSite(
        IReadOnlyList<ArmInstruction> body,
        int callIndex)
    {
        if (callIndex <= 0 || !IsClassPointerLoadIntoR0(body[callIndex - 1]))
            return false;

        string? savedObjectRegister = null;
        var r0HoldsObject = true;
        var end = Math.Min(body.Count, callIndex + 10);

        for (var index = callIndex + 1; index < end; index++)
        {
            var instruction = body[index];
            var id = instruction.Id;

            if (id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                return r0HoldsObject;

            if (id is ArmInstructionId.ARM_INS_B
                or ArmInstructionId.ARM_INS_BX
                or ArmInstructionId.ARM_INS_CBZ
                or ArmInstructionId.ARM_INS_CBNZ
                or ArmInstructionId.ARM_INS_POP)
                return false;

            var condition = instruction.Details.ConditionCode;
            if (condition is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid))
                return false;

            var operands = instruction.Details.Operands;
            if (id == ArmInstructionId.ARM_INS_MOV
                && operands.Length >= 2
                && operands[0].Type == ArmOperandType.Register
                && operands[1].Type == ArmOperandType.Register)
            {
                var destination = CanonicalRegister(operands[0].Register.Name);
                var source = CanonicalRegister(operands[1].Register.Name);

                if (destination == "r0")
                {
                    r0HoldsObject = savedObjectRegister is not null
                        && source == savedObjectRegister;
                    continue;
                }

                if (source == "r0" && r0HoldsObject)
                    savedObjectRegister = destination;
                else if (destination == savedObjectRegister)
                    savedObjectRegister = null;

                continue;
            }

            var mnemonic = instruction.Mnemonic;
            if (mnemonic is "cmp" or "cmn" or "tst" or "teq" or "nop"
                || mnemonic.StartsWith("str", StringComparison.Ordinal)
                || mnemonic.StartsWith("stm", StringComparison.Ordinal)
                || mnemonic.StartsWith("vst", StringComparison.Ordinal)
                || mnemonic == "push")
                continue;

            if (operands.Length > 0 && operands[0].Type == ArmOperandType.Register)
            {
                var destination = CanonicalRegister(operands[0].Register.Name);
                if (destination == "r0")
                    r0HoldsObject = false;
                if (destination == savedObjectRegister)
                    savedObjectRegister = null;
            }
        }

        return false;
    }

    private static bool IsClassPointerLoadIntoR0(ArmInstruction instruction)
    {
        if (instruction.Id != ArmInstructionId.ARM_INS_LDR)
            return false;

        var operands = instruction.Details.Operands;
        if (operands.Length < 2
            || operands[0].Type != ArmOperandType.Register
            || CanonicalRegister(operands[0].Register.Name) != "r0"
            || operands[1].Type != ArmOperandType.Memory)
            return false;

        var memory = operands[1].Memory;
        var baseRegister = CanonicalRegister(memory.Base?.Name);
        var indexRegister = CanonicalRegister(memory.Index?.Name);

        return baseRegister.Length > 0
            && baseRegister is not ("r13" or "r15")
            && (indexRegister.Length == 0 || indexRegister == "invalid")
            && memory.Displacement == 0;
    }



    // These methods exist in the Free Fire 1.62.2 metadata profile. The detector
    // accepts a target only when the same call is corroborated by distinct bodies.
    private static readonly (string Namespace, string Type, string Method)[] WriteBarrierAnchors =
    [
        ("System.Threading", "ExecutionContext", "set_SecurityContext"),
        ("System.Threading", "ExecutionContext", ".ctor"),
        ("System", "Exception", "set_Source"),
        ("System.Threading.Tasks", "Task", ".ctor"),
        ("System.Threading.Tasks", "Task", "ContinueWith"),
        ("System.Threading.Tasks", "Task" + (char)96 + "1", ".ctor"),
        ("System.Threading.Tasks", "Task" + (char)96 + "1", "TrySetResult"),
        ("System.Threading.Tasks", "Task" + (char)96 + "1", "TrySetException"),
        ("System.Threading", "CancellationTokenSource", "Register"),
    ];

    protected override ulong GetWriteBarrier()
    {
        Logger.Verbose("\tLooking for Il2CppCodeGenWriteBarrier via ARMv7 reference-field stores...");

        var votes = new Dictionary<ulong, HashSet<ulong>>();
        var visitedMethods = new HashSet<ulong>();
        var boundedBodies = 0;

        foreach (var (@namespace, typeName, methodName) in WriteBarrierAnchors)
        {
            var type = ReflectionCache.GetType(typeName, @namespace);
            var methods = type?.Methods?
                .Where(method => method.Name == methodName && method.MethodPointer != 0)
                .ToArray() ?? [];

            foreach (var method in methods)
            {
                if (!visitedMethods.Add(method.MethodPointer))
                    continue;

                // A bounded metadata body is required. The fallback decoder stops at
                // the first unconditional branch and can silently miss later stores.
                var bytes = ArmV7Utils.TryGetMethodBodyBytesFast(
                    _appContext, method.MethodPointer, isCAGen: false);

                if (bytes.Length == 0)
                {
                    Logger.VerboseNewline(
                        $"Skipping {typeName}::{methodName} at 0x{method.MethodPointer:X}: no trustworthy method boundary.");
                    continue;
                }

                boundedBodies++;
                var body = ArmV7Utils.Decode(_appContext, method.MethodPointer, bytes);
                var targets = FindWriteBarrierCalls(body, method.MethodPointer).Distinct().ToArray();

                foreach (var target in targets)
                {
                    if (target == 0
                        || !_appContext.Binary.TryMapVirtualAddressToRaw(target & ~1UL, out var rawTarget)
                        || rawTarget < 0
                        || rawTarget >= _appContext.Binary.RawLength)
                        continue;

                    if (!votes.TryGetValue(target, out var callers))
                    {
                        callers = [];
                        votes.Add(target, callers);
                    }

                    // One managed body contributes at most one vote to a target.
                    callers.Add(method.MethodPointer);
                }

                Logger.VerboseNewline(
                    $"ARMv7 write-barrier anchor {typeName}::{methodName} " +
                    $"(0x{method.MethodPointer:X}): {targets.Length} matching call target(s).");
            }
        }

        var ranked = votes
            .OrderByDescending(pair => pair.Value.Count)
            .ThenBy(pair => pair.Key)
            .ToArray();

        if (ranked.Length == 0 || ranked[0].Value.Count < 2)
        {
            Logger.VerboseNewline(
                $"Not found: no call target was corroborated by two independent bounded method bodies " +
                $"({boundedBodies} bodies inspected).");
            return 0;
        }

        if (ranked.Length > 1 && ranked[1].Value.Count == ranked[0].Value.Count)
        {
            Logger.WarnNewline(
                $"Ambiguous ARMv7 write-barrier candidates: 0x{ranked[0].Key:X} and " +
                $"0x{ranked[1].Key:X} both received {ranked[0].Value.Count} votes. Returning 0.");
            return 0;
        }

        var best = ranked[0];
        Logger.VerboseNewline(
            $"Found ARMv7 Il2CppCodeGenWriteBarrier candidate at 0x{best.Key:X} " +
            $"(corroborated by {best.Value.Count} independent method bodies; {boundedBodies} bounded bodies inspected).");

        return best.Key;
    }

    private readonly record struct RegisterAddress(string Root, long Offset);

    private static string CanonicalRegister(string? name) => name switch
    {
        "ip" => "r12",
        "fp" => "r11",
        "sl" => "r10",
        "sb" => "r9",
        "sp" => "r13",
        "lr" => "r14",
        "pc" => "r15",
        null => "",
        _ => name
    };

    internal static ulong[] FindWriteBarrierCallsForTesting(
        IReadOnlyList<ArmInstruction> body,
        ulong methodVa) => FindWriteBarrierCalls(body, methodVa).Distinct().ToArray();

    private static IEnumerable<ulong> FindWriteBarrierCalls(
        IReadOnlyList<ArmInstruction> body,
        ulong methodVa)
    {
        const int storeWindow = 12;

        var registers = new Dictionary<string, RegisterAddress>(StringComparer.Ordinal);
        var stores = new List<(RegisterAddress Address, RegisterAddress Value, int Index)>();
        var generation = 0;

        void ResetRegisterState()
        {
            registers.Clear();
            for (var register = 0; register <= 12; register++)
            {
                var name = "r" + register;
                registers[name] = new RegisterAddress($"entry:{generation}:{name}", 0);
            }

            registers["r13"] = new RegisterAddress($"entry:{generation}:sp", 0);
            registers["r14"] = new RegisterAddress($"entry:{generation}:lr", 0);
            generation++;
        }

        RegisterAddress FreshValue(string register, int index) =>
            new RegisterAddress($"def:{generation}:{index}:{register}", 0);

        ResetRegisterState();

        for (var index = 0; index < body.Count; index++)
        {
            var instruction = body[index];
            var mnemonic = instruction.Mnemonic;

            // Capstone skip-data records (for example, ".byte") have no
            // architecture-specific detail structure. Treat them as a boundary
            // instead of asking for Details, which throws InvalidOperationException.
            if (instruction.IsSkippedData)
            {
                stores.Clear();
                ResetRegisterState();
                continue;
            }

            var details = instruction.Details;
            var operands = details.Operands;
            var id = instruction.Id;

            // Do not join values across predicated instructions: this is a linear
            // scan, not a full path-sensitive data-flow analysis.
            var condition = details.ConditionCode;
            if (condition is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid))
            {
                stores.Clear();
                ResetRegisterState();
                continue;
            }

            if (id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
            {
                if (registers.TryGetValue("r0", out var barrierAddress)
                    && registers.TryGetValue("r1", out var barrierValue)
                    && stores.Any(store =>
                        index - store.Index <= storeWindow
                        && store.Address == barrierAddress
                        && store.Value == barrierValue))
                {
                    var target = GetTarget(instruction, methodVa);
                    if (target != 0)
                        yield return target;
                }

                // A call invalidates the AAPCS caller-saved registers and any
                // store evidence from before the call.
                stores.Clear();
                foreach (var register in new[] { "r0", "r1", "r2", "r3", "r12" })
                    registers[register] = FreshValue(register, index);
                continue;
            }

            if (id is ArmInstructionId.ARM_INS_B
                or ArmInstructionId.ARM_INS_BX
                or ArmInstructionId.ARM_INS_CBZ
                or ArmInstructionId.ARM_INS_CBNZ
                || mnemonic is "tbb" or "tbh")
            {
                stores.Clear();
                ResetRegisterState();
                continue;
            }

            // The GC barrier is associated with a 32-bit reference store. Reject
            // indexed, write-back, stack-relative, and PC-relative addresses.
            if (id == ArmInstructionId.ARM_INS_STR
                && operands.Length >= 2
                && operands[0].Type == ArmOperandType.Register
                && operands[1].Type == ArmOperandType.Memory
                && !details.WriteBack)
            {
                var memory = operands[1].Memory;
                var baseName = CanonicalRegister(memory.Base?.Name);
                var indexName = CanonicalRegister(memory.Index?.Name);

                var valueName = CanonicalRegister(operands[0].Register.Name);
                if (baseName.Length > 0
                    && baseName is not ("r13" or "r15")
                    && (indexName.Length == 0 || indexName == "invalid")
                    && registers.TryGetValue(baseName, out var baseAddress)
                    && registers.TryGetValue(valueName, out var storedValue))
                {
                    stores.Add((
                        new RegisterAddress(baseAddress.Root, baseAddress.Offset + memory.Displacement),
                        storedValue,
                        index));
                    stores.RemoveAll(store => index - store.Index > storeWindow);
                }

                continue;
            }

            // MOV reg, reg preserves a simple base-plus-displacement expression.
            if (id == ArmInstructionId.ARM_INS_MOV
                && operands.Length >= 2
                && operands[0].Type == ArmOperandType.Register)
            {
                var destination = CanonicalRegister(operands[0].Register.Name);
                var source = operands[1];

                if (source.Type == ArmOperandType.Register
                    && source.ShiftOperation == ArmShiftOperation.Invalid
                    && registers.TryGetValue(CanonicalRegister(source.Register.Name), out var sourceAddress))
                {
                    registers[destination] = sourceAddress;
                }
                else
                {
                    registers[destination] = FreshValue(destination, index);
                }

                continue;
            }

            // ADD/SUB reg, reg, #imm is sufficient for the common IL2CPP pattern
            // that computes &object->field into r0 before calling the barrier.
            if (id is ArmInstructionId.ARM_INS_ADD or ArmInstructionId.ARM_INS_SUB
                && operands.Length == 3
                && operands[0].Type == ArmOperandType.Register
                && operands[1].Type == ArmOperandType.Register
                && operands[2].Type == ArmOperandType.Immediate
                && operands[2].ShiftOperation == ArmShiftOperation.Invalid)
            {
                var destination = CanonicalRegister(operands[0].Register.Name);
                var source = CanonicalRegister(operands[1].Register.Name);
                var immediate = operands[2].Immediate;
                var delta = id == ArmInstructionId.ARM_INS_SUB ? -immediate : immediate;

                if (registers.TryGetValue(source, out var sourceAddress))
                    registers[destination] = new RegisterAddress(sourceAddress.Root, sourceAddress.Offset + delta);
                else
                    registers[destination] = FreshValue(destination, index);

                continue;
            }

            // These instructions do not define operand 0. All other unhandled
            // register-destination instructions invalidate that register alias.
            if (mnemonic is "cmp" or "cmn" or "tst" or "teq" or "nop" or "push"
                || mnemonic.StartsWith("str", StringComparison.Ordinal)
                || mnemonic.StartsWith("stm", StringComparison.Ordinal)
                || mnemonic.StartsWith("vst", StringComparison.Ordinal))
                continue;

            if (mnemonic == "pop" || mnemonic.StartsWith("ldm", StringComparison.Ordinal))
            {
                stores.Clear();
                ResetRegisterState();
                continue;
            }

            if (operands.Length > 0 && operands[0].Type == ArmOperandType.Register)
            {
                var destination = CanonicalRegister(operands[0].Register.Name);
                if (destination.Length > 0 && destination != "r15")
                    registers[destination] = FreshValue(destination, index);
            }
        }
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
