using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Gee.External.Capstone.Arm;
using MC2IL.Core.InstructionSets;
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

    // Known FF 1.62.2 owner types are resolved from metadata, while constructor
    // pointers and method extents are read from the exact input binary at runtime.
    private static readonly (string Namespace, string Type)[] ObjectNewAnchors =
    [
        ("COW", "RoomCreateRuleDataManager"),
        ("COW", "UIModelCustomRoom"),
        ("COW", "CSSharedItemDataManager"),
        ("COW", "TDMLikeShopConfigDataManager"),
    ];

    internal static int CountObjectNewConstructionPatterns(
        IReadOnlyList<ArmInstruction> body, ulong methodVa, ulong candidateTarget)
    {
        var patternCount = 0;
        for (var callIndex = 0; callIndex < body.Count; callIndex++)
        {
            var allocationCall = body[callIndex];
            if (allocationCall.Id is not (ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                || GetTarget(allocationCall, methodVa) != candidateTarget
                || allocationCall.Details.ConditionCode != ArmConditionCode.ARM_CC_AL)
                continue;

            // il2cpp_codegen_object_new(class) returns the fresh object in R0.
            // Generated C++ saves that pointer in a callee-saved register before
            // loading it back into R0 for the concrete instance .ctor call.
            string? allocatedRegister = null;
            var saveIndex = -1;
            for (var index = callIndex + 1; index < Math.Min(body.Count, callIndex + 5); index++)
            {
                var instruction = body[index];
                if (instruction.Id != ArmInstructionId.ARM_INS_MOV
                    || instruction.Details.ConditionCode != ArmConditionCode.ARM_CC_AL
                    || instruction.Details.Operands.Length < 2)
                    continue;

                var operands = instruction.Details.Operands;
                if (operands[0].Type == ArmOperandType.Register
                    && operands[1].Type == ArmOperandType.Register
                    && CanonicalRegister(operands[0].Register.Name) is { Length: > 0 } destination
                    && destination != "r0"
                    && CanonicalRegister(operands[1].Register.Name) == "r0")
                {
                    allocatedRegister = destination;
                    saveIndex = index;
                    break;
                }
            }

            if (allocatedRegister == null)
                continue;

            var reloadedForConstructor = false;
            var constructorCallIndex = -1;
            for (var index = saveIndex + 1; index < Math.Min(body.Count, saveIndex + 17); index++)
            {
                var instruction = body[index];
                if (instruction.Details.ConditionCode != ArmConditionCode.ARM_CC_AL)
                    continue;

                if (instruction.Id == ArmInstructionId.ARM_INS_MOV
                    && instruction.Details.Operands.Length >= 2
                    && instruction.Details.Operands[0].Type == ArmOperandType.Register
                    && CanonicalRegister(instruction.Details.Operands[0].Register.Name) == "r0"
                    && instruction.Details.Operands[1].Type == ArmOperandType.Register
                    && CanonicalRegister(instruction.Details.Operands[1].Register.Name) == allocatedRegister)
                {
                    reloadedForConstructor = true;
                    continue;
                }

                if (reloadedForConstructor
                    && instruction.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX
                    && GetTarget(instruction, methodVa) is var constructorTarget
                    && constructorTarget != 0
                    && constructorTarget != candidateTarget)
                {
                    constructorCallIndex = index;
                    break;
                }
            }

            if (constructorCallIndex < 0)
                continue;

            // The initialized object is subsequently persisted into an instance
            // field. This distinguishes an allocator/constructor sequence from
            // unrelated metadata helpers or generic method bodies.
            var stored = false;
            for (var index = constructorCallIndex + 1; index < Math.Min(body.Count, constructorCallIndex + 7); index++)
            {
                var instruction = body[index];
                if (instruction.Id != ArmInstructionId.ARM_INS_STR
                    || instruction.Details.ConditionCode != ArmConditionCode.ARM_CC_AL
                    || instruction.Details.WriteBack
                    || instruction.Details.Operands.Length < 2)
                    continue;

                var operands = instruction.Details.Operands;
                if (operands[0].Type == ArmOperandType.Register
                    && CanonicalRegister(operands[0].Register.Name) == allocatedRegister
                    && operands[1].Type == ArmOperandType.Memory
                    && CanonicalRegister(operands[1].Memory.Base?.Name) is not ("r13" or "r15"))
                {
                    stored = true;
                    break;
                }
            }

            if (stored)
                patternCount++;
        }

        return patternCount;
    }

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
                totals[target] = (totals.TryGetValue(target, out var currentCount) ? currentCount : 0)
                    + callTargets.Count(item => item == target);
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

    internal static bool CanAcceptOpaqueObjectNewCandidate(
        ulong candidate, int independentAnchorCount, int constructionPatternCount,
        int decodedInstructionCount, string? firstMnemonic, bool fileBacked)
    {
        // A stripped/virtualized helper may not decode as ARM instructions.
        // Accept it only when the direct caller data-flow independently proves
        // allocator -> concrete constructor -> owner-field store at least four
        // times across two different metadata-resolved constructor bodies.
        return candidate != 0
            && independentAnchorCount >= 2
            && constructionPatternCount >= 4
            && decodedInstructionCount == 1
            && string.Equals(firstMnemonic, ".byte", StringComparison.OrdinalIgnoreCase)
            && fileBacked;
    }

    private bool IsFileBackedObjectNewTarget(ulong candidate)
    {
        var address = candidate & ~1UL;
        var binary = _appContext.Binary;
        if (address > ulong.MaxValue - 3
            || !binary.TryMapVirtualAddressToRaw(address, out var rawStart)
            || rawStart < 0
            || rawStart > binary.RawLength - 4
            || !binary.TryMapVirtualAddressToRaw(address + 3, out var rawEnd))
            return false;

        return rawEnd == rawStart + 3;
    }

    protected override void AttemptInstructionAnalysisToFillGaps()
    {
        base.AttemptInstructionAnalysisToFillGaps();

        // Prefer the export/thunk-based address if the standard resolver already
        // found it. The metadata/constructor detector is a fallback for stripped
        // Unity 2018 ARMv7 codegen symbols only.
        if (il2cpp_codegen_object_new != 0
            || !_appContext.Binary.is32Bit
            || _appContext.MetadataVersion != 24.1f)
            return;

        var evidence = new List<(ulong MethodPointer, ulong[] CallTargets)>();
        foreach (var (typeNamespace, typeName) in ObjectNewAnchors)
        {
            var type = ReflectionCache.GetType(typeName, typeNamespace);
            var constructors = type?.Methods?
                .Where(candidate => candidate.Name == ".ctor" && candidate.MethodPointer != 0)
                .ToArray() ?? [];

            foreach (var method in constructors)
            {
                // Use the native method boundary from the pinned binary's unwind data;
                // do not hardcode an extent or rely on a guessed byte count.
                var bytes = ArmV7Utils.TryGetMethodBodyBytesFast(
                    _appContext, method.MethodPointer, isCAGen: false);
                if (bytes.Length == 0)
                {
                    Logger.VerboseNewline(
                        $"Skipping object-new anchor {typeName}::.ctor at 0x{method.MethodPointer:X}: " +
                        "no trustworthy native method boundary.");
                    continue;
                }

                var body = ArmV7Utils.Decode(_appContext, method.MethodPointer, bytes);
                var candidateTargets = body
                    .Where(instruction => instruction.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                    .Select(instruction => GetTarget(instruction, method.MethodPointer))
                    .Where(target => target != 0)
                    .Distinct()
                    .ToArray();
                var verifiedTargets = candidateTargets
                    .SelectMany(target => Enumerable.Repeat(
                        target, CountObjectNewConstructionPatterns(body, method.MethodPointer, target)))
                    .ToArray();

                if (verifiedTargets.Length > 0)
                    evidence.Add((method.MethodPointer, verifiedTargets));

                Logger.VerboseNewline(
                    $"ARMv7 object-new anchor {typeName}::.ctor at 0x{method.MethodPointer:X}: " +
                    $"{verifiedTargets.Length} allocation/constructor/field-store pattern(s) " +
                    $"from {bytes.Length}-byte unwind-bounded body.");
            }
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
        var corroboratingAnchors = evidence
            .Where(item => item.CallTargets.Contains(candidate))
            .ToArray();
        var constructionPatterns = corroboratingAnchors
            .Sum(item => item.CallTargets.Count(target => target == candidate));
        var firstMnemonic = helperBody.FirstOrDefault()?.Mnemonic;
        var fileBacked = IsFileBackedObjectNewTarget(candidate);
        var opaqueButCorroborated = CanAcceptOpaqueObjectNewCandidate(
            candidate,
            corroboratingAnchors.Length,
            constructionPatterns,
            helperBody.Count,
            firstMnemonic,
            fileBacked);

        if (helperBody.Count < 4 && !opaqueButCorroborated)
        {
            Logger.WarnNewline(
                $"Rejected ARMv7 object-new candidate 0x{candidate:X}: decoded={helperBody.Count}; " +
                $"firstMnemonic={firstMnemonic ?? "<none>"}; anchors={corroboratingAnchors.Length}; " +
                $"allocationConstructorFieldStores={constructionPatterns}; fileBacked={fileBacked}.");
            return;
        }

        il2cpp_codegen_object_new = candidate;
        if (opaqueButCorroborated)
        {
            Logger.InfoNewline(
                $"[MC2IL_ARMV7_OBJECT_NEW_OPAQUE_ACCEPTED] Resolved il2cpp_codegen_object_new=0x{candidate:X}; " +
                $"target bytes are not directly decodable, but exact caller semantics prove " +
                $"{constructionPatterns} allocation/constructor/field-store patterns across " +
                $"{corroboratingAnchors.Length} independent unwind-bounded constructor bodies; " +
                "the four-byte target is file-backed.");
        }
        else
        {
            Logger.InfoNewline(
                $"[MC2IL_ARMV7_OBJECT_NEW] Resolved il2cpp_codegen_object_new=0x{candidate:X} " +
                $"from {corroboratingAnchors.Length} unwind-bounded Free Fire 1.62.2 constructor anchors " +
                $"and {constructionPatterns} allocation/constructor/field-store patterns; " +
                $"target body decoded {helperBody.Count} instructions.");
        }
    }

    // Original FF 1.62.2 methods that independently allocate arrays through
    // the same AAPCS32 helper. Bounded native bodies and argument/result flow
    // are checked before accepting the candidate as SzArrayNew.
    private static readonly (string Namespace, string Type, string Method)[] ArrayNewSpecificAnchors =
    [
        ("COW", "COWGameEntry", "Awake"),
        ("COW", "COWGameEntry", "Start"),
        ("COW", "COWGameEntry", "RefreshPrezEnable"),
        ("COW", "COWGameEntry", "OnApplicationQuit"),
        ("COW", "COWGameEntry", "OnApplicationPause"),
    ];

    internal static int CountArrayNewSpecificPatterns(
        IReadOnlyList<ArmInstruction> body, ulong methodVa, ulong candidateTarget)
    {
        var patternCount = 0;
        for (var callIndex = 0; callIndex < body.Count; callIndex++)
        {
            var allocationCall = body[callIndex];
            if (allocationCall.IsSkippedData
                || allocationCall.Id is not (ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX)
                || allocationCall.Details.ConditionCode != ArmConditionCode.ARM_CC_AL
                || GetTarget(allocationCall, methodVa) != candidateTarget
                || !HasArrayClassAndLengthArguments(body, callIndex)
                || !HasArrayAllocationResultUse(body, callIndex))
                continue;
            patternCount++;
        }
        return patternCount;
    }

    private static bool HasArrayClassAndLengthArguments(
        IReadOnlyList<ArmInstruction> body, int callIndex)
    {
        const int argumentWindow = 7;
        var start = Math.Max(0, callIndex - argumentWindow);
        var hasPcRelativeClassLoad = false;
        var hasClassPointerDereference = false;
        var hasImmediateLength = false;

        for (var index = start; index < callIndex; index++)
        {
            var instruction = body[index];
            if (instruction.IsSkippedData)
                continue;
            var operands = instruction.Details.Operands;
            if (operands.Length < 2 || operands[0].Type != ArmOperandType.Register)
                continue;

            var destination = CanonicalRegister(operands[0].Register.Name);
            if (instruction.Id == ArmInstructionId.ARM_INS_LDR && destination == "r0"
                && operands[1].Type == ArmOperandType.Memory)
            {
                var baseName = CanonicalRegister(operands[1].Memory.Base?.Name);
                hasPcRelativeClassLoad |= baseName == "r15";
                hasClassPointerDereference |= baseName == "r0";
            }

            if ((instruction.Id is ArmInstructionId.ARM_INS_MOV or ArmInstructionId.ARM_INS_MOVW)
                && destination == "r1"
                && operands[1].Type == ArmOperandType.Immediate)
                hasImmediateLength = true;
        }

        return hasPcRelativeClassLoad && hasClassPointerDereference && hasImmediateLength;
    }

    private static bool HasArrayAllocationResultUse(
        IReadOnlyList<ArmInstruction> body, int callIndex)
    {
        string? arrayRegister = null;
        var savedAt = -1;
        for (var index = callIndex + 1; index < Math.Min(body.Count, callIndex + 4); index++)
        {
            var instruction = body[index];
            if (instruction.IsSkippedData
                || instruction.Id != ArmInstructionId.ARM_INS_MOV
                || instruction.Details.ConditionCode != ArmConditionCode.ARM_CC_AL)
                continue;

            var operands = instruction.Details.Operands;
            if (operands.Length < 2
                || operands[0].Type != ArmOperandType.Register
                || operands[1].Type != ArmOperandType.Register
                || CanonicalRegister(operands[1].Register.Name) != "r0")
                continue;

            var destination = CanonicalRegister(operands[0].Register.Name);
            if (destination is not ("r4" or "r5" or "r6" or "r7" or "r8" or "r9" or "r10" or "r11"))
                continue;

            arrayRegister = destination;
            savedAt = index;
            break;
        }

        if (arrayRegister == null)
            return false;

        for (var index = savedAt + 1; index < Math.Min(body.Count, savedAt + 17); index++)
        {
            var instruction = body[index];
            if (instruction.IsSkippedData)
                continue;
            var operands = instruction.Details.Operands;
            for (var operandIndex = 0; operandIndex < operands.Length; operandIndex++)
            {
                var operand = operands[operandIndex];
                if (operand.Type == ArmOperandType.Register
                    && CanonicalRegister(operand.Register.Name) == arrayRegister
                    && (operandIndex > 0
                        || instruction.Id is ArmInstructionId.ARM_INS_CMP
                            or ArmInstructionId.ARM_INS_CMN
                            or ArmInstructionId.ARM_INS_TST
                            or ArmInstructionId.ARM_INS_TEQ))
                    return true;

                if (operand.Type == ArmOperandType.Memory
                    && (CanonicalRegister(operand.Memory.Base?.Name) == arrayRegister
                        || CanonicalRegister(operand.Memory.Index?.Name) == arrayRegister))
                    return true;
            }
        }
        return false;
    }

    internal static ulong SelectCorroboratedArrayNewSpecificCandidate(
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
                totals[target] = (totals.TryGetValue(target, out var currentCount) ? currentCount : 0)
                    + callTargets.Count(item => item == target);
            }
        }

        var ranked = votes
            .Where(pair => pair.Value.Count >= 3 && totals[pair.Key] >= 3)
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

    internal static bool CanAcceptOpaqueArrayNewSpecificCandidate(
        ulong candidate, int independentAnchorCount, int allocationPatternCount,
        int decodedInstructionCount, string? firstMnemonic, bool fileBacked)
    {
        return candidate != 0
            && independentAnchorCount >= 3
            && allocationPatternCount >= 3
            && decodedInstructionCount == 1
            && string.Equals(firstMnemonic, ".byte", StringComparison.OrdinalIgnoreCase)
            && fileBacked;
    }

    // Exact Unity 2018.4 / metadata 24.1 ARMv7 Object::Box helper used by
    // the original Free Fire 1.62.2 client. The bytes are XOR-0x1F encoded
    // in .text; the decoded ARM body consumes Il2CppClass* in r0 and a
    // pointer to the value in r1, then returns the boxed object in r0.
    private const ulong FreeFire1622ArmV7ObjectBoxAddress = 0x0079DD8C;
    private const int FreeFire1622ArmV7ObjectBoxLength = 148;
    private const string FreeFire1622ArmV7ObjectBoxSha256 =
        "2795A3EB1D2A76FD1B14939CF09A793A087806AFEC85C3E876A50F0040C0C9C5";

    internal static bool MatchesFreeFire1622ArmV7ObjectBoxFingerprint(
        float metadataVersion, bool isArmV7, bool isLittleEndian,
        ulong address, ReadOnlySpan<byte> raw)
    {
        if (metadataVersion != 24.1f || !isArmV7 || !isLittleEndian
            || address != FreeFire1622ArmV7ObjectBoxAddress
            || raw.Length != FreeFire1622ArmV7ObjectBoxLength)
            return false;

        Span<byte> decoded = stackalloc byte[FreeFire1622ArmV7ObjectBoxLength];
        for (var i = 0; i < decoded.Length; i++)
            decoded[i] = (byte)(raw[i] ^ 0x1F);

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(decoded.ToArray())).Replace("-", string.Empty);
        return string.Equals(digest, FreeFire1622ArmV7ObjectBoxSha256, StringComparison.Ordinal);
    }

    private void TryResolveFreeFire1622ArmV7ObjectBox()
    {
        if (il2cpp_vm_object_box != 0
            || _appContext.InstructionSet is not ArmV7InstructionSet
            || !_appContext.Binary.is32Bit
            || !_appContext.Binary.IsLittleEndian
            || _appContext.MetadataVersion != 24.1f
            || !_appContext.Binary.TryMapVirtualAddressToRaw(
                FreeFire1622ArmV7ObjectBoxAddress, out var rawOffset))
            return;

        var binary = _appContext.Binary;
        if (rawOffset < 0 || rawOffset > binary.RawLength - FreeFire1622ArmV7ObjectBoxLength)
            return;

        var raw = binary.GetRawBinaryContent().Slice(
            (int)rawOffset, FreeFire1622ArmV7ObjectBoxLength);
        if (!MatchesFreeFire1622ArmV7ObjectBoxFingerprint(
                _appContext.MetadataVersion,
                isArmV7: true,
                binary.IsLittleEndian,
                FreeFire1622ArmV7ObjectBoxAddress,
                raw))
            return;

        // KeyFunctionRecovery already lowers il2cpp_vm_object_box to the
        // managed IL 'box' opcode. Register only after validating the exact
        // exidx-bounded native body from the pinned game profile.
        il2cpp_vm_object_box = FreeFire1622ArmV7ObjectBoxAddress;
        Logger.InfoNewline(
            $"[FFNOVA_ARMV7_OBJECT_BOX] Resolved il2cpp_vm_object_box=0x{il2cpp_vm_object_box:X}; "
            + $"length={FreeFire1622ArmV7ObjectBoxLength}; decodedSha256={FreeFire1622ArmV7ObjectBoxSha256}; "
            + "profile=Unity2018.4/metadata24.1/ARMv7/little-endian.");
    }

    protected override void AttemptInstructionAnalysisAfterThunkResolution()
    {
        base.AttemptInstructionAnalysisAfterThunkResolution();
        TryResolveFreeFire1622ArmV7ObjectBox();
        if (SzArrayNew != 0 || !_appContext.Binary.is32Bit || _appContext.MetadataVersion != 24.1f)
            return;

        var evidence = new List<(ulong MethodPointer, ulong[] CallTargets)>();
        var visitedMethods = new HashSet<ulong>();
        foreach (var (@namespace, typeName, methodName) in ArrayNewSpecificAnchors)
        {
            var type = ReflectionCache.GetType(typeName, @namespace);
            var methods = type?.Methods?
                .Where(method => method.Name == methodName && method.MethodPointer != 0)
                .ToArray() ?? [];

            foreach (var method in methods)
            {
                if (!visitedMethods.Add(method.MethodPointer))
                    continue;
                var bytes = ArmV7Utils.TryGetMethodBodyBytesFast(
                    _appContext, method.MethodPointer, isCAGen: false);
                if (bytes.Length == 0)
                {
                    Logger.VerboseNewline(
                        $"Skipping array-new anchor {typeName}::{methodName} at 0x{method.MethodPointer:X}: " +
                        "no trustworthy native method boundary.");
                    continue;
                }

                var body = ArmV7Utils.Decode(_appContext, method.MethodPointer, bytes);
                var candidateTargets = body
                    .Where(instruction => !instruction.IsSkippedData
                        && (instruction.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX))
                    .Select(instruction => GetTarget(instruction, method.MethodPointer))
                    .Where(target => target != 0)
                    .Distinct()
                    .ToArray();
                var verifiedTargets = candidateTargets
                    .SelectMany(target => Enumerable.Repeat(
                        target, CountArrayNewSpecificPatterns(body, method.MethodPointer, target)))
                    .ToArray();

                if (verifiedTargets.Length > 0)
                    evidence.Add((method.MethodPointer, verifiedTargets));

                Logger.VerboseNewline(
                    $"ARMv7 array-new anchor {typeName}::{methodName} at 0x{method.MethodPointer:X}: " +
                    $"{verifiedTargets.Length} class/length/result-use pattern(s) from {bytes.Length}-byte body.");
            }
        }

        var candidate = SelectCorroboratedArrayNewSpecificCandidate(evidence);
        if (candidate == 0)
        {
            Logger.VerboseNewline(
                "ARMv7 SzArrayNew not identified: no single target was proven by three independent " +
                "COWGameEntry methods.");
            return;
        }

        var helperBody = ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(
            _appContext, candidate, managed: false, count: 16);
        var corroboratingAnchors = evidence
            .Where(item => item.CallTargets.Contains(candidate))
            .ToArray();
        var allocationPatterns = corroboratingAnchors
            .Sum(item => item.CallTargets.Count(target => target == candidate));
        var fileBacked = IsFileBackedObjectNewTarget(candidate);
        var firstMnemonic = helperBody.FirstOrDefault()?.Mnemonic;
        var opaqueButCorroborated = CanAcceptOpaqueArrayNewSpecificCandidate(
            candidate, corroboratingAnchors.Length, allocationPatterns,
            helperBody.Count, firstMnemonic, fileBacked);

        if (helperBody.Count < 4 && !opaqueButCorroborated)
        {
            Logger.WarnNewline(
                $"Rejected ARMv7 SzArrayNew candidate 0x{candidate:X}: decoded={helperBody.Count}; " +
                $"firstMnemonic={firstMnemonic ?? "<none>"}; anchors={corroboratingAnchors.Length}; " +
                $"allocationPatterns={allocationPatterns}; fileBacked={fileBacked}.");
            return;
        }

        SzArrayNew = candidate;
        Logger.InfoNewline(
            $"[MC2IL_ARMV7_SZARRAY_NEW] Resolved SzArrayNew=0x{candidate:X} from " +
            $"{corroboratingAnchors.Length} independent Free Fire 1.62.2 COWGameEntry methods and " +
            $"{allocationPatterns} verified array allocation patterns; helperDecoded={helperBody.Count}; " +
            $"opaqueAccepted={opaqueButCorroborated}.");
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
