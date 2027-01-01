using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;

namespace MC2IL.Core.Analysis;

// Recovers interface calls from GetInterfaceInvokeData which is usually inlined. that method scans klass->interfaceOffsets
// for the declaring interface, indexes the vtable with (entryOffset + slot), or falls back to a slow path
// helper when the scan fails.
public static class InterfaceDispatchRecovery
{
    private static bool ShouldTraceInterfaceDispatch(MethodAnalysisContext method)
    {
        var typeName = method.DeclaringType?.FullName;
        return typeName == "GCommon.ConfigDataManager" && method.Name == "ParseCSV"
            || typeName == "GCommon.UIEasyList"
                && method.Name is "PrepareQuickChildControllers" or "PrepareChildControllers"
            || typeName == "GCommon.UIBaseModel" && method.Name == "NotifyDataChanged"
            || typeName == "COW.UIAvatarBase" && method.Name == "InitAvatar"
            || typeName == "COW.UIProfileController" && method.Name == "InitAnimState";
    }
    // Unity 2018.4 / metadata 24.1 ARMv7 slow-path helper. Its 724-byte
    // function is XOR-0x1F encoded in the original .text image. The decoded
    // body resolves VirtualInvokeData for an interface slot and raises the
    // native "Attempt to access method ... on type ... failed" exception
    // when the receiver does not implement that interface.
    private const ulong ArmV7InterfaceInvokeSlowPathAddress = 0x0075BDEC;
    private const int ArmV7InterfaceInvokeSlowPathLength = 724;
    private const string ArmV7InterfaceInvokeSlowPathSha256 =
        "94BAEB7A09D850BB4728C3568DE356462867CED674AC10864D6E931722AF5EEE";

    internal static bool MatchesArmV7InterfaceInvokeSlowPathFingerprint(ReadOnlySpan<byte> encodedBytes)
    {
        if (encodedBytes.Length != ArmV7InterfaceInvokeSlowPathLength)
            return false;

        Span<byte> decoded = stackalloc byte[ArmV7InterfaceInvokeSlowPathLength];
        for (var i = 0; i < decoded.Length; i++)
            decoded[i] = (byte)(encodedBytes[i] ^ 0x1F);

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(decoded.ToArray())).Replace("-", string.Empty);
        return string.Equals(digest, ArmV7InterfaceInvokeSlowPathSha256, StringComparison.Ordinal);
    }

    internal static bool IsVerifiedArmV7InterfaceInvokeSlowPath(
        ApplicationAnalysisContext appContext, ulong target)
    {
        if (target != ArmV7InterfaceInvokeSlowPathAddress
            || appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f
            || !appContext.Binary.is32Bit)
            return false;

        var binary = appContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(target, out var rawOffset)
            || rawOffset < 0
            || rawOffset > binary.RawLength - ArmV7InterfaceInvokeSlowPathLength)
            return false;

        var raw = binary.GetRawBinaryContent().Slice(
            (int)rawOffset, ArmV7InterfaceInvokeSlowPathLength);
        return MatchesArmV7InterfaceInvokeSlowPathFingerprint(raw);
    }

    public static void Run(MethodAnalysisContext method)
    {
        var pointerSize = (method.AppContext.InstructionSet is ArmV7InstructionSet ? 4 : 8);
        var isArmV7 = pointerSize == 4
            && method.AppContext.InstructionSet is ArmV7InstructionSet
            && method.AppContext.MetadataVersion == 24.1f;
        // The original recognizer below describes the 64-bit layout. The ARMv7
        // path is enabled only for the fingerprinted Unity 2018.4 helper/layout.
        if (pointerSize != 8 && !isArmV7)
            return;

        var cfg = method.ControlFlowGraph!;

        var definitions = new Dictionary<LocalVariable, Instruction>();
        var allDefinitions = new Dictionary<LocalVariable, List<Instruction>>();
        var homeBlock = new Dictionary<Instruction, Block>();

        foreach (var block in cfg.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                homeBlock[instruction] = block;
                if (instruction.Destination is LocalVariable destination)
                {
                    definitions[destination] = instruction;
                    if (!allDefinitions.TryGetValue(destination, out var destinationDefinitions))
                        allDefinitions[destination] = destinationDefinitions = [];
                    destinationDefinitions.Add(instruction);
                }
            }
        }

        var changed = false;

        foreach (var block in cfg.Blocks.ToList())
        {
            foreach (var instruction in block.Instructions.ToList())
            {
                if (instruction.OpCode is not (OpCode.IndirectCall or OpCode.IndirectJump))
                    continue;

                if (MatchDispatch(method, instruction, definitions, allDefinitions, homeBlock) is not { } match)
                    continue;

                RewriteDispatch(method, instruction, block, match, definitions);
                // The resolved managed interface call replaces both outcomes of the
                // native lookup: it performs the receiver null check and CLR interface
                // dispatch (including the mismatch exception). Excise the old lookup for
                // both Phi and split-local forms, but only when the closed-region,
                // side-effect, escape, and dead-merge-Phi proofs all succeed.
                if (match.Merge != null)
                    TryExciseLookup(method, cfg, match, definitions, homeBlock);
                changed = true;
            }
        }

        if (changed)
            DeadCodeEliminator.Run(method);
    }

    private const int InvokeDataShift = 4; // sizeof(VirtualInvokeData) == 16

    private record struct Match(
        MethodAnalysisContext Resolved,
        LocalVariable InvokeDataLocal,
        Instruction? InvokeDataPhi,
        Block Merge,
        Instruction SlowCall,
        LocalVariable KlassLocal,
        int MethodInfoOffset,
        int MethodPointerOffset);

    // The original Unity 2018.4 ARMv7 VirtualInvokeData layout is
    // { MethodInfo* method; Il2CppMethodPointer methodPtr; }.
    // The AArch64 layout handled by the older matcher is { methodPtr; method; }.
    // Determine the companion MethodInfo offset from the observed indirect-call load.
    internal static bool TryResolveVirtualInvokeDataOffsets(
        bool isArmV7, int pointerSize, long observedMethodPointerOffset,
        out int methodInfoOffset, out int methodPointerOffset)
    {
        methodInfoOffset = -1;
        methodPointerOffset = -1;

        if (isArmV7 && pointerSize == 4 && observedMethodPointerOffset == 0)
        {
            // Confirmed by the game's native sequence:
            // ldr r3, [VirtualInvokeData+0]; ldr r2, [VirtualInvokeData+4];
            // blx r3, while the MethodInfo at +4 is passed in the hidden ABI slot.
            methodPointerOffset = 0;
            methodInfoOffset = 4;
            return true;
        }

        if (!isArmV7 && pointerSize == 8 && observedMethodPointerOffset == 0)
        {
            methodPointerOffset = 0;
            methodInfoOffset = 8;
            return true;
        }

        return false;
    }

    private static Match? MatchDispatch(
        MethodAnalysisContext method,
        Instruction dispatch,
        Dictionary<LocalVariable, Instruction> definitions,
        IReadOnlyDictionary<LocalVariable, List<Instruction>> allDefinitions,
        Dictionary<Instruction, Block> homeBlock)
    {
        void Trace(string stage, string details)
        {
            if (ShouldTraceInterfaceDispatch(method))
                Console.WriteLine($"[FFNOVA_INTERFACE_MATCH] stage={stage}; dispatch={dispatch}; {details}");
        }

        if (dispatch.Operands.Count == 0)
        {
            Trace("EMPTY_DISPATCH", "no operands");
            return null;
        }

        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
        var isArmV7 = pointerSize == 4;
        var invokeDataShift = isArmV7 ? 3 : 4;
        var invokeDataSize = 1L << invokeDataShift;

        // The call target loads VirtualInvokeData::methodPtr, separately or folded in.
        var targetLoad = dispatch.Operands[0] switch
        {
            MemoryOperand folded => folded,
            LocalVariable target when Definition(definitions, target) is { OpCode: OpCode.Move, Operands: [_, MemoryOperand loaded] } => loaded,
            _ => default(MemoryOperand?)
        };

        if (targetLoad is not { Index: null, Scale: 0, Base: LocalVariable invokeData } methodPointerLoad
            || !TryResolveVirtualInvokeDataOffsets(
                isArmV7, pointerSize, methodPointerLoad.Addend,
                out var methodInfoOffset, out var methodPointerOffset))
        {
            Trace("TARGET_LOAD_SHAPE", $"operand0={dispatch.Operands[0]}; definition={(dispatch.Operands[0] is LocalVariable localTarget && Definition(definitions, localTarget) is { } targetDefinition ? targetDefinition.ToString() : "<none>")}; extracted={targetLoad}; pointerSize={pointerSize}; isArmV7={isArmV7}");
            return null;
        }

        Instruction? invokeDataPhi = null;
        Block merge;
        Instruction? slowCall;
        Instruction? vtableEntry;

        if (Definition(definitions, invokeData) is
            { OpCode: OpCode.Phi, Operands: [_, LocalVariable first, LocalVariable second] } phi)
        {
            var firstDefinition = Definition(definitions, first);
            var secondDefinition = Definition(definitions, second);

            slowCall = firstDefinition is { OpCode: OpCode.Call }
                ? firstDefinition
                : secondDefinition is { OpCode: OpCode.Call } ? secondDefinition : null;
            vtableEntry = ReferenceEquals(slowCall, firstDefinition) ? secondDefinition : firstDefinition;
            invokeDataPhi = phi;
            if (!homeBlock.TryGetValue(phi, out merge))
                return null;
        }
        else
        {
            // The Free Fire 1.62.2 ARMv7 code often assigns VirtualInvokeData* to
            // the same physical-register local in two exclusive branches: the slow
            // GetInterfaceInvokeData helper and the inlined klass->vtable calculation.
            // It does not always create the Phi that the AArch64 path uses.
            if (!isArmV7 || !TryMatchArmV7SplitPathDefinitions(
                    invokeData, allDefinitions, homeBlock, homeBlock[dispatch],
                    out slowCall, out vtableEntry))
            {
                var candidateText = allDefinitions.TryGetValue(invokeData, out var candidates)
                    ? string.Join(" || ", candidates.Select(candidate =>
                        $"B{(homeBlock.TryGetValue(candidate, out var candidateBlock) ? candidateBlock.ID : -1)}:{candidate}; dest={candidate.Destination}; operands={string.Join(",", candidate.Operands)}"))
                    : "<no-definitions>";
                Trace("SPLIT_PATH", $"invokeData={invokeData}; dispatchBlock=B{homeBlock[dispatch].ID}; definitions={candidateText}");
                return null;
            }
            merge = homeBlock[dispatch];
        }

        // The ARMv7 slow path must be the exact Unity 2018.4 helper from the
        // original game image. Other call targets are not treated as interface lookup.
        if (slowCall is not { OpCode: OpCode.Call, Operands.Count: >= 5, Operands: [Immediate slowTarget, ..] })
        {
            Trace("SLOW_CALL_SHAPE", $"slowCall={slowCall}");
            return null;
        }
        if (isArmV7 && !IsVerifiedArmV7InterfaceInvokeSlowPath(method.AppContext, slowTarget.UnsignedValue))
        {
            Trace("SLOW_CALL_FINGERPRINT", $"target=0x{slowTarget.UnsignedValue:X}; instruction={slowCall}");
            return null;
        }

        var declaringInterface = ResolveInterfaceType(slowCall.Operands[3], definitions);
        if (declaringInterface == null
            || declaringInterface is RuntimeMethodInfoAnalysisContext
            || !(declaringInterface is GenericInstanceTypeAnalysisContext { GenericType.IsInterface: true }
                || declaringInterface.IsInterface))
        {
            Trace("INTERFACE_TYPE", $"operand={slowCall.Operands[3]}; localType={(slowCall.Operands[3] as LocalVariable)?.Type?.GetType().Name}:{(slowCall.Operands[3] as LocalVariable)?.Type?.FullName}; resolved={declaringInterface?.GetType().Name}:{declaringInterface?.FullName}");
            return null;
        }

        var slotValue = ResolveSlotArgument(slowCall.Operands[4], definitions);
        if (slotValue is not { } slot || slot < 0 || slot > ushort.MaxValue)
        {
            Trace("SLOT", $"operand={slowCall.Operands[4]}; resolved={slotValue}");
            return null;
        }

        // Unity 2018.4 ARMv7 uses 8-byte VirtualInvokeData entries and a 0xC0
        // vtable base. The call-site often folds (slot * 8) into the final
        // immediate, e.g. 0xD0 for slot 2 and 0xE8 for slot 5.
        var vtableOffset = isArmV7
            ? 0xC0
            : Il2CppClassUsefulOffsets.GetVtableOffset(method.AppContext.MetadataVersion, is32Bit: false);
        var klassLocal = isArmV7
            ? MatchArmV7VTableEntryChain(definitions, vtableEntry, slot, vtableOffset, invokeDataShift, invokeDataSize)
            : MatchVTableEntryChain(definitions, vtableEntry, slot, vtableOffset);
        if (klassLocal == null)
        {
            Trace("VTABLE_CHAIN", $"vtableEntry={vtableEntry}; slowCall={slowCall}; slot={slot}; definitions={string.Join(" || ", definitions.Where(pair => ReferenceEquals(pair.Value, vtableEntry) || pair.Value.OpCode is OpCode.Add or OpCode.ShiftLeft or OpCode.Move).Take(20).Select(pair => $"{pair.Key}={pair.Value}"))}");
            return null;
        }

        if (ResolveInterfaceSlot(declaringInterface, slot) is not { } resolved)
        {
            Trace("INTERFACE_SLOT", $"interface={declaringInterface.FullName}; slot={slot}; generic={declaringInterface.GetType().Name}");
            return null;
        }
        Trace("MATCHED", $"interface={declaringInterface.FullName}; slot={slot}; method={resolved.FullNameWithSignature}; invokeData={invokeData}; klass={klassLocal}; slowCall={slowCall}; fastEntry={vtableEntry}");

        return new Match(
            resolved, invokeData, invokeDataPhi, merge, slowCall, klassLocal,
            methodInfoOffset, methodPointerOffset);
    }

    internal static bool TryMatchArmV7SplitPathDefinitions(
        LocalVariable invokeData,
        IReadOnlyDictionary<LocalVariable, List<Instruction>> allDefinitions,
        Dictionary<Instruction, Block> homeBlock,
        Block dispatchBlock,
        out Instruction slowCall,
        out Instruction vtableEntry)
    {
        slowCall = null!;
        vtableEntry = null!;

        if (!allDefinitions.TryGetValue(invokeData, out var definitions) || definitions.Count != 2)
            return false;

        var slowCalls = definitions.Where(instruction =>
            instruction.OpCode == OpCode.Call
            && ReferenceEquals(instruction.Destination, invokeData)
            && instruction.Operands.Count >= 5
            && instruction.Operands[0] is Immediate target
            && target.UnsignedValue == ArmV7InterfaceInvokeSlowPathAddress).ToArray();
        var vtableEntries = definitions.Where(instruction =>
            instruction.OpCode == OpCode.Add
            && ReferenceEquals(instruction.Destination, invokeData)
            && instruction.Operands is [LocalVariable, _, Immediate]).ToArray();

        if (slowCalls.Length != 1 || vtableEntries.Length != 1)
            return false;

        slowCall = slowCalls[0];
        vtableEntry = vtableEntries[0];
        if (!homeBlock.TryGetValue(slowCall, out var slowBlock)
            || !homeBlock.TryGetValue(vtableEntry, out var fastBlock)
            || slowBlock == fastBlock
            || !CanReachBefore(slowBlock, dispatchBlock, fastBlock)
            || !CanReachBefore(fastBlock, dispatchBlock, slowBlock))
            return false;

        return true;
    }

    private static bool CanReachBefore(Block start, Block target, Block forbidden)
    {
        var visited = new HashSet<Block>();
        var pending = new Queue<Block>();
        var reachedTarget = false;
        pending.Enqueue(start);

        while (pending.Count > 0)
        {
            var current = pending.Dequeue();
            if (!visited.Add(current))
                continue;
            // Stop each path at the merge. A later loop iteration may legitimately
            // visit the other definition block, but no pre-merge path may reach it.
            if (current == target)
            {
                reachedTarget = true;
                continue;
            }
            if (current == forbidden)
                return false;
            foreach (var successor in current.Successors)
                pending.Enqueue(successor);
        }

        return reachedTarget;
    }

    private static TypeAnalysisContext? ResolveInterfaceType(
        IOperand operand, Dictionary<LocalVariable, Instruction> definitions)
    {
        var visited = new HashSet<LocalVariable>();
        while (operand is LocalVariable local && visited.Add(local))
        {
            // A metadata value may be copied through an ABI/register local whose
            // final defining instruction is a memory load. The type fixpoint still
            // attaches the verified Il2CppClass<T>* context to that local. Prefer
            // that typed runtime-class fact before abandoning the copy chain.
            if (local.Type is RuntimeClassTypeAnalysisContext runtimeClassLocal)
            {
                operand = runtimeClassLocal;
                break;
            }

            if (Definition(definitions, local) is not { OpCode: OpCode.Move, Operands: [_, var source] })
                return null;
            operand = source;
        }

        if (operand is not TypeAnalysisContext type)
            return null;

        // A runtime Il2CppClass<T>* is represented by RuntimeClassTypeAnalysisContext.
        // Interface dispatch needs the represented managed interface, not the wrapper handle.
        var wrapperDepth = 0;
        while (type is RuntimeClassTypeAnalysisContext runtimeClass && wrapperDepth++ < 4)
            type = runtimeClass.RepresentedType;

        return type;
    }

    private static int? ResolveSlotArgument(
        IOperand operand, Dictionary<LocalVariable, Instruction> definitions)
    {
        if (operand is Immediate immediate)
            return immediate.Value is >= 0 and <= ushort.MaxValue ? (int)immediate.Value : null;

        if (operand is LocalVariable local
            && ChaseCopies(definitions, local) is { OpCode: OpCode.Move, Operands: [_, Immediate slot] }
            && slot.Value is >= 0 and <= ushort.MaxValue)
            return (int)slot.Value;

        return null;
    }

    private static LocalVariable? MatchArmV7VTableEntryChain(
        Dictionary<LocalVariable, Instruction> definitions,
        Instruction? vtableEntry, int slot, int vtableOffset,
        int invokeDataShift, long invokeDataSize)
    {
        if (vtableEntry is not { OpCode: OpCode.Add, Operands: [_, LocalVariable baseAndShift, Immediate foldedOffset] }
            || foldedOffset.Value != vtableOffset + slot * invokeDataSize
            || ChaseCopies(definitions, baseAndShift) is not
                { OpCode: OpCode.Add, Operands: [_, LocalVariable left, LocalVariable right] })
            return null;

        var leftIsKlass = IsClassPointerLoad(left, definitions);
        var rightIsKlass = IsClassPointerLoad(right, definitions);
        if (leftIsKlass == rightIsKlass)
            return null;

        var klass = leftIsKlass ? left : right;
        var shiftedOffset = leftIsKlass ? right : left;

        if (!IsClassPointerLoad(klass, definitions)
            || ChaseCopies(definitions, shiftedOffset) is not
                { OpCode: OpCode.ShiftLeft, Operands: [_, LocalVariable index, Immediate shift] }
            || shift.Value != invokeDataShift
            || ChaseCopies(definitions, index) is not
                { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Base: not null, Index: null, Scale: 0, Addend: 4 }] })
            return null;

        return klass;
    }

    private static bool IsClassPointerLoad(
        LocalVariable local, Dictionary<LocalVariable, Instruction> definitions)
        => Definition(definitions, local) is
            { OpCode: OpCode.Move, Operands: [_, MemoryOperand
                { Base: LocalVariable, Index: null, Scale: 0, Addend: 0 }] };

    private static LocalVariable? MatchVTableEntryChain(Dictionary<LocalVariable, Instruction> definitions,
        Instruction? vtableEntry, int slot, int vtableOffset)
    {
        // AArch64 commonly computes (klass + (entryOffset << 4)) + vtableOffset.
        // Normalize this reassociation to the same operands as klass + ((entryOffset << 4) + offset).
        if (vtableEntry is { OpCode: OpCode.Add, Operands: [_, LocalVariable inner, Immediate finalOffset] }
            && finalOffset.Value == vtableOffset
            && ChaseCopies(definitions, inner) is { OpCode: OpCode.Add, Operands: [_, LocalVariable klass, LocalVariable shift] }
            && ChaseCopies(definitions, shift) is { OpCode: OpCode.ShiftLeft })
        {
            return MatchEntryIndex(definitions, klass, shift, slot);
        }

        if (vtableEntry is not { OpCode: OpCode.Add, Operands: [_, LocalVariable addLeft, LocalVariable addRight] })
            return null;

        var (klassCandidate, sum) = Definition(definitions, addRight) is { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Index: null, Scale: 0, Addend: 0 }] }
            ? (addRight, addLeft)
            : (addLeft, addRight);

        if (Definition(definitions, klassCandidate) is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Index: null, Scale: 0, Addend: 0, Base: LocalVariable }] })
            return null;

        if (ChaseCopies(definitions, sum) is not { OpCode: OpCode.Add, Operands: [_, LocalVariable shifted, Immediate offset] }
            || offset.Value != vtableOffset)
            return null;

        return MatchEntryIndex(definitions, klassCandidate, shifted, slot);
    }

    private static LocalVariable? MatchEntryIndex(Dictionary<LocalVariable, Instruction> definitions,
        LocalVariable klassCandidate, LocalVariable shifted, int slot)
    {
        if (Definition(definitions, klassCandidate) is not { OpCode: OpCode.Move,
                Operands: [_, MemoryOperand { Index: null, Scale: 0, Addend: 0, Base: LocalVariable }] }
            || ChaseCopies(definitions, shifted) is not { OpCode: OpCode.ShiftLeft, Operands: [_, LocalVariable index, Immediate { Value: InvokeDataShift }] })
            return null;

        var entryOffset = ChaseCopies(definitions, index);

        if (entryOffset is { OpCode: OpCode.Add, Operands: [_, LocalVariable beforeSlot, Immediate slotAddend] })
        {
            if (slotAddend.Value != slot)
                return null;

            entryOffset = ChaseCopies(definitions, beforeSlot);
        }
        else if (slot != 0)
            return null;

        if (entryOffset is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Base: not null }] })
            return null;

        return klassCandidate;
    }

    private static Instruction? Definition(Dictionary<LocalVariable, Instruction> definitions, LocalVariable local)
        => definitions.TryGetValue(local, out var definition) ? definition : null;

    private static Instruction? ChaseCopies(Dictionary<LocalVariable, Instruction> definitions, LocalVariable local)
    {
        var visited = new HashSet<LocalVariable>();

        while (visited.Add(local))
        {
            if (Definition(definitions, local) is not { } definition)
                return null;

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
            {
                local = source;
                continue;
            }

            return definition;
        }

        return null;
    }

    private static MethodAnalysisContext? ResolveInterfaceSlot(TypeAnalysisContext declaringInterface, int slot)
    {
        if (declaringInterface is GenericInstanceTypeAnalysisContext genericInstance)
        {
            var baseMethod = genericInstance.GenericType.Methods.FirstOrDefault(m => m.Definition?.slot == slot);
            return baseMethod == null ? null : new ConcreteGenericMethodAnalysisContext(baseMethod, genericInstance.GenericArguments, []);
        }

        return declaringInterface.Methods.FirstOrDefault(m => m.Definition?.slot == slot);
    }

    private static void RewriteDispatch(MethodAnalysisContext method, Instruction dispatch, Block block, Match match, Dictionary<LocalVariable, Instruction> definitions)
    {
        var resolved = match.Resolved;
        var callingConventions = resolved.AppContext.InstructionSet.CallingConventionResolver;
        var isTailCall = dispatch.OpCode == OpCode.IndirectJump;

        // an IndirectJump's return register operand is a stale use rather than a return slot, so rebuild from scratch
        if (isTailCall)
        {
            var operands = new List<IOperand> { resolved };

            if (!resolved.IsVoid)
                operands.Add(new LocalVariable("interfaceTailCallResult", callingConventions?.ReturnRegister(resolved) ?? new Register(null, "rax")));

            operands.AddRange(dispatch.Operands.Skip(2));
            dispatch.SetOperands(operands);
        }
        else
        {
            if (resolved.IsVoid)
                dispatch.RemoveOperandAt(1);

            dispatch.SetOperand(0, resolved);
        }

        dispatch.OpCode = resolved.IsVoid ? OpCode.CallVoid : OpCode.Call;
        dispatch.NullCheckReceiver = true;
        callingConventions?.RemapRawArguments(dispatch, resolved, method);

        // The hidden MethodInfo and methodPtr fields have opposite order in the
        // verified Unity 2018.4 ARMv7 layout versus the AArch64 layout.
        // A tail call's target register can also appear as a stale argument.
        var assembly = resolved.DeclaringType?.DeclaringAssembly ?? method.DeclaringType?.DeclaringAssembly;
        for (var i = 1; i < dispatch.Operands.Count; i++)
        {
            if (dispatch.Operands[i] is not LocalVariable argument
                || Definition(definitions, argument) is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Index: null, Scale: 0, Base: LocalVariable loadBase } load] }
                || !ReferenceEquals(loadBase, match.InvokeDataLocal))
                continue;

            if (load.Addend == match.MethodInfoOffset && assembly != null)
                dispatch.SetOperand(i, new RuntimeMethodInfoAnalysisContext(resolved, assembly));
            else if (load.Addend == match.MethodPointerOffset)
                dispatch.SetOperand(i, new Immediate(0));
        }

        if (isTailCall)
        {
            var returnOperands = !method.IsVoid && !resolved.IsVoid
                ? new List<IOperand> { dispatch.Operands[1] }
                : [];

            block.AddInstruction(new Instruction(-1, OpCode.Return, returnOperands));
            block.CalculateBlockType();
        }
    }

    // Bailing here is fine, it just leaves the (already resolved) call with dead lookup around it
    private static void TryExciseLookup(
        MethodAnalysisContext method,
        ISILControlFlowGraph cfg,
        Match match,
        Dictionary<LocalVariable, Instruction> definitions,
        Dictionary<Instruction, Block> homeBlock)
    {
        void Trace(string stage, string details)
        {
            if (ShouldTraceInterfaceDispatch(method))
                Console.WriteLine(
                    $"[FFNOVA_INTERFACE_EXCISE] stage={stage}; slow={match.SlowCall}; merge=B{match.Merge.ID}; {details}");
        }

        var merge = match.Merge;

        if (!homeBlock.TryGetValue(match.SlowCall, out var slowBlock))
        {
            Trace("SLOW_BLOCK", "slow helper has no CFG block");
            return;
        }

        if (Definition(definitions, match.KlassLocal) is not { } klassDefinition
            || !homeBlock.TryGetValue(klassDefinition, out var head) || head == merge)
        {
            Trace("HEAD", $"klass={match.KlassLocal}; klassDefinition={Definition(definitions, match.KlassLocal)}");
            return;
        }

        if (!TryCollectRegion(cfg, head, merge, out var region))
        {
            Trace("REGION_COLLECTION", $"head=B{head.ID}; slowBlock=B{slowBlock.ID}; blocks={cfg.Blocks.Count}");
            return;
        }
        if (!region.Contains(slowBlock))
        {
            Trace("SLOW_NOT_IN_REGION", $"head=B{head.ID}; slowBlock=B{slowBlock.ID}; region={string.Join(",", region.Select(block => block.ID))}");
            return;
        }

        if (!RegionIsSideEffectFree(region, match.SlowCall))
        {
            var sideEffects = region.SelectMany(block => block.Instructions)
                .Where(instruction => !ReferenceEquals(instruction, match.SlowCall))
                .Where(instruction => instruction.OpCode is OpCode.Call or OpCode.CallVoid
                    or OpCode.IndirectCall or OpCode.IndirectJump or OpCode.Newobj
                    or OpCode.Throw or OpCode.Return)
                .Select(instruction => instruction.ToString())
                .Take(12);
            Trace("SIDE_EFFECTS", string.Join(" || ", sideEffects));
            return;
        }

        if (AnyValueEscapes(cfg, region, merge))
        {
            Trace("VALUE_ESCAPES", $"region={string.Join(",", region.Select(block => block.ID))}");
            return;
        }

        if (!MergePhisAreDead(cfg, merge, match.MethodInfoOffset, match.MethodPointerOffset, method.AppContext.Binary.PointerSizeBytes, out var removable))
        {
            var phis = merge.Instructions.Where(instruction => instruction.OpCode == OpCode.Phi)
                .Select(instruction => instruction.ToString());
            Trace("MERGE_PHIS_LIVE", string.Join(" || ", phis.Take(12)));
            return;
        }

        Trace("REGION_REMOVED", $"head=B{head.ID}; region={string.Join(",", region.Select(block => block.ID))}; removable={removable.Count}");

        foreach (var instruction in removable)
        {
            instruction.OpCode = OpCode.Nop;
            instruction.SetOperands();
        }

        // The managed interface call supplies the receiver check. Once lookup is removed,
        // its count and class reads may die when no other instruction consumes them.
        var klassRead = Definition(definitions, match.KlassLocal);
        var lookupLoads = new HashSet<Instruction>(head.Instructions.Where(instruction => instruction == klassRead
            || instruction is { OpCode: OpCode.Move, Destination: LocalVariable,
                Operands: [_, MemoryOperand { Base: LocalVariable loadBase, Index: null, Scale: 0 }] }
                && loadBase == match.KlassLocal));

        foreach (var successor in head.Successors)
            successor.Predecessors.Remove(head);
        head.Successors.Clear();
        head.Successors.Add(merge);

        var terminator = head.Instructions[^1];
        if (terminator.OpCode is OpCode.Jump or OpCode.ConditionalJump)
        {
            terminator.OpCode = OpCode.Jump;
            terminator.SetOperands(merge);
        }
        else
            head.AddInstruction(new Instruction(-1, OpCode.Jump, merge));

        head.CalculateBlockType();

        merge.Predecessors.RemoveAll(region.Contains);
        merge.Predecessors.Add(head);

        foreach (var block in region)
        {
            foreach (var successor in block.Successors)
                successor.Predecessors.Remove(block);
            foreach (var predecessor in block.Predecessors)
                predecessor.Successors.Remove(block);

            block.Successors.Clear();
            block.Predecessors.Clear();
            cfg.Blocks.Remove(block);
        }
        DeadCodeEliminator.Run(cfg, lookupLoads);
    }

    // The region has to be closed, so nothing else may enter or leave it
    private static bool TryCollectRegion(ISILControlFlowGraph cfg, Block head, Block merge, out HashSet<Block> region)
    {
        region = [];

        var queue = new Queue<Block>(merge.Predecessors);

        while (queue.Count > 0)
        {
            var block = queue.Dequeue();

            if (block == head)
                continue;

            if (block == merge || block == cfg.EntryBlock || block == cfg.ExitBlock || region.Count > 64)
                return false;

            if (!region.Add(block))
                continue;

            foreach (var predecessor in block.Predecessors)
                queue.Enqueue(predecessor);
        }

        if (region.Count == 0)
            return false;

        var collected = region;
        foreach (var block in collected)
        {
            if (block.Predecessors.Any(p => p != head && !collected.Contains(p)))
                return false;
            if (block.Successors.Any(s => s != merge && !collected.Contains(s)))
                return false;
        }

        // we rewrite the head's terminator, so it can't branch anywhere else
        return head.Successors.All(s => s == merge || collected.Contains(s));
    }

    private static bool RegionIsSideEffectFree(HashSet<Block> region, Instruction slowCall)
    {
        foreach (var block in region)
        {
            foreach (var instruction in block.Instructions)
            {
                if (ReferenceEquals(instruction, slowCall))
                    continue;

                var harmless = instruction.OpCode switch
                {
                    OpCode.Nop or OpCode.Jump or OpCode.ConditionalJump or OpCode.Phi => true,
                    OpCode.Move or OpCode.Add or OpCode.Subtract or OpCode.Multiply or OpCode.Divide or OpCode.DivideUnsigned
                        or OpCode.Modulo or OpCode.ModuloUnsigned
                        or OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned
                        or OpCode.And or OpCode.Or or OpCode.Xor
                        or OpCode.Not or OpCode.Negate
                        or (>= OpCode.CheckEqual and <= OpCode.CheckLessOrEqualUnsigned)
                        => instruction.Destination is LocalVariable,
                    _ => false,
                };

                if (!harmless)
                    return false;
            }
        }

        return true;
    }

    // Merge phis are exempt, their deadness gets checked separately
    private static bool AnyValueEscapes(ISILControlFlowGraph cfg, HashSet<Block> region, Block merge)
    {
        var regionDefs = new HashSet<LocalVariable>();
        foreach (var block in region)
            foreach (var instruction in block.Instructions)
                if (instruction.Destination is LocalVariable destination)
                    regionDefs.Add(destination);

        foreach (var block in cfg.Blocks)
        {
            if (region.Contains(block))
                continue;

            foreach (var instruction in block.Instructions)
            {
                if (instruction.OpCode == OpCode.Phi && block == merge)
                    continue;

                if (Uses(instruction, regionDefs))
                    return true;
            }
        }

        return false;
    }

    // They may only feed loads off the VirtualInvokeData pointer, which must themselves be dead
    // A VirtualInvokeData pointer can be copied through one or more SSA locals
    // before its two ABI fields are loaded. Accept only transparent Move aliases
    // and pointer-sized reads of methodPtr/MethodInfo at the verified offsets.
    // Any arithmetic, call, indexed memory access, or unrelated field read keeps
    // the merged value live and prevents excision.
    internal static bool TryCollectDeadVirtualInvokeDataMoveChain(
        LocalVariable root,
        IReadOnlyDictionary<LocalVariable, List<Instruction>> useSites,
        int methodPointerOffset,
        int methodInfoOffset,
        int pointerSize,
        out List<Instruction> removable)
    {
        removable = [];
        var visitedLocals = new HashSet<LocalVariable>();
        var removableSet = new HashSet<Instruction>();
        var pending = new Queue<LocalVariable>();
        pending.Enqueue(root);

        while (pending.Count > 0)
        {
            var current = pending.Dequeue();
            if (!visitedLocals.Add(current)
                || !useSites.TryGetValue(current, out var uses))
                continue;

            foreach (var use in uses)
            {
                if (!removableSet.Add(use))
                    continue;

                if (use is not
                    {
                        OpCode: OpCode.Move,
                        Destination: LocalVariable destination,
                        Operands.Count: 2
                    }
                    || !ReferenceEquals(use.Operands[0], destination))
                    return false;

                switch (use.Operands[1])
                {
                    case LocalVariable alias when ReferenceEquals(alias, current):
                        pending.Enqueue(destination);
                        break;

                    case MemoryOperand memory
                        when ReferenceEquals(memory.Base, current)
                            && memory.Index == null
                            && memory.Scale == 0
                            && (memory.Addend == methodPointerOffset
                                || memory.Addend == methodInfoOffset)
                            && use.MemoryAccessSize == pointerSize:
                        pending.Enqueue(destination);
                        break;

                    default:
                        return false;
                }
            }
        }

        removable = removableSet.ToList();
        return true;
    }

    private static bool MergePhisAreDead(
        ISILControlFlowGraph cfg,
        Block merge,
        int methodPointerOffset,
        int methodInfoOffset,
        int pointerSize,
        out List<Instruction> removable)
    {
        removable = [];

        var useSites = new Dictionary<LocalVariable, List<Instruction>>();
        foreach (var block in cfg.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                foreach (var used in UsedLocals(instruction))
                {
                    if (!useSites.TryGetValue(used, out var sites))
                        useSites[used] = sites = [];
                    sites.Add(instruction);
                }
            }
        }

        foreach (var phi in merge.Instructions)
        {
            if (phi.OpCode != OpCode.Phi)
                continue;

            if (phi.Operands[0] is not LocalVariable phiDest
                || !TryCollectDeadVirtualInvokeDataMoveChain(
                    phiDest,
                    useSites,
                    methodPointerOffset,
                    methodInfoOffset,
                    pointerSize,
                    out var chain))
                return false;

            removable.AddRange(chain);
            removable.Add(phi);
        }

        removable = removable.Distinct().ToList();
        return true;
    }

    private static bool Uses(Instruction instruction, HashSet<LocalVariable> candidates)
        => UsedLocals(instruction).Any(candidates.Contains);

    private static IEnumerable<LocalVariable> UsedLocals(Instruction instruction)
    {
        for (var i = 0; i < instruction.Operands.Count; i++)
        {
            if (ReferenceEquals(instruction.Operands[i], instruction.Destination))
                continue;

            switch (instruction.Operands[i])
            {
                case LocalVariable local:
                    yield return local;
                    break;
                case AddressOf { Target: LocalVariable addressed }:
                    yield return addressed;
                    break;
                case MemoryOperand memory:
                    if (memory.Base is LocalVariable baseLocal)
                        yield return baseLocal;
                    if (memory.Index is LocalVariable indexLocal)
                        yield return indexLocal;
                    break;
            }
        }
    }
}
