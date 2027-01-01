using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

/// <summary>
/// Removes the IL2CPP runtime-metadata initialization guards the compiler emits near the top of
/// (almost) every method, plus il2cpp_runtime_class_init blocks.
/// </summary>
public static class MetadataInitGuardRemover
{
    private const string InitializeRuntimeMetadata = "il2cpp_codegen_initialize_runtime_metadata";
    private const string InitializeMethod = "il2cpp_codegen_initialize_method";
    private const string ClassInitExport = "il2cpp_runtime_class_init_export";
    private const string ClassInitActual = "il2cpp_runtime_class_init_actual";
    private const string ClassInitCodegen = "il2cpp_codegen_runtime_class_init";
    // Exact Unity 2018.4 / IL2CPP metadata 24.1 ARMv7 runtime-metadata
    // initializer used by the pinned Free Fire 1.62.2 binary. The helper is
    // stored with a byte-wise XOR 0x1F transform in .text.
    private const ulong ArmV7RuntimeMetadataInitializerAddress = 0x00765E50;
    private const int ArmV7RuntimeMetadataInitializerLength = 124;
    private const string ArmV7RuntimeMetadataInitializerSha256 =
        "A86A320A50A3F5CC479044A51116D470EF8642F09ED9823295E42718700BECB1";

    // The pinned Free Fire 1.62.2 IL2CPP Class::Init helper. Its original body is
    // byte-XOR-0x1F encoded in .text; after decoding, this fingerprint proves that
    // it consumes Il2CppClass* in r0 and internally checks has_cctor (+0xBF) and
    // cctor_finished (+0x70). It does NOT take cctor_finished as its second arg.
    private const ulong ArmV7ClassInitHelperAddress = 0x00775150;
    private const int ArmV7ClassInitHelperLength = 1044;
    private const string ArmV7ClassInitHelperSha256 =
        "34FAAFA921CB7142F51A964665016284212B8E8D30D381FAA88D17E23174B44E";

    // Generic-class initialization wrapper used by the original Free Fire
    // 1.62.2 codegen path. This 56-byte helper is also XOR-0x1F encoded and
    // performs metadata initialization before invoking the class cctor.
    private const ulong ArmV7GenericClassInitHelperAddress = 0x0075B2C8;
    private const int ArmV7GenericClassInitHelperLength = 56;
    private const string ArmV7GenericClassInitHelperSha256 =
        "21F319D94EBAFBEF88B6BD698445740442CB38135DC9411BA18E090FD559A1B0";

    // Byte holding Il2CppClass's bitfield, of which bit 0 is initialized_and_no_error.
    // TODO this is almost certainly not correct on every version... but which?
    private const long InitialisedFlagOffset64 = 0x135;
    private const long InitialisedFlagOffset32 = 0xBD;

    // Other Unity layouts expose the equivalent class-initialization state as cctor_finished.
    private const long CctorFinishedOffset64 = 0xE0;
    private const long CctorFinishedOffset32 = 0x74;

    // Offset of MethodInfo::rgctx_data
    private const long MethodRgctxOffset64 = 0x38;
    private const long MethodRgctxOffset32 = 0x1C;

    public static void Run(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        var supportsClassReloads = SupportsClassReloads(method);
        var armV7Unity2018Layout = method.AppContext.InstructionSet is ArmV7InstructionSet
            && method.AppContext.MetadataVersion == 24.1f;
        var armV7ClassLayout245 = method.AppContext.InstructionSet is ArmV7InstructionSet
            && method.AppContext.MetadataVersion == 24.5f;
        // These Il2CppClass offsets are only verified for the ARM64 metadata-v29 layout.
        // Keep class-init guards in unknown layouts instead of treating an unrelated byte as
        // the initialized flag. Metadata-init guards are independently recognized by their
        // matching absolute flag store.
        var flagOffsets = supportsClassReloads
            ? method.AppContext.Binary.is32Bit
                ? new[] { InitialisedFlagOffset32, CctorFinishedOffset32 }
                : new[] { InitialisedFlagOffset64, CctorFinishedOffset64 }
            : Array.Empty<long>();
        if (supportsClassReloads)
            RemoveArm64ClassMetadataGuards(method, cfg);
        // Unity 2018.4 / metadata 24.1 ARMv7 uses the original Il2CppClass layout:
        // has_cctor is bit 1 at byte 0xBF. Native code may read it as a byte at 0xBF
        // with mask 0x02, or as a halfword at 0xBE with mask 0x0200.
        // cctor_finished is at 0x70. Metadata 24.5 uses the later 0xBB / 0x74 layout.
        if (armV7Unity2018Layout)
        {
            var verifiedClassInitHelper = HasArmV7ClassInitHelperFingerprint(method);
            RemoveArmV7CctorGuards(method, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
                classInitHelperFingerprintVerified: verifiedClassInitHelper);
            var verifiedMetadataInitializer = HasArmV7RuntimeMetadataInitializerFingerprint(method);
            var rawMetadataInitializerCalls = CountArmV7RuntimeMetadataInitializerCalls(cfg);
            var rewrittenMetadataInitializerCalls =
                RewriteArmV7RuntimeMetadataInitializerCalls(cfg, verifiedMetadataInitializer);
            if (IsArmV7MetadataInitTraceTarget(method))
            {
                var rawCallsAfterRewrite = CountArmV7RuntimeMetadataInitializerCalls(cfg);
                Console.WriteLine(
                    $"[ARMV7_METADATA_INIT_TRACE] method={method.FullName}; metadata={method.AppContext.MetadataVersion}; " +
                    $"helperFingerprint={verifiedMetadataInitializer}; rawCallsBefore={rawMetadataInitializerCalls}; " +
                    $"rewritten={rewrittenMetadataInitializerCalls}; rawCallsAfter={rawCallsAfterRewrite}");
            }
        }
        if (armV7ClassLayout245)
            RemoveArmV7CctorGuards(method, hasCctorFlagOffset: 0xBB, cctorFinishedOffset: 0x74);
        Run(cfg, flagOffsets, keepBareCalls: supportsClassReloads || armV7Unity2018Layout || armV7ClassLayout245, dominance: method.DominatorInfo,
            allowStaticFieldReloads: supportsClassReloads && !method.AppContext.Binary.is32Bit);
    }

    internal static void RemoveArmV7CctorGuards(
        ISILControlFlowGraph cfg, long hasCctorFlagOffset, long cctorFinishedOffset)
        => RemoveArmV7CctorGuardsCore(cfg, hasCctorFlagOffset, cctorFinishedOffset, traceTarget: false,
            metadataVersion: float.NaN, classInitHelperFingerprintVerified: false);

    internal static void RemoveArmV7CctorGuards(
        ISILControlFlowGraph cfg, long hasCctorFlagOffset, long cctorFinishedOffset,
        bool classInitHelperFingerprintVerified)
        => RemoveArmV7CctorGuardsCore(cfg, hasCctorFlagOffset, cctorFinishedOffset, traceTarget: false,
            metadataVersion: 24.1f, classInitHelperFingerprintVerified: classInitHelperFingerprintVerified);

    private static void RemoveArmV7CctorGuards(
        MethodAnalysisContext method, long hasCctorFlagOffset, long cctorFinishedOffset,
        bool classInitHelperFingerprintVerified = false)
        => RemoveArmV7CctorGuardsCore(method.ControlFlowGraph!, hasCctorFlagOffset, cctorFinishedOffset,
            traceTarget: method.DeclaringType?.FullName switch
            {
                "COW.COWGameEntry" => method.Name is "Awake" or "RefreshConfigData",
                "COW.UIModelCustomRoom" => method.Name == "InitDefaultCSSettingFromConfig",
                "COW.RoomCreateRuleDataManager" => method.Name is "GetFirstMapConfig" or "GetCSShopWeaponList",
                "COW.COWGameBase" => method.Name == "IsMatchGame",
                "GCommon.GameEngine+<LoadGameProcess>c__Iterator3" => method.Name == "MoveNext",
                "GCommon.GameEngine+<LoadLoadingScene>c__Iterator1" => method.Name == "MoveNext",
                "GCommon.GameEngine+<LoadPreloadResource>c__Iterator2" => method.Name == "MoveNext",
                "GCommon.GameEngine+<CleanAssets>c__Iterator0" => method.Name == "MoveNext",
                "GCommon.ConfigDataManager" => method.Name is "GetDataItemKey" or "GetData"
                    or "ParseCSV" or "ParseCSVCapSize" or "LoadCSV" or "LoadCSVCapSize"
                    or "LoadScriptObject" or "ReloadCachedConfigs" or "LoadCsvText",
                _ => false,
            },
            metadataVersion: method.AppContext.MetadataVersion,
            classInitHelperFingerprintVerified: classInitHelperFingerprintVerified);


    // Field/type propagation turns the same static storage loads into FieldReferences.
    // Re-run the narrow ARMv7 cctor guard recognizer once at that point so it can prove
    // duplicated slow-path reads against the actual managed field identity.
    internal static bool RemoveVerifiedArmV7CctorGuardsAfterFieldResolution(MethodAnalysisContext method)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit
            || !HasArmV7ClassInitHelperFingerprint(method))
            return false;

        var before = method.ControlFlowGraph!.Blocks.Count;
        RemoveArmV7CctorGuards(method, hasCctorFlagOffset: 0xBF, cctorFinishedOffset: 0x70,
            classInitHelperFingerprintVerified: true);
        return method.ControlFlowGraph.Blocks.Count < before;
    }

    private static void RemoveArmV7CctorGuardsCore(
        ISILControlFlowGraph cfg, long hasCctorFlagOffset, long cctorFinishedOffset,
        bool traceTarget, float metadataVersion, bool classInitHelperFingerprintVerified)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        var skippedGuardReasons = new Dictionary<string, int>(StringComparer.Ordinal);
        var removedGuardCount = 0;
        foreach (var instruction in cfg.Instructions)
            if (instruction.Destination is LocalVariable local)
                definitions[local] = instruction;

        if (traceTarget)
        {
            Console.WriteLine($"[ARMV7_CCTOR_TRACE] begin metadata={metadataVersion}; hasCctorOffset=0x{hasCctorFlagOffset:X}; finishedOffset=0x{cctorFinishedOffset:X}; verifiedClassInitHelper={classInitHelperFingerprintVerified}; blocks={cfg.Blocks.Count}; instructions={cfg.Instructions.Count}");
            foreach (var block in cfg.Blocks)
            {
                var relevant = block.Instructions.Any(instruction =>
                    instruction.Operands.OfType<MemoryOperand>().Any(memory =>
                        memory.Addend == hasCctorFlagOffset
                        || (metadataVersion == 24.1f && classInitHelperFingerprintVerified
                            && memory.Addend == hasCctorFlagOffset - 1)
                        || memory.Addend == cctorFinishedOffset));
                if (!relevant)
                    continue;
                Console.WriteLine($"[ARMV7_CCTOR_TRACE] block={block.ID}; predecessors={string.Join(",", block.Predecessors.Select(x => x.ID))}; successors={string.Join(",", block.Successors.Select(x => x.ID))}");
                foreach (var instruction in block.Instructions)
                    Console.WriteLine($"[ARMV7_CCTOR_TRACE]   {instruction}");
            }
        }

        // The 1.62.2 ARMv7 binary does not export ClassInit by name. Recover its address
        // only from repeated, structurally exact slow paths: a has_cctor/cctor_finished
        // guard, one raw call taking that same Il2CppClass* and cctor_finished value, and
        // the same target appearing behind at least two independent class guards.
        var allowVerifiedUnity2018HalfwordFlag =
            metadataVersion == 24.1f && hasCctorFlagOffset == 0xBF && classInitHelperFingerprintVerified;
        var rawClassInitTargets = FindArmV7ClassInitTargets(
            cfg, definitions, hasCctorFlagOffset, cctorFinishedOffset,
            allowVerifiedUnity2018HalfwordFlag);
        if (traceTarget)
            Console.WriteLine($"[ARMV7_CCTOR_TARGETS] validated={string.Join(",", rawClassInitTargets.Select(target => $"0x{target:X}"))}");

        var discardedLoads = new HashSet<Instruction>();
        // A nested cctor_finished-only guard can be removed before its enclosing
        // has_cctor guard is visited. Keep the exact class pointer proof so the
        // outer guard can be collapsed only when both paths now reach the same merge.
        var verifiedFinishedOnlyClassPointers = new Dictionary<Block, LocalVariable>();

        bool IsRecognizedHasCctorGuard(Block block) =>
            block.Successors.Count == 2
            && block.Instructions.LastOrDefault() is
                { OpCode: OpCode.ConditionalJump, Operands: [_, LocalVariable branchCondition] }
            && TryGetArmV7HasCctorFlagTest(branchCondition, definitions, hasCctorFlagOffset,
                allowVerifiedUnity2018HalfwordFlag, out _, out _, out _);

        // Process finished-only guards before has_cctor guards. This makes the
        // verified continuation proof independent of CFG block enumeration order:
        // an outer guard must never be visited before its nested finished-only path.
        var orderedGuards = cfg.Blocks.ToArray()
            .OrderBy(block => IsRecognizedHasCctorGuard(block) ? 1 : 0)
            .ThenBy(block => block.ID)
            .ToArray();
        foreach (var guard in orderedGuards)
        {
            void TraceSkip(string reason)
            {
                if (!traceTarget)
                    return;

                skippedGuardReasons[reason] = skippedGuardReasons.TryGetValue(reason, out var count)
                    ? count + 1
                    : 1;

                // Trace only rejected blocks that actually inspect the verified
                // has_cctor byte/halfword. These are the remaining raw native
                // class-pointer paths in COWGameEntry.Awake.
                var hasClassFlagRead = guard.Instructions.Any(instruction =>
                    instruction.Operands.OfType<MemoryOperand>().Any(memory =>
                        memory.Addend == hasCctorFlagOffset
                        || metadataVersion == 24.1f
                            && classInitHelperFingerprintVerified
                            && memory.Addend == hasCctorFlagOffset - 1));
                if (hasClassFlagRead)
                    Console.WriteLine(
                        $"[ARMV7_CCTOR_GUARD_SKIP_DETAIL] guard=B{guard.ID}; reason={reason}; "
                        + $"pred=[{string.Join(",", guard.Predecessors.Select(block => block.ID))}]; "
                        + $"succ=[{string.Join(",", guard.Successors.Select(block => block.ID))}]; "
                        + $"ops={string.Join(" || ", guard.Instructions.Select(instruction => instruction.ToString()))}");
            }

            if (guard.Successors.Count != 2
                || guard.Instructions.LastOrDefault() is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block candidateMerge, LocalVariable condition] }
                || !guard.Successors.Contains(candidateMerge))
            {
                TraceSkip("guard-shape");
                continue;
            }

            if (!TryGetArmV7HasCctorFlagTest(condition, definitions, hasCctorFlagOffset,
                    allowVerifiedUnity2018HalfwordFlag,
                    out var flagLoad, out var klass, out var trueWhenSet))
            {
                if (TryRemoveArmV7FinishedOnlyGuard(
                        cfg, guard, condition, definitions, cctorFinishedOffset,
                        rawClassInitTargets, out var finishedOnlyLoad, out var finishedOnlyReason))
                {
                    if (finishedOnlyLoad.Operands is [_, MemoryOperand
                            { Base: LocalVariable initializedClass, Index: null, Scale: 0,
                                Addend: var initializedOffset }]
                        && initializedOffset == cctorFinishedOffset)
                        verifiedFinishedOnlyClassPointers[guard] = initializedClass;
                    if (traceTarget)
                        Console.WriteLine($"[ARMV7_CCTOR_FINISHED_ONLY_REMOVE] guard={guard.ID}; load={finishedOnlyLoad}; reason={finishedOnlyReason}");
                    discardedLoads.Add(finishedOnlyLoad);
                    removedGuardCount++;
                    continue;
                }

                if (traceTarget)
                {
                    var chain = new List<string>();
                    IOperand current = condition;
                    var visited = new HashSet<LocalVariable>();
                    for (var depth = 0; depth < 8 && current is LocalVariable local
                        && visited.Add(local) && definitions.TryGetValue(local, out var producer); depth++)
                    {
                        chain.Add($"{local.Name}:{local.Register} type={local.Type?.GetType().Name}:{local.Type?.FullName} <= {producer}; accessSize={producer.MemoryAccessSize?.ToString() ?? "<null>"}; width={producer.OperandWidth?.ToString() ?? "<null>"}");
                        if (producer.Operands.Count < 2 || producer.Operands[1] is not LocalVariable next)
                            break;
                        current = next;
                    }
                    Console.WriteLine(
                        $"[ARMV7_CCTOR_REJECT] guard={guard.ID}; condition={condition}; "
                        + $"chain={string.Join(" || ", chain)}; finished-only={finishedOnlyReason}");
                }
                TraceSkip("has-cctor-test-not-recognized");
                continue;
            }

            // The native conditional branch is taken when the tested condition is true.
            // If has_cctor is set, native code enters the cctor_finished check; when it is
            // clear, it skips directly to the merge. Both polarities occur in the original
            // ARMv7 corpus (TST/BEQ and its lifted inverted-boolean form).
            if (!TrySelectArmV7ClassInitGuardEdges(guard, candidateMerge, trueWhenSet,
                    out var merge, out var finishedCheck))
            {
                TraceSkip($"has-cctor-guard-edge-selection-failed trueWhenSet={trueWhenSet}");
                continue;
            }
            if (finishedCheck.Predecessors is not [var predecessor] || predecessor != guard)
            {
                TraceSkip($"finished-check-predecessor count={finishedCheck.Predecessors.Count}");
                continue;
            }
            if (finishedCheck.Successors.Count != 2
                || finishedCheck.Instructions.LastOrDefault() is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block ready, LocalVariable finished] } branch)
            {
                if (verifiedFinishedOnlyClassPointers.TryGetValue(finishedCheck, out var initializedClass)
                    && IsVerifiedArmV7FinishedOnlyContinuation(
                        guard, finishedCheck, merge, klass, initializedClass, definitions,
                        cctorFinishedOffset, out var excisionMerge, out var continuation))
                {
                    HashSet<Block> finishedOnlyRegion = [finishedCheck];
                    if (!HasEscapingValues(cfg, finishedOnlyRegion, excisionMerge))
                    {
                        if (traceTarget)
                            Console.WriteLine(
                                $"[ARMV7_CCTOR_OUTER_GUARD_REMOVE_AFTER_FINISHED_ONLY] guard=B{guard.ID}; "
                                + $"finished=B{finishedCheck.ID}; merge=B{merge.ID}; class={klass}");
                        Excise(cfg, guard, finishedCheck, excisionMerge,
                            finishedOnlyRegion, continuation);
                        discardedLoads.Add(flagLoad);
                        removedGuardCount++;
                        continue;
                    }

                    TraceSkip($"verified-finished-only-continuation-has-escaping-values finished=B{finishedCheck.ID}");
                }

                if (traceTarget)
                    Console.WriteLine(
                        $"[ARMV7_CCTOR_FINISHED_CHECK_SKIP] guard=B{guard.ID}; condition={condition}; "
                        + $"trueWhenSet={trueWhenSet}; branchTarget=B{candidateMerge.ID}; selectedMerge=B{merge.ID}; "
                        + $"finishedCheck=B{finishedCheck.ID}; finishedPred=[{string.Join(",", finishedCheck.Predecessors.Select(block => block.ID))}]; "
                        + $"finishedSucc=[{string.Join(",", finishedCheck.Successors.Select(block => block.ID))}]; "
                        + $"finishedTerminator={finishedCheck.Instructions.LastOrDefault()}; "
                        + $"finishedOps={string.Join(" || ", finishedCheck.Instructions.Select(instruction => instruction.ToString()))}");
                TraceSkip($"finished-check-successors-or-branch-invalid count={finishedCheck.Successors.Count}");
                continue;
            }

            // Most builds branch directly from the has_cctor guard to the same
            // merge used by the cctor_finished check. This Unity 2018.4 iterator
            // instead has a one-block fast-path trampoline: the has_cctor-clear
            // edge jumps directly to the finished-check's ready target, while
            // the has_cctor-set edge checks cctor_finished then enters the cctor
            // slow path. Accept only that exact NOP/JUMP trampoline shape.
            if (!TryResolveArmV7ClassInitConvergence(
                    guard, merge, finishedCheck, ready,
                    out merge, out var fastPathContinuation))
            {
                TraceSkip($"finished-check-successors count={finishedCheck.Successors.Count}; "
                    + $"contains-direct-merge={finishedCheck.Successors.Contains(merge)}; ready={ready.ID}; "
                    + $"guard-successors={string.Join(",", guard.Successors.Select(successor => successor.ID))}");
                continue;
            }
            if (!finishedCheck.Successors.Contains(merge) || ready != merge)
            {
                TraceSkip($"finished-check-ready-target={ready.ID}; expected={merge.ID}");
                continue;
            }
            if (!definitions.TryGetValue(finished, out var comparison)
                || comparison is not { OpCode: OpCode.CheckNotEqual, Operands: [_, LocalVariable value, Immediate { Value: 0 }] })
            {
                TraceSkip("cctor-finished-comparison-not-recognized");
                continue;
            }
            if (!definitions.TryGetValue(value, out var finishedLoad)
                || finishedLoad is not { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [_, MemoryOperand
                    { Base: LocalVariable checkedClass, Index: null, Scale: 0, Addend: var finishedOffset }] }
                || finishedOffset != cctorFinishedOffset)
            {
                TraceSkip("cctor-finished-load-not-recognized");
                continue;
            }
            if (!ReferenceEquals(klass, checkedClass))
            {
                TraceSkip($"class-pointer-mismatch guard={klass}; finished={checkedClass}");
                continue;
            }
            if (!finishedCheck.Instructions.All(instruction => instruction == branch || instruction == finishedLoad
                    || IsSideEffectFree(instruction) && instruction is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand] }))
            {
                TraceSkip("finished-check-has-extra-side-effect-or-memory-read");
                continue;
            }

            var slow = finishedCheck.Successors.First(successor => successor != merge);
            bool IsValidatedRawClassInitCall(Instruction candidate) =>
                classInitHelperFingerprintVerified
                    && IsVerifiedArmV7ClassInitHelperCall(candidate, klass, definitions)
                || IsValidatedArmV7ClassInitCall(candidate, rawClassInitTargets, klass, value, definitions);

            bool IsVerifiedClassInitFinishedRead(Instruction candidate) =>
                classInitHelperFingerprintVerified
                    && candidate is { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [LocalVariable,
                        MemoryOperand { Base: LocalVariable classBase, Index: null, Scale: 0, Addend: var offset }] }
                    && offset == cctorFinishedOffset
                    && ReferenceEquals(FollowCopies(classBase, definitions), FollowCopies(klass, definitions));

            bool IsEquivalentVerifiedStaticFieldsReload(Instruction candidate) =>
                classInitHelperFingerprintVerified
                    && IsEquivalentStaticFieldReload(candidate, guard, merge, [slow], definitions, klass);

            // The exact same-field/null-check proof is narrower than generic region
            // collection. Run it first: generic collection can succeed even when the
            // path has no remaining Class::Init call, or can later reject on phi
            // values that this proof explicitly validates and repairs.
            if (TryRemoveArmV7DuplicateStaticFieldCctorSlowPath(
                    cfg, guard, finishedCheck, slow, merge, klass, definitions,
                    classInitHelperFingerprintVerified, flagLoad, discardedLoads, traceTarget,
                    out var duplicateFieldReason))
            {
                removedGuardCount++;
                if (traceTarget)
                    Console.WriteLine(
                        $"[ARMV7_CCTOR_DUPLICATE_STATIC_FIELD_REMOVE] guard=B{guard.ID}; "
                        + $"finished=B{finishedCheck.ID}; slow=B{slow.ID}; merge=B{merge.ID}; "
                        + $"class={klass}; proof={duplicateFieldReason}");
                continue;
            }

            var regionCollected = TryCollectRegion(cfg, finishedCheck, slow, merge, false, null, null, out var region,
                additionalClassInitCall: IsValidatedRawClassInitCall,
                additionalRuntimeMemoryLoad: candidate =>
                    IsVerifiedClassInitFinishedRead(candidate)
                    || IsEquivalentVerifiedStaticFieldsReload(candidate),
                diagnostic: detail =>
                {
                    if (traceTarget)
                        Console.WriteLine(
                            $"[ARMV7_CCTOR_REGION_DIAGNOSTIC] guard=B{guard.ID}; finished=B{finishedCheck.ID}; "
                            + $"slow=B{slow.ID}; merge=B{merge.ID}; class={klass}; detail={detail}");
                });
            if (!regionCollected)
            {
                TraceSkip($"initializer-region-rejected slow={slow.ID}; classInitFingerprint={classInitHelperFingerprintVerified}");
                continue;
            }
            if (!region.SelectMany(block => block.Instructions).Any(i =>
                    InitializesClass(i, klass, definitions) || IsValidatedRawClassInitCall(i)))
            {
                TraceSkip($"initializer-region-has-no-validated-class-init slow={slow.ID}; calls={string.Join(" | ", region.SelectMany(block => block.Instructions).Where(instruction => instruction.IsCall).Select(instruction => $"{instruction.OpCode}[{instruction.Operands.Count}]"))}");
                continue;
            }

            region.Add(finishedCheck);
            if (HasEscapingValues(cfg, region, merge))
            {
                TraceSkip($"initializer-region-has-escaping-values slow={slow.ID}; region={string.Join(",", region.Select(block => block.ID))}");
                continue;
            }

            if (traceTarget)
                Console.WriteLine($"[ARMV7_CCTOR_REMOVE] guard={guard.ID}; finished={finishedCheck.ID}; slow={slow.ID}; merge={merge.ID}; flag={flagLoad}; class={klass}");
            Excise(cfg, guard, finishedCheck, merge, region, fastPathContinuation);
            removedGuardCount++;
            discardedLoads.Add(flagLoad);
            if (definitions.TryGetValue(klass, out var reload)
                && reload is { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [_, MemoryOperand
                    { Base: LocalVariable slot, Index: null, Scale: 0, Addend: 0 }] }
                && FollowCopies(slot, definitions) is LocalVariable slotSource
                && definitions.TryGetValue(slotSource, out var slotLoad)
                && slotLoad is { OpCode: OpCode.Move, Operands: [_, TypeAnalysisContext
                    and not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext or StaticFieldStorageTypeAnalysisContext)] })
                discardedLoads.Add(reload);
        }
        if (discardedLoads.Count != 0)
            DeadCodeEliminator.Run(cfg, discardedLoads);

        if (traceTarget)
        {
            var skipped = string.Join("; ", skippedGuardReasons.OrderBy(pair => pair.Key)
                .Select(pair => $"{pair.Key}={pair.Value}"));
            Console.WriteLine($"[ARMV7_CCTOR_SUMMARY] removed={removedGuardCount}; discardedLoads={discardedLoads.Count}; skipped={skipped}");
        }
    }

    internal static bool IsVerifiedArmV7FinishedOnlyContinuation(
        Block outerGuard, Block finishedOnlyCheck, Block directFastPath,
        LocalVariable classPointer, LocalVariable initializedClass,
        Dictionary<LocalVariable, Instruction> definitions,
        long cctorFinishedOffset,
        out Block excisionMerge,
        out Block? continuation)
    {
        excisionMerge = null!;
        continuation = null;

        // Narrow trace for the real Unity 2018.4 finished-only shape. This
        // reports which proof clause rejected B176 without weakening any rule.
        var traceFinishedRead = finishedOnlyCheck.Instructions.Any(instruction =>
            instruction is { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands:
                [LocalVariable, MemoryOperand { Index: null, Scale: 0, Addend: var offset }] }
            && offset == cctorFinishedOffset);
        bool Reject(string reason)
        {
            if (traceFinishedRead)
                Console.WriteLine(
                    $"[ARMV7_CCTOR_CONTINUATION_PROOF] reject={reason}; outer=B{outerGuard.ID}; "
                    + $"finished=B{finishedOnlyCheck.ID}; fast=B{directFastPath.ID}; "
                    + $"outerPred=[{string.Join(",", outerGuard.Predecessors.Select(x => x.ID))}]; "
                    + $"outerSucc=[{string.Join(",", outerGuard.Successors.Select(x => x.ID))}]; "
                    + $"finishedPred=[{string.Join(",", finishedOnlyCheck.Predecessors.Select(x => x.ID))}]; "
                    + $"finishedSucc=[{string.Join(",", finishedOnlyCheck.Successors.Select(x => x.ID))}]; "
                    + $"fastPred=[{string.Join(",", directFastPath.Predecessors.Select(x => x.ID))}]; "
                    + $"fastSucc=[{string.Join(",", directFastPath.Successors.Select(x => x.ID))}]; "
                    + $"class={classPointer}; initialized={initializedClass}; "
                    + $"sameClass={ReferenceEquals(FollowCopies(classPointer, definitions), FollowCopies(initializedClass, definitions))}; "
                    + $"finishedOps={string.Join(" || ", finishedOnlyCheck.Instructions.Select(x => x.ToString()))}; "
                    + $"fastOps={string.Join(" || ", directFastPath.Instructions.Select(x => x.ToString()))}");
            return false;
        }

        if (!ReferenceEquals(
                FollowCopies(classPointer, definitions),
                FollowCopies(initializedClass, definitions)))
            return Reject("class-pointer-mismatch");
        if (outerGuard.Successors.Count != 2
            || !outerGuard.Successors.Contains(finishedOnlyCheck)
            || !outerGuard.Successors.Contains(directFastPath))
            return Reject("outer-guard-edges");
        if (finishedOnlyCheck.Predecessors is not [var predecessor]
            || !ReferenceEquals(predecessor, outerGuard))
            return Reject("finished-predecessor");

        if (finishedOnlyCheck.Successors is [var directSuccessor]
            && ReferenceEquals(directSuccessor, directFastPath)
            && IsArmV7FinishedOnlyJumpBlock(
                finishedOnlyCheck, directFastPath, classPointer,
                cctorFinishedOffset, definitions, requireFinishedRead: false))
        {
            excisionMerge = directFastPath;
            if (traceFinishedRead)
                Console.WriteLine($"[ARMV7_CCTOR_CONTINUATION_PROOF] accept=direct; outer=B{outerGuard.ID}; finished=B{finishedOnlyCheck.ID}");
            return true;
        }

        if (!directFastPath.Predecessors.Contains(outerGuard))
            return Reject("fast-path-does-not-keep-outer-edge");
        if (directFastPath.Successors is not [var readyTarget])
            return Reject("fast-path-successor-count");
        if (finishedOnlyCheck.Successors is not [var finishedTarget]
            || !ReferenceEquals(finishedTarget, readyTarget))
            return Reject("finished-and-fast-target-mismatch");
        if (!IsArmV7UnconditionalJumpTo(directFastPath, readyTarget))
            return Reject("fast-path-not-unconditional-jump-to-ready");
        if (!IsArmV7FinishedOnlyJumpBlock(
                finishedOnlyCheck, readyTarget, classPointer,
                cctorFinishedOffset, definitions, requireFinishedRead: true))
            return Reject("finished-block-not-exact-read-and-local-only");
        
        excisionMerge = readyTarget;
        continuation = directFastPath;
        if (traceFinishedRead)
            Console.WriteLine(
                $"[ARMV7_CCTOR_CONTINUATION_PROOF] accept=converged; outer=B{outerGuard.ID}; "
                + $"finished=B{finishedOnlyCheck.ID}; ready=B{readyTarget.ID}; fast=B{directFastPath.ID}");
        return true;
    }

    private static bool IsArmV7UnconditionalJumpTo(Block block, Block target)
        => block.Instructions.LastOrDefault() is
            { OpCode: OpCode.Jump, Operands: [Block jumpTarget] }
            && ReferenceEquals(jumpTarget, target);

    private static bool IsArmV7FinishedOnlyJumpBlock(
        Block block,
        Block target,
        LocalVariable classPointer,
        long cctorFinishedOffset,
        Dictionary<LocalVariable, Instruction> definitions,
        bool requireFinishedRead)
    {
        if (block.Instructions.LastOrDefault() is not
                { OpCode: OpCode.Jump, Operands: [Block jumpTarget] }
            || !ReferenceEquals(jumpTarget, target))
            return false;

        var finishedReadCount = 0;
        for (var i = 0; i < block.Instructions.Count - 1; i++)
        {
            var instruction = block.Instructions[i];
            if (instruction.OpCode == OpCode.Nop)
                continue;

            // A memory Move is not covered by IsSideEffectFree: recognize the
            // one proven cctor_finished read first, and reject every other memory
            // access rather than accidentally treating a load as a local copy.
            if (instruction is
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: 4,
                    Operands: [LocalVariable, MemoryOperand
                        {
                            Base: LocalVariable fieldClass,
                            Index: null,
                            Scale: 0,
                            Addend: var fieldOffset
                        }]
                })
            {
                if (fieldOffset != cctorFinishedOffset
                    || !ReferenceEquals(
                        FollowCopies(fieldClass, definitions),
                        FollowCopies(classPointer, definitions))
                    || ++finishedReadCount > 1)
                    return false;

                continue;
            }

            if (instruction is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand] }
                || !IsSideEffectFree(instruction))
                return false;
        }

        return requireFinishedRead ? finishedReadCount == 1 : finishedReadCount <= 1;
    }

    internal static HashSet<ulong> FindArmV7ClassInitTargets(
        ISILControlFlowGraph cfg, Dictionary<LocalVariable, Instruction> definitions,
        long hasCctorFlagOffset, long cctorFinishedOffset,
        bool allowVerifiedUnity2018HalfwordFlag = false)
    {
        var matches = new Dictionary<ulong, HashSet<Block>>();

        foreach (var guard in cfg.Blocks)
        {
            if (!TryGetArmV7SlowPath(guard, definitions, hasCctorFlagOffset, cctorFinishedOffset,
                    allowVerifiedUnity2018HalfwordFlag,
                    out var merge, out var klass, out var finishedValue, out var slow))
                continue;

            if (slow.Predecessors.Count != 1
                || slow.Successors is not [var successor] || successor != merge)
                continue;

            var calls = slow.Instructions.Where(instruction => instruction.IsCall).ToArray();
            if (calls is not [var call] || !TryGetArmV7RawClassInitCall(
                    call, klass, finishedValue, definitions, out var target))
                continue;

            if (slow.Instructions.Any(instruction => instruction != call && !IsSafeArmV7ClassInitSlowPathInstruction(instruction)))
                continue;

            if (!matches.TryGetValue(target, out var guards))
                matches[target] = guards = [];
            guards.Add(guard);
        }

        // One exact guarded call is sufficient: the target must be the sole call in the
        // cctor slow block, and its class pointer and cctor_finished value must be the
        // exact values tested by the surrounding guard. If several such paths exist,
        // their common target is retained as additional corroboration.
        return new HashSet<ulong>(matches.Where(pair => pair.Value.Count >= 1).Select(pair => pair.Key));
    }

    private static bool TryRemoveArmV7DuplicateStaticFieldCctorSlowPath(
        ISILControlFlowGraph cfg,
        Block guard,
        Block finishedCheck,
        Block slow,
        Block merge,
        LocalVariable klass,
        Dictionary<LocalVariable, Instruction> definitions,
        bool classInitHelperFingerprintVerified,
        Instruction flagLoad,
        HashSet<Instruction> discardedLoads,
        bool traceTarget,
        out string proof)
    {
        proof = string.Empty;
        bool Reject(string reason)
        {
            if (traceTarget)
                Console.WriteLine($"[ARMV7_DUPLICATE_CCTOR_PROOF_REJECT] {reason}");
            return false;
        }
        if (!classInitHelperFingerprintVerified
            || klass.Type is not RuntimeClassTypeAnalysisContext runtimeClass
            || runtimeClass.IsVirtualDispatchOnly
            || guard.Predecessors is not [var preheader]
            || !ReferenceEquals(guard.Predecessors[0], preheader)
            || finishedCheck.Predecessors is not [var finishedPredecessor]
            || !ReferenceEquals(finishedPredecessor, guard)
            || slow.Predecessors is not [var slowPredecessor]
            || !ReferenceEquals(slowPredecessor, finishedCheck)
            || guard.Successors.Count != 2
            || !guard.Successors.Contains(merge)
            || finishedCheck.Successors.Count != 2
            || !finishedCheck.Successors.Contains(merge)
            || !merge.Predecessors.Contains(guard)
            || !merge.Predecessors.Contains(finishedCheck)
            || !merge.Predecessors.Contains(slow))
            return Reject("shape/class-pointer/CFG edge preconditions failed");

        // The class initializer is redundant only when a successful ldsfld of the
        // exact same static field already dominates this guard. The earlier null
        // check must branch away on null; reaching the cctor guard therefore proves
        // that the static field access has already completed its managed type init.
        // Resolve each producer inside its own basic block. Register/stack locals can
        // have multiple definitions in separate CFG paths before SSA is fully unique;
        // the global "last definition" map may otherwise select the slow-path reload
        // instead of the earlier load that the preheader actually null-checks.
        if (preheader.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block earlierNullPath, LocalVariable earlierCondition] }
            || !preheader.Successors.Contains(guard)
            || !preheader.Successors.Contains(earlierNullPath)
            || preheader.Successors.Count != 2)
            return Reject("preheader-does-not-split-on-earlier-null");

        var earlierComparison = preheader.Instructions
            .LastOrDefault(instruction => ReferenceEquals(instruction.Destination, earlierCondition));
        if (earlierComparison is not
                { OpCode: OpCode.CheckEqual, Operands: [_, LocalVariable earlierValue, Immediate { Value: 0 }] })
            return Reject("preheader-null-comparison-not-found-in-same-block");

        var earlierComparisonIndex = preheader.Instructions.IndexOf(earlierComparison);
        var earlierLoad = preheader.Instructions.Take(earlierComparisonIndex)
            .LastOrDefault(instruction => ReferenceEquals(instruction.Destination, earlierValue));
        if (earlierLoad is not
                { OpCode: OpCode.Move, Operands: [LocalVariable earlierDestination, FieldReference earlierField] })
            return Reject("preheader-null-value-is-not-loaded-from-a-field-in-same-block");
        if (!earlierField.Field.IsStatic)
            return Reject("preheader-field-is-not-static");
        if (!MetadataResolver.IsSameType(earlierField.Field.DeclaringType, runtimeClass.RepresentedType))
            return Reject("preheader-field-declaring-type-does-not-match-class-initializer");
        if (!IsArmV7FalseReturnBlock(earlierNullPath))
            return Reject("preheader-null-edge-is-not-a-false-return");

        // Do not move the proof across a call, store, or another field read: the
        // already-completed static load must be the value checked on the edge into
        // this guard.
        var earlierLoadIndex = preheader.Instructions.IndexOf(earlierLoad);
        if (earlierLoadIndex < 0 || earlierComparisonIndex <= earlierLoadIndex)
            return Reject("preheader-field-load-order-is-invalid");
        var earlierBranchIndex = preheader.Instructions.Count - 1;
        if (earlierLoadIndex < 0 || earlierComparisonIndex <= earlierLoadIndex
            || earlierBranchIndex <= earlierComparisonIndex
            || preheader.Instructions.Skip(earlierLoadIndex + 1)
                .Take(earlierBranchIndex - earlierLoadIndex - 1)
                .Any(instruction => instruction != earlierComparison
                    && instruction.OpCode != OpCode.Nop
                    && !IsSideEffectFree(instruction)))
            return Reject("preheader ordering or side-effect proof failed");

        if (slow.Successors.Count != 2
            || !slow.Successors.Contains(merge)
            || slow.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block slowNullPath, LocalVariable slowCondition] }
            || !slow.Successors.Contains(slowNullPath)
            || !IsArmV7NullReferenceThrowBlock(slowNullPath))
            return Reject("slow-path-does-not-preserve-null-throw-edge");

        var slowComparison = slow.Instructions
            .LastOrDefault(instruction => ReferenceEquals(instruction.Destination, slowCondition));
        if (slowComparison is not
                { OpCode: OpCode.CheckEqual, Operands: [_, LocalVariable slowValue, Immediate { Value: 0 }] })
            return Reject("slow-null-comparison-not-found-in-same-block");

        var slowComparisonIndex = slow.Instructions.IndexOf(slowComparison);
        var slowLoad = slow.Instructions.Take(slowComparisonIndex)
            .LastOrDefault(instruction => ReferenceEquals(instruction.Destination, slowValue));
        if (slowLoad is not
                { OpCode: OpCode.Move, Operands: [LocalVariable slowDestination, FieldReference slowField] })
            return Reject("slow-null-value-is-not-loaded-from-a-field-in-same-block");
        if (!slowField.Field.IsStatic)
            return Reject("slow-reloaded-field-is-not-static");
        if (!IsSameArmV7StaticField(earlierField.Field, slowField.Field))
            return Reject("slow-reloaded-field-does-not-match-preheader-field");

        // The only call in this path must be the fingerprint-verified IL2CPP
        // Class::Init helper for this exact Il2CppClass*. No managed work or other
        // memory read may be discarded with it.
        var initCalls = slow.Instructions.Where(instruction => instruction.IsCall).ToArray();
        if (initCalls.Length > 1)
            return Reject("more than one call exists in duplicate cctor slow path");

        Instruction? initCall = null;
        if (initCalls.Length == 1)
        {
            initCall = initCalls[0];
            if (!IsVerifiedArmV7ClassInitHelperCall(initCall, klass, definitions))
                return Reject("remaining call is not the verified Class::Init helper for this class");
        }
        else if (!classInitHelperFingerprintVerified)
        {
            // A missing call is accepted only in the pinned 1.62.2 image where an
            // earlier exact Class::Init pass may already have replaced this call
            // with Nop. The same-field load/null-check/phi proof below remains
            // mandatory; an unverified build may not use the call-free form.
            return Reject("call-free slow path lacks pinned helper fingerprint");
        }

        var allowedSlowInstructions = new HashSet<Instruction>
        {
            slowLoad, slowComparison, slow.Instructions[^1]
        };
        if (initCall != null)
            allowedSlowInstructions.Add(initCall);
        if (slow.Instructions.Any(instruction =>
                !allowedSlowInstructions.Contains(instruction)
                && instruction.OpCode != OpCode.Nop
                && !IsSideEffectFree(instruction)))
            return Reject("slow path contains an observable non-init operation");

        // The merge phi must already carry exactly the first static-field value on
        // both fast edges, and the reloaded value only on the slow edge. This proves
        // the slow-path reload/null-check contributes no new managed value.
        var slowPredecessorIndex = merge.Predecessors.IndexOf(slow);
        var guardPredecessorIndex = merge.Predecessors.IndexOf(guard);
        var finishedPredecessorIndex = merge.Predecessors.IndexOf(finishedCheck);
        if (slowPredecessorIndex < 0 || guardPredecessorIndex < 0 || finishedPredecessorIndex < 0)
            return Reject("merge predecessor indices are inconsistent");

        var matchingPhiFound = false;
        foreach (var phi in merge.Instructions.TakeWhile(instruction => instruction.OpCode == OpCode.Phi))
        {
            if (phi.Operands.Count != merge.Predecessors.Count + 1)
                return Reject("merge Phi operand count does not match predecessor count");

            var slowInput = FollowCopies(phi.Operands[slowPredecessorIndex + 1], definitions);
            if (!ReferenceEquals(slowInput, slowDestination))
                continue;

            var guardInput = FollowCopies(phi.Operands[guardPredecessorIndex + 1], definitions);
            var finishedInput = FollowCopies(phi.Operands[finishedPredecessorIndex + 1], definitions);
            if (!ReferenceEquals(guardInput, earlierDestination)
                || !ReferenceEquals(finishedInput, earlierDestination))
                return Reject("merge Phi fast-edge value does not match earlier static field value");

            matchingPhiFound = true;
        }

        if (!matchingPhiFound)
            return Reject("no merge Phi carries the slow reload on the slow edge");

        HashSet<Block> region = [finishedCheck, slow];
        if (HasEscapingValues(cfg, region, merge))
            return Reject("slow cctor region has escaping values");

        // Excise repairs the merge phi by dropping only the two slow-edge inputs.
        // The null-return edge behind the first field read remains untouched; the
        // duplicate slow null-check becomes unreachable with its discarded block.
        Excise(cfg, guard, finishedCheck, merge, region);
        cfg.RemoveUnreachableBlocks();
        discardedLoads.Add(flagLoad);
        proof = $"earlier static field={earlierField.Field.DeclaringType.FullName}::{earlierField.Field.Name}; "
            + "same-field phi inputs agree on fast paths; slow path only reloaded the already-checked field";
        return true;
    }

    private static bool IsSameArmV7StaticField(
        FieldAnalysisContext left, FieldAnalysisContext right)
    {
        if (ReferenceEquals(left, right))
            return true;

        // Field resolution can create multiple wrappers for the same IL2CPP
        // metadata field. The same backing record is definitive even when a
        // static field has no instance-layout offset (FieldOffset == -1).
        if (!left.IsStatic || !right.IsStatic
            || !MetadataResolver.IsSameType(left.DeclaringType, right.DeclaringType))
            return false;

        if (left.BackingData != null && ReferenceEquals(left.BackingData, right.BackingData))
            return true;

        // Field tokens are unique within their declaring type/module. When one
        // wrapper lacks a resolved offset, identity still follows from the
        // metadata token and declaring type. Compare offsets only when both are
        // known, to catch inconsistent layout resolution without rejecting
        // otherwise identical static metadata records.
        return left.Token != 0
            && left.Token == right.Token
            && (left.Offset < 0 || right.Offset < 0 || left.Offset == right.Offset);
    }

    private static bool IsArmV7FalseReturnBlock(Block block)
    {
        var meaningful = block.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop).ToArray();
        if (meaningful is [{ OpCode: OpCode.Return, Operands: [Immediate { Value: 0 }] }])
            return true;

        // ARMv7 often materializes "return false" as MOV r0, #0 followed by
        // restores of callee-saved registers from stack slots and POP {..., pc}.
        // The lifter represents that epilogue as Moves plus Return r0. Accept only
        // this exact, side-effect-free shape; calls, stores, branches, and arbitrary
        // computations still make the null edge ineligible for this proof.
        if (meaningful.Length < 2
            || meaningful[^1] is not
                { OpCode: OpCode.Return, Operands: [LocalVariable returnValue] }
            || GetArmV7RegisterName(returnValue) != "r0")
            return false;

        var returnWrites = meaningful.Take(meaningful.Length - 1)
            .Where(instruction => ReferenceEquals(instruction.Destination, returnValue))
            .ToArray();
        if (returnWrites is not
                [{ OpCode: OpCode.Move, Operands: [LocalVariable returnRegisterDestination, Immediate { Value: 0 }] }]
            || !ReferenceEquals(returnWrites[0].Destination, returnValue)
            || !ReferenceEquals(returnRegisterDestination, returnValue))
            return false;

        foreach (var instruction in meaningful.Take(meaningful.Length - 1))
        {
            if (ReferenceEquals(instruction, returnWrites[0]))
                continue;

            if (instruction is
                { OpCode: OpCode.Move, Operands: [LocalVariable destination, LocalVariable source] }
                && IsArmV7CalleeSavedRegister(destination)
                && GetArmV7RegisterName(source).StartsWith("stack_", StringComparison.Ordinal))
                continue;

            return false;
        }

        return true;
    }

    private static string GetArmV7RegisterName(LocalVariable local)
    {
        var name = local.Register.Name;
        var version = name.IndexOf("_v", StringComparison.Ordinal);
        return version >= 0 ? name[..version] : name;
    }

    private static bool IsArmV7CalleeSavedRegister(LocalVariable local)
    {
        var name = GetArmV7RegisterName(local);
        if (name is "sl" or "fp")
            return true;

        return name.Length is 2 or 3
            && name[0] == 'r'
            && int.TryParse(name.Substring(1), out var number)
            && number is >= 4 and <= 11;
    }

    private static bool IsArmV7NullReferenceThrowBlock(Block block)
    {
        var meaningful = block.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop).ToArray();
        return meaningful is
            [{ OpCode: OpCode.Throw, Operands: [TypeAnalysisContext { FullName: "System.NullReferenceException" }] }];
    }

    private static bool TryRemoveArmV7FinishedOnlyGuard(
        ISILControlFlowGraph cfg,
        Block guard,
        LocalVariable condition,
        Dictionary<LocalVariable, Instruction> definitions,
        long cctorFinishedOffset,
        HashSet<ulong> validatedClassInitTargets,
        out Instruction finishedLoad,
        out string rejectionReason)
    {
        finishedLoad = null!;
        rejectionReason = string.Empty;
        if (validatedClassInitTargets.Count == 0
            || guard.Successors.Count != 2
            || guard.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block ready, LocalVariable branchCondition] }
            || !ReferenceEquals(branchCondition, condition)
            || !guard.Successors.Contains(ready)
            || !definitions.TryGetValue(condition, out var comparison)
            || comparison is not { OpCode: OpCode.CheckNotEqual, Operands: [_, LocalVariable value, Immediate { Value: 0 }] }
            || !definitions.TryGetValue(value, out finishedLoad)
            || finishedLoad is not { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [_, MemoryOperand
                { Base: LocalVariable klass, Index: null, Scale: 0, Addend: var finishedOffset }] }
            || finishedOffset != cctorFinishedOffset)
        {
            rejectionReason = "not an exact cctor_finished != 0 guard";
            return false;
        }

        var slow = guard.Successors.First(successor => !ReferenceEquals(successor, ready));
        if (slow.Predecessors is not [var predecessor] || !ReferenceEquals(predecessor, guard)
            || slow.Successors is not [var continuation] || !ReferenceEquals(continuation, ready))
        {
            rejectionReason = $"slow path does not uniquely reconverge: predecessors={slow.Predecessors.Count}, successors={slow.Successors.Count}";
            return false;
        }

        var capturedFinishedLoad = finishedLoad;
        if (!guard.Instructions.All(instruction => instruction == comparison || instruction == capturedFinishedLoad
                || instruction is { OpCode: OpCode.ConditionalJump }
                || IsSideEffectFree(instruction)
                    && instruction is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand] }))
        {
            rejectionReason = "guard contains an unverified side effect";
            return false;
        }

        bool IsVerifiedCall(Instruction candidate) =>
            IsValidatedArmV7ClassInitCall(candidate, validatedClassInitTargets, klass, value, definitions);

        if (!TryCollectRegion(cfg, guard, slow, ready, false, null, null, out var region,
                additionalClassInitCall: IsVerifiedCall,
                additionalRuntimeMemoryLoad: candidate =>
                    IsEquivalentStaticFieldReload(candidate, guard, ready, [slow], definitions, klass)))
        {
            rejectionReason = "class-init slow path failed bounded region/data-flow validation";
            return false;
        }

        if (!region.SelectMany(block => block.Instructions).Any(IsVerifiedCall))
        {
            rejectionReason = "validated Class::Init call is absent from slow path";
            return false;
        }

        Excise(cfg, guard, slow, ready, region);
        rejectionReason = $"verified Class::Init target(s)={string.Join(",", validatedClassInitTargets.Select(target => $"0x{target:X}"))}";
        return true;
    }

    internal static bool TryResolveArmV7ClassInitConvergence(
        Block guard,
        Block directFastPath,
        Block finishedCheck,
        Block readyTarget,
        out Block merge,
        out Block? fastPathContinuation)
    {
        merge = null!;
        fastPathContinuation = null;

        if (finishedCheck.Successors.Count != 2
            || !finishedCheck.Successors.Contains(readyTarget))
            return false;

        // Existing layout: both branches already target the same merge.
        if (ReferenceEquals(directFastPath, readyTarget)
            && finishedCheck.Successors.Contains(directFastPath))
        {
            merge = directFastPath;
            return true;
        }

        // Alternate Unity 2018.4 layout observed in Free Fire 1.62.2:
        // the direct has_cctor-clear edge reaches a dedicated fast-path block
        // containing no operation other than NOPs and one unconditional jump
        // to the finished-check's ready target. Retain that block as the guard's
        // continuation; remove only the cctor-check/slow path after region proof.
        if (directFastPath == guard || directFastPath == finishedCheck
            || directFastPath.Predecessors is not [var directPredecessor]
            || !ReferenceEquals(directPredecessor, guard)
            || directFastPath.Successors is not [var fastSuccessor]
            || !ReferenceEquals(fastSuccessor, readyTarget))
            return false;

        var meaningful = directFastPath.Instructions
            .Where(instruction => instruction.OpCode != OpCode.Nop)
            .ToArray();
        if (meaningful is not [{ OpCode: OpCode.Jump, Operands: [Block target] }]
            || !ReferenceEquals(target, readyTarget))
            return false;

        merge = readyTarget;
        fastPathContinuation = directFastPath;
        return true;
    }

    internal static bool TrySelectArmV7ClassInitGuardEdges(
        Block guard, Block branchTarget, bool trueWhenSet,
        out Block merge, out Block finishedCheck)
    {
        merge = null!;
        finishedCheck = null!;
        if (guard.Successors.Count != 2 || !guard.Successors.Contains(branchTarget))
            return false;

        // branchTarget is taken when the condition is true. The has_cctor bit
        // being set requires the cctor_finished check, not the initialized fast path.
        var selectedMerge = trueWhenSet
            ? guard.Successors.First(successor => !ReferenceEquals(successor, branchTarget))
            : branchTarget;
        var selectedFinishedCheck = guard.Successors.First(successor => !ReferenceEquals(successor, selectedMerge));
        if (ReferenceEquals(selectedMerge, selectedFinishedCheck))
            return false;

        merge = selectedMerge;
        finishedCheck = selectedFinishedCheck;
        return true;
    }

    private static bool TryGetArmV7SlowPath(
        Block guard, Dictionary<LocalVariable, Instruction> definitions,
        long hasCctorFlagOffset, long cctorFinishedOffset, bool allowVerifiedUnity2018HalfwordFlag,
        out Block merge, out LocalVariable klass, out LocalVariable finishedValue, out Block slow)
    {
        merge = null!;
        klass = null!;
        finishedValue = null!;
        slow = null!;

        if (guard.Successors.Count != 2
            || guard.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block branchTarget, LocalVariable condition] }
            || !guard.Successors.Contains(branchTarget)
            || !TryGetArmV7HasCctorFlagTest(condition, definitions, hasCctorFlagOffset,
                allowVerifiedUnity2018HalfwordFlag,
                out var flagLoad, out var classPointer, out var trueWhenSet)
            || !TrySelectArmV7ClassInitGuardEdges(
                guard, branchTarget, trueWhenSet, out var mergeTarget, out var finishedCheck))
            return false;

        if (finishedCheck.Predecessors is not [var predecessor] || predecessor != guard
            || finishedCheck.Successors.Count != 2 || !finishedCheck.Successors.Contains(mergeTarget)
            || finishedCheck.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block ready, LocalVariable finished] } branch
            || ready != mergeTarget
            || !definitions.TryGetValue(finished, out var comparison)
            || comparison is not { OpCode: OpCode.CheckNotEqual, Operands: [_, LocalVariable value, Immediate { Value: 0 }] }
            || !definitions.TryGetValue(value, out var finishedLoad)
            || finishedLoad is not { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [_, MemoryOperand
                { Base: LocalVariable checkedClass, Index: null, Scale: 0, Addend: var finishedOffset }] }
            || finishedOffset != cctorFinishedOffset
            || !ReferenceEquals(classPointer, checkedClass)
            || !finishedCheck.Instructions.All(instruction => instruction == branch || instruction == finishedLoad
                || IsSideEffectFree(instruction) && instruction is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand] }))
            return false;

        merge = mergeTarget;
        klass = classPointer;
        finishedValue = value;
        slow = finishedCheck.Successors.First(successor => successor != mergeTarget);
        return true;
    }

    private static bool TryGetArmV7RawClassInitCall(
        Instruction instruction, LocalVariable klass, LocalVariable finishedValue,
        Dictionary<LocalVariable, Instruction> definitions, out ulong target)
    {
        target = 0;
        IOperand classArgument;
        IOperand finishedArgument;

        if (instruction is { OpCode: OpCode.Call, Operands: [Immediate address, LocalVariable, var classArg, var finishedArg, ..] })
        {
            target = address.UnsignedValue;
            classArgument = classArg;
            finishedArgument = finishedArg;
        }
        else if (instruction is { OpCode: OpCode.CallVoid, Operands: [Immediate voidAddress, var voidClassArg, var voidFinishedArg, ..] })
        {
            target = voidAddress.UnsignedValue;
            classArgument = voidClassArg;
            finishedArgument = voidFinishedArg;
        }
        else
            return false;

        if (target == 0
            || classArgument is not LocalVariable classLocal
            || finishedArgument is not LocalVariable finishedLocal)
            return false;

        return ReferenceEquals(FollowCopies(classLocal, definitions), FollowCopies(klass, definitions))
            && ReferenceEquals(FollowCopies(finishedLocal, definitions), FollowCopies(finishedValue, definitions));
    }

    private static bool IsValidatedArmV7ClassInitCall(
        Instruction instruction, HashSet<ulong> targets, LocalVariable klass, LocalVariable finishedValue,
        Dictionary<LocalVariable, Instruction> definitions)
        => targets.Count != 0
            && TryGetArmV7RawClassInitCall(instruction, klass, finishedValue, definitions, out var target)
            && targets.Contains(target);

    private static bool IsSafeArmV7ClassInitSlowPathInstruction(Instruction instruction)
    {
        if (instruction.OpCode is OpCode.Nop or OpCode.Jump)
            return true;

        if (instruction is { OpCode: OpCode.Move, Operands: [LocalVariable, TypeAnalysisContext
                and not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext)] })
            return true;

        return instruction is { OpCode: OpCode.Move, Operands: [LocalVariable, LocalVariable] };
    }

    // The ARM64 metadata initialization slow path returns the same Il2CppClass*
    // as the fast path. Its result is merged before RGCTX and static field reads.
    private static void RemoveArm64ClassMetadataGuards(MethodAnalysisContext method, ISILControlFlowGraph cfg)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in cfg.Instructions)
            if (instruction.Destination is LocalVariable local)
                definitions[local] = instruction;

        var discardedLoads = new HashSet<Instruction>();
        foreach (var guard in cfg.Blocks.ToArray())
        {
            if (guard.Successors.Count != 2
                || guard.Instructions.LastOrDefault() is not { OpCode: OpCode.ConditionalJump,
                    Operands: [Block onTrue, LocalVariable condition] }
                || !TryGetClassFlagTest(condition, definitions, 0x132, 1, out var flagLoad, out var klass, out var trueWhenReady))
                continue;

            var onFalse = guard.Successors.FirstOrDefault(successor => successor != onTrue);
            if (onFalse == null)
                continue;
            var slowPath = trueWhenReady ? onFalse : onTrue;
            var fastPath = trueWhenReady ? onTrue : onFalse;
            var merge = fastPath;
            // A setter can end with one void return on each edge, rather than a shared return.
            var terminalGuard = slowPath.Successors.Count == 1 && slowPath.Successors[0] == cfg.ExitBlock
                && slowPath.Instructions.LastOrDefault() is { OpCode: OpCode.Return, Operands: [] }
                && merge.Instructions.LastOrDefault() is { OpCode: OpCode.Return, Operands: [] }
                && merge.Instructions.Take(merge.Instructions.Count - 1).All(instruction => instruction.OpCode == OpCode.Nop);
            if (slowPath.Predecessors.Count != 1 || slowPath.Predecessors[0] != guard
                || slowPath.Successors.Count != 1)
                continue;

            if (!terminalGuard && slowPath.Successors[0] != fastPath)
            {
                if (fastPath.Predecessors.Count != 1 || fastPath.Successors.Count != 1
                    || fastPath.Successors[0] != slowPath.Successors[0])
                    continue;
                merge = fastPath.Successors[0];
            }

            var call = slowPath.Instructions.FirstOrDefault(instruction => instruction.IsCall);
            if (call is not { OpCode: OpCode.Call, Operands: [Immediate address, LocalVariable result, LocalVariable argument, ..] }
                || !SameClassMetadataValue(argument, klass, definitions)
                || slowPath.Instructions.Any(instruction => instruction != call
                    && instruction.OpCode is not (OpCode.Nop or OpCode.Jump)
                    && !(terminalGuard && instruction.OpCode == OpCode.Return)
                    && instruction is not { OpCode: OpCode.Move, OperandWidth: null or 64,
                        Operands: [LocalVariable, LocalVariable] }
                    && (instruction is not { OpCode: OpCode.Move, Operands: [LocalVariable reloaded,
                            MemoryOperand or RuntimeClassTypeAnalysisContext] }
                        || (!SameClassMetadataValue(reloaded, klass, definitions)
                            && !SameClassMetadataValue(reloaded, flagLoad.Operands[0], definitions))))
                || !IsArm64ClassMetadataHelper(method, address.UnsignedValue))
                continue;

            HashSet<Block> region = [slowPath];
            if (HasEscapingValues(cfg, region, merge))
                continue;

            if (terminalGuard)
            {
                Excise(cfg, guard, slowPath, merge, region);
                discardedLoads.Add(flagLoad);
                continue;
            }

            var fastIndex = merge.Predecessors.IndexOf(merge == fastPath ? guard : fastPath) + 1;
            var slowIndex = merge.Predecessors.IndexOf(slowPath) + 1;
            if (fastIndex < 1 || slowIndex < 1)
                continue;

            var classPointer = FollowCopies(klass, definitions);
            var phisMatch = merge.Instructions.Where(instruction => instruction.OpCode == OpCode.Phi).All(phi =>
            {
                var fastValue = FollowCopies(phi.Operands[fastIndex], definitions);
                var slowValue = FollowCopies(phi.Operands[slowIndex], definitions);
                return SameClassMetadataValue(fastValue, ReferenceEquals(slowValue, result) ? classPointer : slowValue, definitions);
            });
            if (!phisMatch)
                continue;

            Excise(cfg, guard, slowPath, merge, region, fastPath);
            discardedLoads.Add(flagLoad);
        }

        if (discardedLoads.Count != 0)
            DeadCodeEliminator.Run(cfg, discardedLoads);
    }

    private static bool TryGetArmV7HasCctorFlagTest(
        LocalVariable condition,
        Dictionary<LocalVariable, Instruction> definitions,
        long hasCctorFlagOffset,
        bool allowVerifiedUnity2018HalfwordFlag,
        out Instruction load,
        out LocalVariable klass,
        out bool trueWhenSet)
    {
        // Keep the existing byte form for all verified layouts.
        if (TryGetClassFlagTest(condition, definitions, hasCctorFlagOffset, 2,
                out load, out klass, out trueWhenSet)
            && load.MemoryAccessSize == 1)
            return true;

        // Unity 2018.4 / metadata 24.1 also emits LDRH [Il2CppClass + 0xBE]
        // followed by AND #0x200. Accept this alternate encoding only when the
        // exact 1.62.2 Class::Init helper fingerprint has already been verified.
        if (allowVerifiedUnity2018HalfwordFlag
            && hasCctorFlagOffset == 0xBF
            && TryGetClassFlagTest(condition, definitions, 0xBE, 0x200,
                out load, out klass, out trueWhenSet)
            && load.MemoryAccessSize == 2)
            return true;

        load = null!;
        klass = null!;
        trueWhenSet = false;
        return false;
    }

    private static bool TryGetClassFlagTest(LocalVariable condition,
        Dictionary<LocalVariable, Instruction> definitions, long flagOffset, long flagMask,
        out Instruction load, out LocalVariable klass, out bool trueWhenSet)
    {
        load = null!;
        klass = null!;
        trueWhenSet = false;

        if (!definitions.TryGetValue(condition, out var test))
            return false;
        var inverted = test is { OpCode: OpCode.Not, Operands: [_, LocalVariable] };
        if (inverted && !definitions.TryGetValue((LocalVariable)test.Operands[1], out test))
            return false;

        if (test!.OpCode is not (OpCode.CheckEqual or OpCode.CheckNotEqual)
            || test.Operands is not [_, LocalVariable masked, Immediate { Value: 0 }]
            || !definitions.TryGetValue(masked, out var mask)
            || mask is not { OpCode: OpCode.And, Operands: [_, LocalVariable flag, Immediate constant] }
            || constant.Value != flagMask
            || FollowCopies(flag, definitions) is not LocalVariable flagSource
            || !definitions.TryGetValue(flagSource, out var candidate)
            || candidate is not { OpCode: OpCode.Move, MemoryAccessSize: 1 or 2, Operands: [_, MemoryOperand
                { Base: LocalVariable classPointer, Index: null, Scale: 0, Addend: var offset }] }
            || offset != flagOffset)
            return false;

        klass = classPointer;
        load = candidate;
        trueWhenSet = (test.OpCode == OpCode.CheckNotEqual) != inverted;
        return true;
    }

    private static IOperand FollowCopies(IOperand value, Dictionary<LocalVariable, Instruction> definitions)
    {
        for (var i = 0; i < 16 && value is LocalVariable local
            && definitions.TryGetValue(local, out var definition); i++)
        {
            if (definition is not ({ OpCode: OpCode.Move, OperandWidth: null or 64 } or { OpCode: OpCode.Phi })
                || definition.Operands is not [_, LocalVariable source])
                break;
            value = source;
        }
        return value;
    }

    private static bool SameClassMetadataValue(IOperand left, IOperand right,
        Dictionary<LocalVariable, Instruction> definitions, int depth = 0)
    {
        left = FollowCopies(left, definitions);
        right = FollowCopies(right, definitions);
        if (Equals(left, right))
            return true;

        // A reload of the same class metadata global is represented by a typed operand.
        if (left is LocalVariable leftClass && right is LocalVariable rightClass
            && definitions.TryGetValue(leftClass, out var leftDefinition)
            && definitions.TryGetValue(rightClass, out var rightDefinition)
            && leftDefinition is { OpCode: OpCode.Move, Operands: [_, RuntimeClassTypeAnalysisContext leftType] }
            && rightDefinition is { OpCode: OpCode.Move, Operands: [_, RuntimeClassTypeAnalysisContext rightType] })
            return MetadataResolver.IsSameType(leftType.RepresentedType, rightType.RepresentedType);

        // A slow path may reload MethodInfo::klass and the class flag before rejoining.
        return depth < 3 && left is LocalVariable leftLocal && right is LocalVariable rightLocal
            && definitions.TryGetValue(leftLocal, out var leftLoad)
            && definitions.TryGetValue(rightLocal, out var rightLoad)
            && leftLoad is { OpCode: OpCode.Move, Operands: [_, MemoryOperand
                { Addend: 0x20 or 0x132, Index: null, Scale: 0, Base: LocalVariable leftBase } leftMemory] }
            && rightLoad is { OpCode: OpCode.Move, Operands: [_, MemoryOperand
                { Index: null, Scale: 0, Base: LocalVariable rightBase } rightMemory] }
            && leftMemory.Addend == rightMemory.Addend
            && (leftMemory.Addend == 0x20 ? leftLoad.MemoryAccessSize == 8 : leftLoad.MemoryAccessSize is 1 or 2)
            && leftLoad.MemoryAccessSize == rightLoad.MemoryAccessSize
            && (leftMemory.Addend != 0x20 || FollowCopies(leftBase, definitions) is LocalVariable { IsMethodInfo: true })
            && SameClassMetadataValue(leftBase, rightBase, definitions, depth + 1);
    }

    private static bool IsArm64ClassMetadataHelper(MethodAnalysisContext method, ulong address)
    {
        var binary = method.AppContext.Binary;
        var content = binary.GetRawBinaryContent();
        if (!binary.TryMapVirtualAddressToRaw(address, out var raw) || raw < 0 || raw > content.Length - 44)
            return false;

        var body = content.Slice((int)raw, 44);
        // InitFromCodegen saves x0 in x19, calls the initializer, checks the class's
        // initialization error handle and returns x19. Match the error path as well.
        // Ignore the link displacements, which vary with the native binary layout.
        return BinaryPrimitives.ReadUInt32LittleEndian(body) == 0xA9BF7BF3
            && BinaryPrimitives.ReadUInt32LittleEndian(body[4..]) == 0xAA0003F3
            && IsArm64Call(BinaryPrimitives.ReadUInt32LittleEndian(body[8..]))
            && BinaryPrimitives.ReadUInt32LittleEndian(body[12..]) == 0xB940DA60
            && BinaryPrimitives.ReadUInt32LittleEndian(body[16..]) == 0x35000080
            && BinaryPrimitives.ReadUInt32LittleEndian(body[20..]) == 0xAA1303E0
            && BinaryPrimitives.ReadUInt32LittleEndian(body[24..]) == 0xA8C17BF3
            && BinaryPrimitives.ReadUInt32LittleEndian(body[28..]) == 0xD65F03C0
            && IsArm64Call(BinaryPrimitives.ReadUInt32LittleEndian(body[32..]))
            && BinaryPrimitives.ReadUInt32LittleEndian(body[36..]) == 0xAA1F03E1
            && IsArm64Call(BinaryPrimitives.ReadUInt32LittleEndian(body[40..]));

        static bool IsArm64Call(uint instruction) => (instruction & 0xFC000000) == 0x94000000;
    }

    private static bool IsArmV7MetadataInitTraceTarget(MethodAnalysisContext method) =>
        method.DeclaringType?.FullName switch
        {
            "COW.COWGameEntry" => method.Name == "Awake",
            "COW.UIModelCustomRoom" => method.Name == "InitDefaultCSSettingFromConfig",
            "COW.TDMLikeShopConfigDataManager" => method.Name is "GetTDMLikeConfigName" or "GetShopConfigRes",
            "COW.RoomCreateRuleDataManager" => method.Name is "GetFirstMapConfig" or "GetCSShopWeaponList",
            "GCommon.ConfigDataManager" => method.Name is "GetDataItemKey" or "GetData"
                or "ParseCSV" or "ParseCSVCapSize" or "LoadCSV" or "LoadCSVCapSize",
            _ => false,
        };

    private static int CountArmV7RuntimeMetadataInitializerCalls(ISILControlFlowGraph cfg) =>
        cfg.Instructions.Count(instruction => instruction.IsCall
            && instruction.Operands.FirstOrDefault() is Immediate immediate
            && immediate.UnsignedValue == ArmV7RuntimeMetadataInitializerAddress);

    internal static int RewriteArmV7RuntimeMetadataInitializerCalls(
        ISILControlFlowGraph cfg, bool helperFingerprintVerified)
    {
        if (!helperFingerprintVerified)
            return 0;

        var rewritten = 0;
        foreach (var instruction in cfg.Instructions)
        {
            if (!instruction.IsCall
                || instruction.Operands.FirstOrDefault() is not Immediate { Value: var target }
                || target != (long)ArmV7RuntimeMetadataInitializerAddress)
                continue;

            // The fingerprinted helper resolves the runtime metadata token supplied
            // in r0 and initializes the native metadata slot. Its TypeAnalysisContext
            // handle is already present as the call operand; on the managed side,
            // CLR metadata/type resolution replaces this process-global native slot.
            instruction.SetOperand(0, new StringLiteral(InitializeRuntimeMetadata));
            rewritten++;
        }

        return rewritten;
    }

    private static bool HasArmV7ClassInitHelperFingerprint(MethodAnalysisContext method)
    {
        var binary = method.AppContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(ArmV7ClassInitHelperAddress, out var rawOffset)
            || rawOffset < 0
            || rawOffset > binary.RawLength - ArmV7ClassInitHelperLength)
            return false;

        var raw = binary.GetRawBinaryContent().Slice((int)rawOffset, ArmV7ClassInitHelperLength);
        return MatchesArmV7ClassInitHelperFingerprint(raw);
    }

    internal static bool IsVerifiedArmV7ClassInitHelperTarget(
        ApplicationAnalysisContext appContext, ulong target)
    {
        if (!appContext.Binary.is32Bit
            || appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f)
            return false;

        var binary = appContext.Binary;
        if (target == ArmV7ClassInitHelperAddress)
        {
            if (!binary.TryMapVirtualAddressToRaw(target, out var rawOffset)
                || rawOffset < 0
                || rawOffset > binary.RawLength - ArmV7ClassInitHelperLength)
                return false;

            var raw = binary.GetRawBinaryContent().Slice(
                (int)rawOffset, ArmV7ClassInitHelperLength);
            return MatchesArmV7ClassInitHelperFingerprint(raw);
        }

        if (target == ArmV7GenericClassInitHelperAddress)
        {
            if (!binary.TryMapVirtualAddressToRaw(target, out var rawOffset)
                || rawOffset < 0
                || rawOffset > binary.RawLength - ArmV7GenericClassInitHelperLength)
                return false;

            var raw = binary.GetRawBinaryContent().Slice(
                (int)rawOffset, ArmV7GenericClassInitHelperLength);
            return MatchesArmV7GenericClassInitHelperFingerprint(raw);
        }

        return false;
    }

    internal static bool MatchesArmV7GenericClassInitHelperFingerprint(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != ArmV7GenericClassInitHelperLength)
            return false;

        Span<byte> decoded = stackalloc byte[ArmV7GenericClassInitHelperLength];
        for (var i = 0; i < decoded.Length; i++)
            decoded[i] = (byte)(raw[i] ^ 0x1F);

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(decoded.ToArray())).Replace("-", string.Empty);
        return string.Equals(digest, ArmV7GenericClassInitHelperSha256, StringComparison.Ordinal);
    }

    internal static bool MatchesArmV7ClassInitHelperFingerprint(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != ArmV7ClassInitHelperLength)
            return false;

        Span<byte> decoded = stackalloc byte[ArmV7ClassInitHelperLength];
        for (var i = 0; i < decoded.Length; i++)
            decoded[i] = (byte)(raw[i] ^ 0x1F);

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(decoded.ToArray())).Replace("-", string.Empty);
        return string.Equals(digest, ArmV7ClassInitHelperSha256, StringComparison.Ordinal);
    }

    internal static bool IsVerifiedArmV7ClassInitHelperCall(
        Instruction instruction, LocalVariable klass,
        Dictionary<LocalVariable, Instruction> definitions)
    {
        IOperand? classArgument = null;
        ulong target = 0;

        if (instruction is { OpCode: OpCode.Call, Operands: [Immediate address, LocalVariable, var classArg, ..] })
        {
            target = address.UnsignedValue;
            classArgument = classArg;
        }
        else if (instruction is { OpCode: OpCode.CallVoid, Operands: [Immediate voidAddress, var voidClassArg, ..] })
        {
            target = voidAddress.UnsignedValue;
            classArgument = voidClassArg;
        }

        if (target != ArmV7ClassInitHelperAddress || classArgument == null)
            return false;

        // The exact helper consumes only R0 (Il2CppClass*) and internally checks
        // both class-init flags. Depending on the ARMv7 lift stage, that same
        // R0 value can be represented either as a local register, a RuntimeClass
        // handle, or the direct typeof(T) metadata operand. Accept only an exact
        // managed type match with the class pointer tested by the surrounding
        // has_cctor/cctor_finished guard; unrelated register/stack values are ignored.
        if (classArgument is LocalVariable classLocal
            && ReferenceEquals(FollowCopies(classLocal, definitions), FollowCopies(klass, definitions)))
            return true;

        var argumentType = ResolveArmV7ClassMetadataType(classArgument, definitions, [], 0);
        var guardedType = ResolveArmV7ClassMetadataType(klass, definitions, [], 0);
        return argumentType != null && guardedType != null
            && MetadataResolver.IsSameType(argumentType, guardedType);
    }

    private static TypeAnalysisContext? ResolveArmV7ClassMetadataType(
        IOperand operand, Dictionary<LocalVariable, Instruction> definitions,
        HashSet<LocalVariable> visited, int depth)
    {
        if (depth >= 12)
            return null;

        switch (operand)
        {
            case RuntimeClassTypeAnalysisContext runtimeClass:
                return runtimeClass.RepresentedType;

            case TypeAnalysisContext type when type is not
                (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext
                    or StaticFieldStorageTypeAnalysisContext):
                return type;

            case LocalVariable local:
                if (local.Type is RuntimeClassTypeAnalysisContext localRuntimeClass)
                    return localRuntimeClass.RepresentedType;

                if (!visited.Add(local) || !definitions.TryGetValue(local, out var definition)
                    || definition is not { OpCode: OpCode.Move, Operands.Count: 2 })
                    return null;

                return ResolveArmV7ClassMetadataType(
                    definition.Operands[1], definitions, visited, depth + 1);

            default:
                return null;
        }
    }

    private static bool HasArmV7RuntimeMetadataInitializerFingerprint(MethodAnalysisContext method)
    {
        var binary = method.AppContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(ArmV7RuntimeMetadataInitializerAddress, out var rawOffset)
            || rawOffset < 0
            || rawOffset > binary.RawLength - ArmV7RuntimeMetadataInitializerLength)
            return false;

        var raw = binary.GetRawBinaryContent().Slice((int)rawOffset, ArmV7RuntimeMetadataInitializerLength);
        return MatchesArmV7RuntimeMetadataInitializerFingerprint(raw);
    }

    internal static bool MatchesArmV7RuntimeMetadataInitializerFingerprint(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != ArmV7RuntimeMetadataInitializerLength)
            return false;

        Span<byte> decoded = stackalloc byte[ArmV7RuntimeMetadataInitializerLength];
        for (var i = 0; i < decoded.Length; i++)
            decoded[i] = (byte)(raw[i] ^ 0x1F);

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(decoded.ToArray())).Replace("-", string.Empty);
        return string.Equals(digest, ArmV7RuntimeMetadataInitializerSha256, StringComparison.Ordinal);
    }

    // Rewrite any metadata init calls we didn't remove into movs.
    public static void RewriteUnguardedInits(MethodAnalysisContext method)
    {
        foreach (var instruction in method.ControlFlowGraph!.Instructions)
        {
            if (instruction.OpCode != OpCode.Call || instruction.Operands is not [StringLiteral { Value: InitializeRuntimeMetadata or InitializeMethod }, var result, var handle, ..])
                continue;

            instruction.OpCode = OpCode.Move;
            instruction.SetOperands(result, handle);
        }
    }

    // Removes the lazy-init guards protecting a generic method's inlined RGCTX metadata lookups.
    public static void RunRgctx(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        var rgctxOffset = method.AppContext.Binary.is32Bit ? MethodRgctxOffset32 : MethodRgctxOffset64;

        var removedAny = false;

        foreach (var guard in cfg.Blocks.ToList())
            removedAny |= TryRemoveRgctxGuard(cfg, guard, rgctxOffset);

        if (removedAny)
            DeadCodeEliminator.Run(cfg);
    }

    private static bool TryRemoveRgctxGuard(ISILControlFlowGraph cfg, Block guard, long rgctxOffset)
    {
        if (guard.BlockType != BlockType.TwoWay || guard.Successors.Count != 2
            || guard.Instructions.Count == 0 || guard.Instructions[^1].OpCode != OpCode.ConditionalJump)
            return false;

        var isRgctxGuard = guard.Instructions.Any(i =>
            i.OpCode is OpCode.CheckEqual or OpCode.CheckNotEqual
            && (IsRgctxLoad(i.Operands[1], rgctxOffset) && IsZero(i.Operands[2])
                || IsRgctxLoad(i.Operands[2], rgctxOffset) && IsZero(i.Operands[1])));

        if (!isRgctxGuard)
            return false;

        var first = guard.Successors[0];
        var second = guard.Successors[1];

        return TryExcise(cfg, guard, first, second, true, out _)
            || TryExcise(cfg, guard, second, first, true, out _);
    }

    private static bool IsRgctxLoad(IOperand operand, long rgctxOffset) =>
        operand is MemoryOperand { Index: null, Scale: 0, Base: LocalVariable { Type: RuntimeMethodInfoAnalysisContext } } memory
        && memory.Addend == rgctxOffset;

    private static bool IsZero(IOperand operand) => operand is Immediate { Value: 0 };

    public static void Run(ISILControlFlowGraph cfg, long initialisedFlagOffset)
        => Run(cfg, [initialisedFlagOffset]);

    internal static void Run(ISILControlFlowGraph cfg, IReadOnlyCollection<long> initialisedFlagOffsets,
        bool keepBareCalls = false, DominatorInfo? dominance = null, bool allowStaticFieldReloads = false)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        HashSet<LocalVariable>? redefined = null;
        foreach (var instruction in cfg.Instructions)
            if (instruction.Destination is LocalVariable destination)
            {
                if (definitions.ContainsKey(destination))
                    (redefined ??= []).Add(destination);
                definitions[destination] = instruction;
            }

        var removedAny = false;
        var discardedGuardLoads = new HashSet<Instruction>();
        List<(Block Continuation, TypeAnalysisContext Type)>? completedCctors = null;

        foreach (var guard in cfg.Blocks.ToList())
        {
            var established = keepBareCalls && MatchCctorGuard(guard, definitions) is { } match
                && match.Slow.Successors is [var continuation] && continuation == match.Fast ? match : null;
            if (!TryRemoveGuard(cfg, guard, initialisedFlagOffsets, definitions, discardedGuardLoads,
                    IsInitializedFlagValue, allowStaticFieldReloads))
                continue;
            removedAny = true;
            if (established is { } proof && guard.Successors is [var remaining] && remaining == proof.Fast
                && remaining.Predecessors is [var predecessor] && predecessor == guard)
                (completedCctors ??= []).Add((remaining, proof.Type));
        }

        if (completedCctors != null)
            RemoveRepeatedCctorReloads(cfg, definitions, completedCctors, discardedGuardLoads);
        if (!keepBareCalls)
            removedAny |= RemoveBareClassInitCalls(cfg);

        if (removedAny)
            DeadCodeEliminator.Run(cfg, discardedGuardLoads);

        bool IsInitializedFlagValue(Block block, int before, IOperand value)
        {
            // An SSA definition can dominate the store even if the intervening path contains
            // joins or back-edges. Order still matters for copies in the same block.
            for (var remaining = 16; value is LocalVariable local; remaining--)
            {
                if (remaining == 0 || redefined?.Contains(local) == true
                    || !definitions.TryGetValue(local, out var definition)
                    || definition is not { OpCode: OpCode.Move, Operands: [LocalVariable, var source] }
                    || cfg.FindBlockByInstruction(definition) is not { } definitionBlock)
                    return false;

                var index = definitionBlock.Instructions.IndexOf(definition);
                if (definitionBlock == block ? index >= before
                    : !(dominance ??= new DominatorInfo(cfg)).Dominates(definitionBlock, block))
                    return false;

                block = definitionBlock;
                before = index;
                value = source;
            }
            return value is Immediate { Value: 1 };
        }
    }

    private sealed record CctorGuard(TypeAnalysisContext Type, Instruction FlagLoad,
        Block Fast, Block Slow, Instruction Branch);

    private readonly record struct CctorFlag(TypeAnalysisContext Type, Instruction Load, LocalVariable ClassPointer,
        Block Ready, Block Slow, Instruction Branch);

    private static CctorFlag? MatchCctorFlag(Block guard, Dictionary<LocalVariable, Instruction> definitions)
    {
        if (guard.Successors is not [var first, var second] || guard.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block taken, LocalVariable condition] } branch
            || (taken != first && taken != second)
            || !definitions.TryGetValue(condition, out var nonzero)
            || nonzero is not { OpCode: OpCode.Not, Operands: [_, LocalVariable isZero] }
            || !definitions.TryGetValue(isZero, out var comparison)
            || comparison is not { OpCode: OpCode.CheckEqual, Operands: [_, LocalVariable flag, Immediate { Value: 0 }] }
            || !definitions.TryGetValue(flag, out var flagLoad)
            || flagLoad is not { OpCode: OpCode.Move, MemoryAccessSize: 4, Operands: [_, MemoryOperand
                { Base: LocalVariable klass, Index: null, Scale: 0, Addend: CctorFinishedOffset64 }] }
            || FollowCopies(klass, definitions) is not LocalVariable originalClass
            || !definitions.TryGetValue(originalClass, out var classLoad)
            || classLoad is not { OpCode: OpCode.Move, Operands: [_, TypeAnalysisContext classType] })
            return null;

        return new CctorFlag(classType, flagLoad, klass, taken, taken == first ? second : first, branch);
    }

    private static CctorGuard? MatchCctorGuard(Block guard, Dictionary<LocalVariable, Instruction> definitions)
    {
        if (MatchCctorFlag(guard, definitions) is not { } flag
            || flag.Slow.Predecessors is not [var predecessor] || predecessor != guard
            || flag.Slow.Instructions.FirstOrDefault(instruction => instruction.OpCode != OpCode.Nop) is not { } init
            || !InitializesClass(init, flag.ClassPointer, definitions))
            return null;

        return new CctorGuard(flag.Type, flag.Load, flag.Ready, flag.Slow, flag.Branch);
    }

    private static void RemoveRepeatedCctorReloads(ISILControlFlowGraph cfg,
        Dictionary<LocalVariable, Instruction> definitions,
        List<(Block Continuation, TypeAnalysisContext Type)> completedCctors, HashSet<Instruction> discardedLoads)
    {
        // Prefer the cached value when the preceding guard checked the same class
        // and there is no call or store between the two cctor checks.
        var removed = false;
        foreach (var guard in cfg.Blocks.ToArray())
        {
            if (MatchCctorGuard(guard, definitions) is not { } match
                || guard.Predecessors is not [var previous]
                || !completedCctors.Any(proof => proof.Continuation == previous && ReferenceEquals(proof.Type, match.Type))
                || !previous.Instructions.All(IsCctorCheckStep) || !guard.Instructions.All(IsCctorCheckStep)
                || !match.Slow.Instructions.SkipWhile(instruction => instruction.OpCode == OpCode.Nop)
                    .Skip(1).All(IsCctorCheckStep)
                || match.Slow.Successors.Count != 2 || !match.Slow.Successors.Contains(match.Fast)
                || match.Slow.Successors.FirstOrDefault(successor => successor != match.Fast) is not { } failure
                || failure.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop).ToArray() is not
                    [{ OpCode: OpCode.Throw, Operands: [TypeAnalysisContext { FullName: "System.NullReferenceException" }] }])
                continue;

            HashSet<Block> region = [match.Slow];
            if (HasEscapingValues(cfg, region, match.Fast))
                continue;

            Excise(cfg, guard, match.Slow, match.Fast, region);
            discardedLoads.Add(match.FlagLoad);
            removed = true;
        }

        if (removed)
            cfg.RemoveUnreachableBlocks();

        static bool IsCctorCheckStep(Instruction instruction) => instruction.OpCode is
            OpCode.Nop or OpCode.Jump or OpCode.ConditionalJump or OpCode.Phi or OpCode.Not or OpCode.CheckEqual
            || instruction is { OpCode: OpCode.Move, Destination: LocalVariable };
    }

    internal static void RunClassReloads(MethodAnalysisContext method)
    {
        if (!SupportsClassReloads(method))
            return;

        var cfg = method.ControlFlowGraph!;
        var instructions = cfg.Instructions;
        if (!instructions.Any(IsClassInitCall))
            return;

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable local)
                definitions[local] = instruction;

        var discardedLoads = new HashSet<Instruction>();
        RemoveSharedCctorGuards(cfg, definitions, discardedLoads);
        foreach (var guard in cfg.Blocks)
            TryKeepManagedReload(guard, definitions, discardedLoads);

        if (RemoveBareClassInitCalls(cfg) || discardedLoads.Count != 0)
            DeadCodeEliminator.Run(cfg, discardedLoads);
    }

    private static bool SupportsClassReloads(MethodAnalysisContext method) =>
        method.AppContext.InstructionSet is NewArmV8InstructionSet && method.AppContext.MetadataVersion == 29;

    // Multiple checks can share a single initializer, passing X0 through a phi. Match every
    // incoming edge before deleting the shared slow path and its inputs to the join.
    private static void RemoveSharedCctorGuards(ISILControlFlowGraph cfg,
        Dictionary<LocalVariable, Instruction> definitions, HashSet<Instruction> discardedLoads)
    {
        var changed = false;
        foreach (var initBlock in cfg.Blocks)
        {
            if (initBlock.Predecessors.Count < 2 || initBlock.Successors is not [var merge])
                continue;

            var init = initBlock.Instructions.FirstOrDefault(IsClassInitCall);
            if (init == null || initBlock.Instructions.Any(instruction => instruction != init
                    && instruction.OpCode is not (OpCode.Phi or OpCode.Nop or OpCode.Jump)))
                continue;

            var argIndex = init.OpCode == OpCode.Call ? 2 : 1;
            if (init.Operands.Count <= argIndex || init.Operands[argIndex] is not LocalVariable argument
                || !definitions.TryGetValue(argument, out var classPhi) || classPhi.OpCode != OpCode.Phi
                || classPhi.Operands.Count != initBlock.Predecessors.Count + 1
                || !initBlock.Instructions.Contains(classPhi))
                continue;

            // The join must immediately use a managed operation on that class. Otherwise removing
            // the guard could move an observable class initialization past unrelated code.
            var next = merge.Instructions.FirstOrDefault(instruction => instruction.OpCode is not (OpCode.Phi or OpCode.Nop)
                && instruction is not { OpCode: OpCode.Move, Operands: [LocalVariable, LocalVariable or Immediate or StringLiteral] });
            var declaringType = next switch
            {
                { IsCall: true, Operands: [MethodAnalysisContext { IsStatic: true } target, ..] } => target.DeclaringType,
                { OpCode: OpCode.Move, Operands: [LocalVariable, FieldReference { Field.IsStatic: true, Parent: null } field] }
                    => field.Field.DeclaringType,
                _ => null,
            };
            if (declaringType == null)
                continue;

            var initIndex = merge.Predecessors.IndexOf(initBlock);
            if (initIndex < 0)
                continue;

            var mergePhis = merge.Instructions.Where(instruction => instruction.OpCode == OpCode.Phi).ToArray();
            if (mergePhis.Any(phi => phi.Operands.Count != merge.Predecessors.Count + 1))
                continue;

            List<(Block Guard, CctorFlag Flag)> guards = [];
            HashSet<Block> region = [initBlock];
            for (var i = 0; i < initBlock.Predecessors.Count; i++)
            {
                var join = initBlock;
                var guard = initBlock.Predecessors[i];
                while (guard.Successors is [var successor] && successor == join
                       && guard.Predecessors is [var predecessor]
                       && guard.Instructions.All(instruction => instruction.OpCode is OpCode.Nop or OpCode.Jump)
                       && region.Add(guard))
                {
                    join = guard;
                    guard = predecessor;
                }

                if (MatchCctorFlag(guard, definitions) is not { } flag || flag.Ready != merge || flag.Slow != join
                    || !MetadataResolver.IsSameType(declaringType, flag.Type is RuntimeClassTypeAnalysisContext runtimeClass
                        ? runtimeClass.RepresentedType : flag.Type)
                    || !SameClassMetadataValue(classPhi.Operands[i + 1], flag.ClassPointer, definitions))
                    break;

                var readyIndex = merge.Predecessors.IndexOf(guard);
                if (readyIndex < 0 || mergePhis.Any(phi => !HasSameInput(phi, readyIndex, i)))
                    break;

                guards.Add((guard, flag));
            }

            if (guards.Count != initBlock.Predecessors.Count || HasEscapingValues(cfg, region, merge))
                continue;

            foreach (var phi in mergePhis)
                phi.RemoveOperandAt(initIndex + 1);
            merge.Predecessors.RemoveAt(initIndex);
            initBlock.Successors.Remove(merge);

            foreach (var (guard, flag) in guards)
            {
                guard.Successors.Remove(flag.Slow);
                flag.Slow.Predecessors.Remove(guard);
                flag.Branch.OpCode = OpCode.Jump;
                flag.Branch.SetOperands(merge);
                guard.CalculateBlockType();
                discardedLoads.Add(flag.Load);
            }
            changed = true;

            bool HasSameInput(Instruction phi, int readyIndex, int incomingIndex)
            {
                var slowValue = phi.Operands[initIndex + 1];
                if (slowValue is LocalVariable local && definitions.TryGetValue(local, out var definition)
                    && definition.OpCode == OpCode.Phi && initBlock.Instructions.Contains(definition))
                {
                    if (definition.Operands.Count != initBlock.Predecessors.Count + 1)
                        return false;
                    slowValue = definition.Operands[incomingIndex + 1];
                }

                return Equals(FollowCopies(slowValue, definitions), FollowCopies(phi.Operands[readyIndex + 1], definitions));
            }
        }

        if (changed)
            cfg.RemoveUnreachableBlocks();
    }

    // IL2CPP may reuse an earlier static field read when the class is ready and reload
    // it after the class initializer otherwise. In managed IL the reload itself handles
    // class initialization. Keep that read and its null check, and remove the native fork.
    private static void TryKeepManagedReload(Block guard, Dictionary<LocalVariable, Instruction> definitions,
        HashSet<Instruction> discardedLoads)
    {
        if (MatchCctorGuard(guard, definitions) is not (var classType, var flagLoad, var merge, var reload, var branch)
            || reload.Successors.Count != 2 || !reload.Successors.Contains(merge)
            || reload.Instructions.LastOrDefault() is not { OpCode: OpCode.ConditionalJump,
                Operands: [Block failure, LocalVariable isNull] } || failure == merge || !reload.Successors.Contains(failure))
            return;

        if (!definitions.TryGetValue(isNull, out var nullCheck)
            || nullCheck is not { OpCode: OpCode.CheckEqual, Operands: [_, LocalVariable receiver, Immediate { Value: 0 }] }
            || !definitions.TryGetValue(receiver, out var read)
            || read is not { OpCode: OpCode.Move, Operands: [_, FieldReference { Field.IsStatic: true, Parent: null } field] }
            || !MetadataResolver.IsSameType(field.Field.DeclaringType, classType))
            return;

        var operations = reload.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop).ToArray();
        if (operations.Length < 4
            || operations[operations.Length - 3] != read || operations[operations.Length - 2] != nullCheck)
            return;

        // The only extra values on the initializer edge are metadata handles.
        for (var i = 1; i < operations.Length - 3; i++)
            if (operations[i] is not { OpCode: OpCode.Move, Operands: [LocalVariable, TypeAnalysisContext] })
                return;

        if (failure.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop).ToArray() is not
            [{ OpCode: OpCode.Throw, Operands: [TypeAnalysisContext { FullName: "System.NullReferenceException" }] }])
            return;

        var fastIndex = merge.Predecessors.IndexOf(guard);
        var slowIndex = merge.Predecessors.IndexOf(reload);
        if (fastIndex < 0 || slowIndex < 0)
            return;

        var phis = merge.Instructions.Where(instruction => instruction.OpCode == OpCode.Phi).ToArray();
        var mergesReloadedField = false;
        foreach (var phi in phis)
        {
            if (phi.Operands.Count != merge.Predecessors.Count + 1)
                return;

            var fast = FollowCopies(phi.Operands[fastIndex + 1], definitions);
            var slow = FollowCopies(phi.Operands[slowIndex + 1], definitions);
            if (Equals(fast, slow))
                continue;

            if (!ReferenceEquals(slow, receiver)
                || fast is not LocalVariable cached || !definitions.TryGetValue(cached, out var cachedRead)
                || cachedRead is not { OpCode: OpCode.Move, Operands: [_, FieldReference { Parent: null } cachedField] }
                || !ReferenceEquals(cachedField.Field, field.Field))
                return;

            mergesReloadedField = true;
        }

        if (!mergesReloadedField)
            return;

        foreach (var phi in phis)
            phi.RemoveOperandAt(fastIndex + 1);
        merge.Predecessors.RemoveAt(fastIndex);
        guard.Successors.Remove(merge);
        branch.OpCode = OpCode.Jump;
        branch.SetOperands(reload);
        guard.CalculateBlockType();
        discardedLoads.Add(flagLoad);
    }

    // wasm keeps the initialized-flag check inside the class-init function, so callers make bare unguarded
    // calls with no region to excise (just drop the call)
    private static bool RemoveBareClassInitCalls(ISILControlFlowGraph cfg)
    {
        var removedAny = false;

        foreach (var block in cfg.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                if (!IsClassInitCall(instruction))
                    continue;

                instruction.OpCode = OpCode.Nop;
                instruction.SetOperands();
                removedAny = true;
            }
        }

        return removedAny;
    }

    private static bool TryRemoveGuard(ISILControlFlowGraph cfg, Block guard,
        IReadOnlyCollection<long> initialisedFlagOffsets, IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        HashSet<Instruction> discardedGuardLoads, Func<Block, int, IOperand, bool> isInitializedFlagValue,
        bool allowStaticFieldReloads)
    {
        if (guard.BlockType != BlockType.TwoWay || guard.Successors.Count != 2
            || guard.Instructions.Count == 0 || guard.Instructions[^1].OpCode != OpCode.ConditionalJump)
            return false;

        var condition = guard.Instructions[^1].Operands[1];
        var flagLoad = FindFlagLoad(condition, definitions);
        var metadataFlagAddress = flagLoad?.Operands[1] is
            MemoryOperand { IsConstant: true } metadataFlag ? (long?)metadataFlag.Addend : null;
        var hasKnownClassInitFlag = flagLoad?.Operands[1] is MemoryOperand
            { Index: null, Scale: 0, Base: LocalVariable } classFlag
            && initialisedFlagOffsets.Contains(classFlag.Addend);
        var first = guard.Successors[0];
        var second = guard.Successors[1];

        Block initEntry;
        HashSet<Block> region;
        if (TryCollectRegion(cfg, guard, first, second, false, metadataFlagAddress, isInitializedFlagValue,
                out region, allowStaticFieldReloads)
            && IsRecognizedInitializationRegion(region, hasKnownClassInitFlag, metadataFlagAddress.HasValue))
            initEntry = first;
        else if (TryCollectRegion(cfg, guard, second, first, false, metadataFlagAddress, isInitializedFlagValue,
                     out region, allowStaticFieldReloads)
            && IsRecognizedInitializationRegion(region, hasKnownClassInitFlag, metadataFlagAddress.HasValue))
            initEntry = second;
        else
            return false;

        var merge = initEntry == first ? second : first;
        Excise(cfg, guard, initEntry, merge, region);

        // A recognized metadata-initializer flag is a one-time native cache guard.
        // Once its matching initialization region has been replaced with the managed
        // metadata handle, the byte read is dead too. Discard it only when its loaded
        // value is used exclusively by the guard block; arbitrary shared byte reads
        // must remain observable.
        if (metadataFlagAddress.HasValue && flagLoad != null
            && IsConsumedOnlyByGuardCondition(cfg, guard, condition, flagLoad, definitions))
            discardedGuardLoads.Add(flagLoad);

        // These reads can be discarded only for the class pointer consumed by the recognized
        // initializer. The same offsets can occur in ordinary managed objects.
        if (flagLoad?.Operands[1] is MemoryOperand
                { Index: null, Scale: 0, Base: LocalVariable classPointer } flag
            && initialisedFlagOffsets.Contains(flag.Addend)
            && region.SelectMany(block => block.Instructions)
                .Any(instruction => InitializesClass(instruction, classPointer, definitions)))
        {
            discardedGuardLoads.Add(flagLoad);

            // Native code can obtain Il2CppClass* by dereferencing a metadata slot. Once
            // this guard is gone, drop that read too if no other instructions use its result.
            if (definitions.TryGetValue(classPointer, out var load)
                && load is { OpCode: OpCode.Move, Operands: [_, MemoryOperand
                    { Base: LocalVariable, Index: null, Scale: 0, Addend: 0 }] })
                discardedGuardLoads.Add(load);
        }

        return true;
    }

    private static bool IsConsumedOnlyByGuardCondition(
        ISILControlFlowGraph cfg, Block guard, IOperand condition, Instruction flagLoad,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (flagLoad.Destination is not LocalVariable flagValue)
            return false;

        var conditionChain = new HashSet<Instruction>();
        var pending = new Stack<IOperand>();
        var visited = new HashSet<LocalVariable>();
        pending.Push(condition);

        while (pending.Count > 0)
        {
            var operand = pending.Pop();
            if (operand is not LocalVariable local || !visited.Add(local)
                || !definitions.TryGetValue(local, out var definition))
                continue;

            if (!IsSideEffectFree(definition))
                return false;

            conditionChain.Add(definition);
            foreach (var input in definition.Operands.Skip(1))
                if (input is LocalVariable)
                    pending.Push(input);
        }

        if (!conditionChain.Contains(flagLoad))
            return false;

        // No other instruction may consume the flag value. This protects any
        // independent read of the same byte outside the recognized init guard.
        return cfg.Instructions
            .Where(instruction => instruction != flagLoad
                && instruction.Operands.Skip(1)
                    .Any(operand => ReferenceEquals(operand, flagValue)))
            .All(conditionChain.Contains);
    }

    private static Instruction? FindFlagLoad(IOperand condition,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        var visited = new HashSet<LocalVariable>();
        IOperand? value = condition;
        while (value is LocalVariable local && visited.Add(local)
               && definitions.TryGetValue(local, out var definition))
        {
            if (definition is { OpCode: OpCode.Move, Operands: [_, MemoryOperand] })
                return definition;

            value = definition switch
            {
                { OpCode: OpCode.Move or OpCode.Not, Operands: [_, var moveInput] } => moveInput,
                { OpCode: OpCode.And, Operands: [_, var andInput, Immediate { Value: 1 }] } => andInput,
                { OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                    Operands: [_, var compareInput, Immediate { Value: 0 or 1 }] } => compareInput,
                { OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                    Operands: [_, Immediate { Value: 0 or 1 }, var reverseCompareInput] } => reverseCompareInput,
                _ => null
            };
        }

        return null;
    }

    private static bool InitializesClass(Instruction instruction, LocalVariable classPointer,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (!IsClassInitCall(instruction))
            return false;

        var argumentIndex = instruction.OpCode == OpCode.Call ? 2 : 1;
        if (argumentIndex >= instruction.Operands.Count)
            return false;

        // Class pointer checks often use a scratch register, then copy it into X0 for the call.
        var visited = new HashSet<LocalVariable>();
        var argument = instruction.Operands[argumentIndex];
        while (argument is LocalVariable local && visited.Add(local))
        {
            if (ReferenceEquals(local, classPointer))
                return true;

            if (!definitions.TryGetValue(local, out var definition)
                || definition is not { OpCode: OpCode.Move, OperandWidth: null or 64,
                    Operands: [_, LocalVariable source] })
                return false;
            argument = source;
        }

        return false;
    }

    private static bool IsClassInitCall(Instruction instruction) =>
        instruction.IsCall
        && instruction.Operands is [StringLiteral { Value: ClassInitExport or ClassInitActual or ClassInitCodegen }, ..];

    private static bool IsMetadataInitCall(Instruction instruction) =>
        instruction.IsCall
        && instruction.Operands is [StringLiteral { Value: InitializeRuntimeMetadata or InitializeMethod }, ..];

    private static bool IsRecognizedInitializationRegion(HashSet<Block> region, bool hasKnownClassInitFlag,
        bool hasMetadataFlagAddress)
    {
        var instructions = region.SelectMany(block => block.Instructions);
        if (instructions.Any(IsClassInitCall))
            return hasKnownClassInitFlag;

        return hasMetadataFlagAddress && instructions.Any(IsMetadataInitCall);
    }

    private static bool TryExcise(ISILControlFlowGraph cfg, Block guard, Block initEntry, Block merge,
        bool allowMetadataInitWithoutStore, out HashSet<Block> region)
    {
        if (!TryCollectRegion(cfg, guard, initEntry, merge, allowMetadataInitWithoutStore, null, null, out region))
            return false;

        Excise(cfg, guard, initEntry, merge, region);
        return true;
    }

    internal static bool TryCollectRegion(ISILControlFlowGraph cfg, Block guard, Block initEntry, Block merge,
        bool allowMetadataInitWithoutStore, long? metadataFlagAddress, Func<Block, int, IOperand, bool>? isInitializedFlagValue,
        out HashSet<Block> region, bool allowStaticFieldReloads = false,
        Func<Instruction, bool>? additionalClassInitCall = null,
        Func<Instruction, bool>? additionalRuntimeMemoryLoad = null,
        Action<string>? diagnostic = null)
    {
        region = [];

        if (initEntry == merge || initEntry == guard || merge == cfg.EntryBlock || merge == cfg.ExitBlock)
        {
            diagnostic?.Invoke($"Invalid region endpoints: initEntry={initEntry.ID}, guard={guard.ID}, merge={merge.ID}, entry={cfg.EntryBlock.ID}, exit={cfg.ExitBlock.ID}.");
            return false;
        }

        var sawMetadataInit = false;
        var sawClassInit = false;
        var sawFlagStore = false;
        var reconverges = false;

        var queue = new Queue<Block>();
        queue.Enqueue(initEntry);

        while (queue.Count > 0)
        {
            var block = queue.Dequeue();

            if (block == merge)
            {
                reconverges = true;
                continue;
            }

            // The region must not run into the method boundary or loop back through the guard.
            if (block == cfg.EntryBlock || block == cfg.ExitBlock || block == guard)
            {
                diagnostic?.Invoke($"Initializer region reached a forbidden boundary block {block.ID}.");
                return false;
            }

            if (!region.Add(block))
                continue;

            if (!ClassifyBlock(block, metadataFlagAddress, isInitializedFlagValue,
                    ref sawMetadataInit, ref sawClassInit, ref sawFlagStore, additionalClassInitCall))
            {
                diagnostic?.Invoke($"Initializer region block {block.ID} contains an unclassified instruction: {string.Join(" | ", block.Instructions.Where(instruction => !IsSideEffectFree(instruction) && !IsClassInitCall(instruction) && additionalClassInitCall?.Invoke(instruction) != true && !IsMetadataInitCall(instruction)).Select(instruction => instruction.ToString()))}.");
                return false;
            }

            foreach (var successor in block.Successors)
                queue.Enqueue(successor);
        }

        if (!reconverges || !(sawClassInit || sawMetadataInit && (sawFlagStore || allowMetadataInitWithoutStore)))
        {
            diagnostic?.Invoke($"Initializer region did not prove reconvergence/init effect: reconverges={reconverges}, classInit={sawClassInit}, metadataInit={sawMetadataInit}, flagStore={sawFlagStore}.");
            return false;
        }

        var collected = region;
        foreach (var block in collected)
        {
            if (block.Predecessors.Any(predecessor => predecessor != guard && !collected.Contains(predecessor)))
            {
                diagnostic?.Invoke($"Initializer block {block.ID} has an external predecessor: {string.Join(",", block.Predecessors.Where(predecessor => predecessor != guard && !collected.Contains(predecessor)).Select(predecessor => predecessor.ID))}.");
                return false;
            }
            if (block.Successors.Any(successor => successor != merge && !collected.Contains(successor)))
            {
                diagnostic?.Invoke($"Initializer block {block.ID} has an external successor: {string.Join(",", block.Successors.Where(successor => successor != merge && !collected.Contains(successor)).Select(successor => successor.ID))}.");
                return false;
            }
        }

        var memoryReadsAllowed = HasOnlyRuntimeMemoryReads(cfg, region, guard, merge,
            allowStaticFieldReloads && metadataFlagAddress.HasValue && sawMetadataInit && sawFlagStore && !sawClassInit,
            additionalRuntimeMemoryLoad);
        if (!memoryReadsAllowed)
        {
            diagnostic?.Invoke($"Initializer region contains an unverified dynamic memory read: {string.Join(" | ", region.SelectMany(block => block.Instructions).Where(instruction => instruction is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand { IsConstant: false }] } && additionalRuntimeMemoryLoad?.Invoke(instruction) != true).Select(instruction => instruction.ToString()))}.");
            return false;
        }

        var hasEscapes = HasEscapingValues(cfg, region, merge);
        if (hasEscapes)
            diagnostic?.Invoke($"Initializer region has escaping values defined in blocks {string.Join(",", region.Select(block => block.ID))}.");
        return !hasEscapes;
    }

    private static bool HasOnlyRuntimeMemoryReads(ISILControlFlowGraph cfg, HashSet<Block> region,
        Block guard, Block merge, bool allowStaticFieldReloads,
        Func<Instruction, bool>? additionalRuntimeMemoryLoad = null)
    {
        var dynamicLoads = region.SelectMany(block => block.Instructions).Where(instruction => instruction is
            { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand { IsConstant: false }] }).ToList();
        if (dynamicLoads.Count == 0)
            return true;

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in cfg.Instructions)
            if (instruction.Destination is LocalVariable local)
                definitions[local] = instruction;

        var runtimeLoads = new HashSet<Instruction>();
        foreach (var call in region.SelectMany(block => block.Instructions).Where(instruction => instruction.IsCall))
        {
            var argumentIndex = call.OpCode == OpCode.Call ? 2 : 1;
            if (argumentIndex >= call.Operands.Count)
                continue;

            var path = new List<Instruction>();
            if (TraceMetadataSlot(call.Operands[argumentIndex], path, [], 0))
                runtimeLoads.UnionWith(path);
        }

        return dynamicLoads.All(instruction => runtimeLoads.Contains(instruction)
            || additionalRuntimeMemoryLoad?.Invoke(instruction) == true
            || allowStaticFieldReloads && IsEquivalentStaticFieldReload(instruction, guard, merge, region, definitions));

        // Accept bounded copies and +0 indirections rooted in an absolute metadata slot. A
        // random object-field read in the same region must retain its possible null exception.
        bool TraceMetadataSlot(IOperand operand, List<Instruction> path, HashSet<LocalVariable> visited, int depth)
        {
            if (depth >= 16 || operand is not LocalVariable local || !visited.Add(local)
                || !definitions.TryGetValue(local, out var definition)
                || definition is not { OpCode: OpCode.Move, Operands: [_, var source] })
                return false;

            path.Add(definition);
            return source switch
            {
                MemoryOperand { IsConstant: true } => true,
                TypeAnalysisContext and not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext) => true,
                LocalVariable copy => TraceMetadataSlot(copy, path, visited, depth + 1),
                MemoryOperand { Index: null, Scale: 0, Addend: 0, Base: LocalVariable pointer }
                    => TraceMetadataSlot(pointer, path, visited, depth + 1),
                _ => false,
            };
        }
    }

    internal static bool IsEquivalentStaticFieldReload(Instruction reload, Block guard, Block merge,
        HashSet<Block> region, Dictionary<LocalVariable, Instruction> definitions,
        IOperand? expectedClass = null)
    {
        if (reload.MemoryAccessSize is not (4 or 8) || reload.Operands is not [LocalVariable, MemoryOperand])
            return false;

        var fastIndex = merge.Predecessors.IndexOf(guard) + 1;
        if (fastIndex == 0 || reload.Destination is not LocalVariable local
            || StaticFieldOwner(reload) is not { } owner
            || expectedClass != null && (expectedClass is not LocalVariable expectedLocal
                || ClassMetadataOwner(expectedLocal) is not { } expectedOwner
                || !MetadataResolver.IsSameType(owner, expectedOwner)))
            return false;

        // Only discard a reload if the surviving edge already supplies the same
        // class's storage to the merge. An arbitrary object read can still throw.
        var replaced = false;
        foreach (var phi in merge.Instructions)
        {
            if (phi.OpCode != OpCode.Phi || phi.Operands.Count != merge.Predecessors.Count + 1)
                continue;
            var usesReload = false;
            for (var i = 1; i < phi.Operands.Count; i++)
                if (region.Contains(merge.Predecessors[i - 1])
                    && ReferenceEquals(FollowCopies(phi.Operands[i], definitions), local))
                    usesReload = true;
            if (!usesReload)
                continue;

            if (FollowCopies(phi.Operands[fastIndex], definitions) is not LocalVariable fastValue
                || !definitions.TryGetValue(fastValue, out var fastLoad)
                || StaticFieldOwner(fastLoad) is not { } fastOwner
                || !MetadataResolver.IsSameType(owner, fastOwner))
                return false;

            replaced = true;
        }
        return replaced;

        TypeAnalysisContext? StaticFieldOwner(Instruction load)
        {
            if (load is not { OpCode: OpCode.Move, MemoryAccessSize: var pointerSize,
                    Operands: [LocalVariable, MemoryOperand { Base: LocalVariable klass,
                        Index: null, Scale: 0, Addend: var offset }] }
                || pointerSize is not (4 or 8)
                || offset != (pointerSize == 4 ? 0x5C : 0xB8))
                return null;

            return ClassMetadataOwner(klass);
        }

        TypeAnalysisContext? ClassMetadataOwner(LocalVariable klass)
        {
            return ResolveClassMetadataOwner(klass, [], 0);
        }

        TypeAnalysisContext? ResolveClassMetadataOwner(
            LocalVariable klass, HashSet<LocalVariable> visited, int depth)
        {
            if (depth >= 16 || !visited.Add(klass))
                return null;

            if (klass.Type is RuntimeClassTypeAnalysisContext runtimeClass)
                return runtimeClass.RepresentedType;

            if (!definitions.TryGetValue(klass, out var definition))
                return null;

            if (definition is { OpCode: OpCode.Move, Operands: [_, TypeAnalysisContext type] }
                && type is not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext
                    or StaticFieldStorageTypeAnalysisContext))
                return type is RuntimeClassTypeAnalysisContext represented
                    ? represented.RepresentedType
                    : type;

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                return ResolveClassMetadataOwner(source, visited, depth + 1);

            if (definition is not { OpCode: OpCode.Phi, Operands: [LocalVariable, ..] })
                return null;

            TypeAnalysisContext? commonOwner = null;
            foreach (var input in definition.Operands.Skip(1))
            {
                var inputOwner = input switch
                {
                    LocalVariable inputLocal => ResolveClassMetadataOwner(inputLocal, new HashSet<LocalVariable>(visited), depth + 1),
                    RuntimeClassTypeAnalysisContext inputRuntimeClass => inputRuntimeClass.RepresentedType,
                    TypeAnalysisContext inputType when inputType is not (RuntimeMethodInfoAnalysisContext
                        or RuntimeFieldInfoAnalysisContext or StaticFieldStorageTypeAnalysisContext) => inputType,
                    _ => null,
                };
                if (inputOwner == null || commonOwner != null
                    && !MetadataResolver.IsSameType(commonOwner, inputOwner))
                    return null;
                commonOwner ??= inputOwner;
            }

            return commonOwner;
        }
    }

    // A local computed inside a discarded region must not become an uninitialized value in the
    // surviving method. Merge-phi inputs from discarded edges are removed by Excise itself.
    internal static bool HasEscapingValues(ISILControlFlowGraph cfg, HashSet<Block> region, Block merge)
    {
        var definitions = new HashSet<LocalVariable>(region.SelectMany(block => block.Instructions)
            .Select(instruction => instruction.Destination).OfType<LocalVariable>());
        if (definitions.Count == 0)
            return false;

        foreach (var block in cfg.Blocks)
        {
            if (region.Contains(block))
                continue;

            foreach (var instruction in block.Instructions)
            {
                if (block == merge && instruction.OpCode == OpCode.Phi)
                {
                    if (instruction.Operands.Count != merge.Predecessors.Count + 1)
                        return true;

                    for (var i = 1; i < instruction.Operands.Count; i++)
                    {
                        if (!region.Contains(merge.Predecessors[i - 1])
                            && instruction.Operands[i] is LocalVariable input && definitions.Contains(input))
                            return true;
                    }
                }
                else if (DeadCodeEliminator.UsedLocals(instruction).Any(definitions.Contains))
                    return true;
            }
        }

        return false;
    }

    // A region block is acceptable only if every instruction is intra-region control flow, an init
    // call, the flag store, or otherwise side-effect-free (writes a local, not memory). A managed call
    // or any other store would have an effect we cannot silently drop, so it disqualifies the region.
    private static bool ClassifyBlock(Block block, long? metadataFlagAddress,
        Func<Block, int, IOperand, bool>? isInitializedFlagValue, ref bool sawMetadataInit, ref bool sawClassInit,
        ref bool sawFlagStore, Func<Instruction, bool>? additionalClassInitCall = null)
    {
        for (var index = 0; index < block.Instructions.Count; index++)
        {
            var instruction = block.Instructions[index];
            switch (instruction.OpCode)
            {
                case OpCode.Jump:
                    break;

                case OpCode.Call or OpCode.CallVoid:
                    if (IsClassInitCall(instruction) || additionalClassInitCall?.Invoke(instruction) == true)
                        sawClassInit = true;
                    else if (IsMetadataInitCall(instruction))
                        sawMetadataInit = true;
                    else
                        return false;

                    break;

                case OpCode.Move when instruction.Operands is [MemoryOperand { IsConstant: true } flag, var value]
                    && metadataFlagAddress == flag.Addend
                    && isInitializedFlagValue?.Invoke(block, index, value) == true:
                    sawFlagStore = true;
                    break;

                default:
                    if (!IsSideEffectFree(instruction))
                        return false;
                    break;
            }
        }

        return true;
    }

    // True for instructions that only compute a value into a local (or do nothing). A store - any
    // instruction whose destination operand is a memory or field reference rather than a local - is
    // excluded, as is anything that transfers control or merges values (phi/return/indirect).
    private static bool IsSideEffectFree(Instruction instruction) =>
        instruction.OpCode switch
        {
            OpCode.Nop => true,
            OpCode.Move when instruction.Operands is [_, FieldReference or ArrayAccess or ArrayLength] => false,
            OpCode.Move or OpCode.Add or OpCode.Subtract or OpCode.Multiply
                or OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned
                or OpCode.And or OpCode.Or or OpCode.Xor
                or OpCode.Not or OpCode.Negate
                or (>= OpCode.CheckEqual and <= OpCode.CheckLessOrEqualUnsigned)
                => instruction.Operands is [LocalVariable, ..],
            _ => false,
        };

    internal static void Excise(ISILControlFlowGraph cfg, Block guard, Block initEntry, Block merge,
        HashSet<Block> region, Block? continuation = null)
    {
        // 1. Repair the merge's phis: drop the inputs from the region's back-edges.
        for (var i = merge.Predecessors.Count - 1; i >= 0; i--)
        {
            if (!region.Contains(merge.Predecessors[i]))
                continue;

            foreach (var phi in merge.Instructions)
                if (phi.OpCode == OpCode.Phi && 1 + i < phi.Operands.Count)
                    phi.RemoveOperandAt(1 + i);

            merge.Predecessors.RemoveAt(i);
        }

        // 2. Fold the guard so it goes straight to the merge.
        guard.Successors.Remove(initEntry);
        initEntry.Predecessors.Remove(guard);

        var terminator = guard.Instructions[^1];
        terminator.OpCode = OpCode.Jump;
        terminator.SetOperands(continuation ?? merge);
        guard.CalculateBlockType();

        // 3. Delete the region.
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
    }
}
