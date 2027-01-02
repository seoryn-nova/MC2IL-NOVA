using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;

namespace MC2IL.Core.Analysis;

internal static class ClassHierarchyTestRecovery
{
    private const int HierarchyDepthOffset = 0x12C;
    private const int HierarchyOffset = 0xC8;
    private const int PointerSize = 8;

    public static void Run(MethodAnalysisContext method)
    {
        var graph = method.ControlFlowGraph!;
        if (method.AppContext is { MetadataVersion: 24.1f, InstructionSet: ArmV7InstructionSet })
        {
            // Recovery may remove now-unreachable helper blocks from the CFG.
            // Iterate over a stable snapshot and skip blocks removed by an earlier
            // rewrite instead of mutating graph.Blocks during its enumerator.
            foreach (var block in graph.Blocks.ToArray())
                if (graph.Blocks.Contains(block) && block.BlockType == BlockType.TwoWay)
                    RecoverArmV7Guard(method, graph, block);

            // Some 1.62.2 methods reuse Il2CppClass/depth temporaries after the
            // hierarchy branch or add harmless Not/arithmetical bridge operations.
            // A second, data-flow-driven pass preserves those live definitions and
            // rewrites only the exact hierarchy predicate and its failure edge.
            foreach (var block in graph.Blocks.ToArray())
                if (graph.Blocks.Contains(block) && block.BlockType == BlockType.TwoWay)
                    RecoverArmV7ExtendedClassHierarchyTest(method, graph, block);

            // Exact sealed-type checks that read object->klass directly can be emitted as
            // managed isinst operations when the original CFG proves a non-null receiver.
            // This generalizes the startup-specific rewrite without changing non-sealed
            // exact-type comparisons or removing the original null-check behavior.
            foreach (var block in graph.Blocks.ToArray())
                if (graph.Blocks.Contains(block))
                    TryRewriteArmV7SealedRuntimeTypeComparison(graph, block);

            // COWGameEntry.Awake and GameStartup startup paths use direct Il2CppClass*
            // equality checks before throwing for failed sealed runtime casts.
            RecoverArmV7KnownDirectRuntimeTypeCasts(method, graph);
            RecoverArmV7GenericCreateUiInvalidCastFailure(method, graph);
            RecoverArmV7LoadScriptObjectInvalidCastFailure(method, graph);
            // StartLauncher captures a Boolean in a compiler-generated closure. The
            // ARMv7 native code takes the address of its exact +8 field and reads it
            // later through a stack/register alias; bind that proven address back to
            // the metadata-backed field instead of emitting an unsafe pointer read.
            RecoverArmV7StartLauncherCapturedBoolField(method, graph);
            return;
        }

        if (method.AppContext is not { MetadataVersion: 29, InstructionSet: NewArmV8InstructionSet })
            return;

        foreach (var block in graph.Blocks)
            if (block.BlockType == BlockType.TwoWay)
                RecoverGuard(graph, block);
    }

    private static void RecoverGuard(ISILControlFlowGraph graph, Block depthBlock)
    {
        var depthInstructions = depthBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        if (depthInstructions is not [var objectClassLoad, var targetClassLoad, var objectDepthLoad,
                var targetDepthLoad, var depthComparison, var depthBranch]
            || LoadBase(objectClassLoad, 0, PointerSize) is not { Type: { } receiverType } receiver
            || !IlGenerator.IsManagedReference(receiverType)
            || targetClassLoad is not { OpCode: OpCode.Move,
                Operands: [LocalVariable targetClass, TypeAnalysisContext targetType] }
            || targetClassLoad.MemoryAccessSize is not (null or PointerSize)
            || targetType is not { Definition: not null, IsInterface: false, IsValueType: false, GenericParameters.Count: 0 }
            || targetType.IsDelegate
            || !ReferenceEquals(LoadBase(objectDepthLoad, HierarchyDepthOffset, 1), objectClassLoad.Destination)
            || !ReferenceEquals(LoadBase(targetDepthLoad, HierarchyDepthOffset, 1), targetClass)
            || targetDepthLoad.Destination is not LocalVariable targetDepth
            || depthComparison is not { OpCode: OpCode.CheckLessUnsigned or OpCode.CheckGreaterOrEqualUnsigned, OperandWidth: 32,
                Operands: [LocalVariable depthCondition, LocalVariable actualDepth, LocalVariable requiredDepth] }
            || actualDepth != objectDepthLoad.Destination || requiredDepth != targetDepth
            || depthBranch is not { OpCode: OpCode.ConditionalJump, Operands: [Block depthBranchTarget, LocalVariable depthTest] }
            || depthTest != depthCondition || depthBlock.Successors.Count != 2 || !depthBlock.Successors.Contains(depthBranchTarget))
            return;

        // Native checks can be emitted with either polarity: branch on depth < target
        // to the failure block, or branch on depth >= target to the membership test.
        var branchTargetsMembership = depthComparison.OpCode == OpCode.CheckGreaterOrEqualUnsigned;
        var membershipBlock = branchTargetsMembership
            ? depthBranchTarget
            : depthBlock.Successors.First(block => block != depthBranchTarget);
        var failure = branchTargetsMembership
            ? depthBlock.Successors.First(block => block != depthBranchTarget)
            : depthBranchTarget;
        var membershipInstructions = membershipBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        if (membershipBlock.Predecessors is not [var predecessor] || predecessor != depthBlock
            || membershipBlock.Successors.Count != 2
            || membershipInstructions is not [var hierarchyLoad, var scaleDepth, var addAddress,
                var ancestorLoad, var compareClass, var membershipBranch]
            || !ReferenceEquals(LoadBase(hierarchyLoad, HierarchyOffset, PointerSize), objectClassLoad.Destination)
            || scaleDepth is not { OpCode: OpCode.ShiftLeft, OperandWidth: 64,
                Operands: [LocalVariable scaled, LocalVariable depth, Immediate { Value: 3 }] } || depth != targetDepth
            || addAddress is not { OpCode: OpCode.Add, OperandWidth: null or 64,
                Operands: [LocalVariable ancestorAddress, LocalVariable hierarchy, LocalVariable offset] }
            || hierarchy != hierarchyLoad.Destination || offset != scaled
            || LoadBase(ancestorLoad, -PointerSize, PointerSize) != ancestorAddress
            || compareClass is not { OpCode: OpCode.CheckNotEqual, OperandWidth: null or 64,
                Operands: [LocalVariable condition, LocalVariable ancestor, var comparedType] }
            || ancestor != ancestorLoad.Destination
            || !(ReferenceEquals(comparedType, targetClass)
                || comparedType is TypeAnalysisContext compared && MetadataResolver.IsSameType(compared, targetType))
            || membershipBranch is not { OpCode: OpCode.ConditionalJump, Operands: [Block miss, LocalVariable classTest] }
            || !membershipBlock.Successors.Contains(miss) || classTest != condition || !HasCheckedReceiver(depthBlock, receiver))
            return;

        var replaced = new HashSet<Instruction>(depthInstructions.Concat(membershipInstructions));
        var nativeLocals = new HashSet<LocalVariable>(replaced.Select(i => i.Destination).OfType<LocalVariable>());
        if (graph.Instructions.Any(i => !replaced.Contains(i)
                && (DeadCodeEliminator.UsedLocals(i).Any(nativeLocals.Contains)
                    || i.Operands.Any(o => o is AddressOf address && ReferenceEquals(address.Target, receiver)))))
            return;

        // A class is assignable when its hierarchy is deep enough and the ancestor
        // at targetDepth - 1 matches the target. Emit both conditions as one isinst.
        var match = new LocalVariable("matchedType", ancestor.Register, targetType);
        compareClass.OpCode = OpCode.CheckEqual;
        compareClass.OperandWidth = null;
        compareClass.SetOperands(condition, match, new Immediate(0));
        membershipBlock.Instructions = [new Instruction(-1, OpCode.IsInstance, [match, receiver, targetType]),
            compareClass, membershipBranch];

        depthBranch.OpCode = OpCode.Jump;
        depthBranch.SetOperands(membershipBlock);
        depthBlock.Instructions = [depthBranch];
        graph.RemoveEdge(depthBlock, failure);
        depthBlock.CalculateBlockType();

        var success = membershipBlock.Successors.First(block => block != failure);
        if (success.Predecessors is [var test] && test == membershipBlock)
            foreach (var instruction in success.Instructions)
            {
                if (ReferenceEquals(instruction.Destination, receiver))
                    break;
                if (instruction is { OpCode: OpCode.Move, Operands: [FieldReference field, LocalVariable value] }
                    && value == receiver && MetadataResolver.IsSameType(field.Field.FieldType, targetType))
                    instruction.SetOperand(1, match);
            }
    }


    // Unity 2018.4 / metadata 24.1 ARMv7 uses a 32-bit Il2CppClass layout:
    // typeHierarchyDepth at +0xB8 and typeHierarchy at +0x64. Require the
    // complete native control-flow shape before rewriting it as a managed type test.
    private static void RecoverArmV7Guard(MethodAnalysisContext method, ISILControlFlowGraph graph, Block depthBlock)
    {
        const int pointerSize = 4;
        const int hierarchyDepthOffset = 0xB8;
        const int hierarchyOffset = 0x64;

        void Trace(string stage, string detail)
        {
            if (method.ShouldTraceFfnovaSemantic || (method.UnderlyingPointer & ~1UL) == 0x01F640F4UL)
                Console.Error.WriteLine($"[FFNOVA_ARMV7_CLASS_HIERARCHY] method={method.FullName} pointer=0x{(method.UnderlyingPointer & ~1UL):X8} block={depthBlock} stage={stage} {detail}");
        }

        var depthInstructions = depthBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        Trace("DEPTH_BLOCK", $"type={depthBlock.BlockType} predecessors={depthBlock.Predecessors.Count} successors={depthBlock.Successors.Count} instructions={string.Join(" || ", depthInstructions.Select(i => i.ToString()))}");
        // Unity 2018.4 callers do not use a single fixed ordering for the four
        // class/depth loads. ResourceManager.Init loads objectClass, objectDepth,
        // targetClass, targetDepth, whereas other 1.62.2 methods load targetClass
        // first. Identify every load by its exact source, offset, and access width;
        // keep comparison and branch order strict.
        if (depthInstructions.Length != 6)
        {
            Trace("DEPTH_REJECT", $"count={depthInstructions.Length}; expected=6; instructions={string.Join(" || ", depthInstructions.Select(i => i.ToString()))}");
            return;
        }

        var depthLoads = depthInstructions.Take(4).ToArray();
        var targetClassCandidates = depthLoads.Where(instruction =>
            instruction is { OpCode: OpCode.Move,
                Operands: [LocalVariable, TypeAnalysisContext] }).ToArray();
        var objectClassCandidates = depthLoads.Where(instruction =>
            LoadBase(instruction, 0, pointerSize) != null).ToArray();
        if (targetClassCandidates.Length != 1 || objectClassCandidates.Length != 1
            || targetClassCandidates[0].MemoryAccessSize is not (null or pointerSize)
            || targetClassCandidates[0] is not
                { Operands: [LocalVariable targetClass, TypeAnalysisContext targetType] }
            || targetType is not
                { Definition: not null, IsInterface: false, IsValueType: false, GenericParameters.Count: 0 }
            || targetType.IsDelegate)
        {
            Trace("DEPTH_REJECT", $"class loads are not unique exact candidates; targetCandidates={targetClassCandidates.Length}; objectCandidates={objectClassCandidates.Length}; instructions={string.Join(" || ", depthLoads.Select(i => i.ToString()))}");
            return;
        }

        var targetClassLoad = targetClassCandidates[0];
        var objectClassLoad = objectClassCandidates[0];
        var receiver = LoadBase(objectClassLoad, 0, pointerSize);
        if (receiver?.Type is not { } receiverType || !IlGenerator.IsManagedReference(receiverType))
        {
            Trace("DEPTH_REJECT", $"object-class load does not reference a managed receiver: {objectClassLoad}");
            return;
        }

        var targetDepthCandidates = depthLoads.Where(instruction =>
            ReferenceEquals(LoadBase(instruction, hierarchyDepthOffset, 1), targetClass)).ToArray();
        var objectDepthCandidates = depthLoads.Where(instruction =>
            ReferenceEquals(LoadBase(instruction, hierarchyDepthOffset, 1), objectClassLoad.Destination)).ToArray();
        if (targetDepthCandidates.Length != 1 || objectDepthCandidates.Length != 1
            || ReferenceEquals(targetDepthCandidates[0], objectDepthCandidates[0])
            || targetDepthCandidates[0].Destination is not LocalVariable targetDepth)
        {
            Trace("DEPTH_REJECT", $"depth loads are not unique exact candidates; targetDepthCandidates={targetDepthCandidates.Length}; objectDepthCandidates={objectDepthCandidates.Length}");
            return;
        }

        var targetDepthLoad = targetDepthCandidates[0];
        var objectDepthLoad = objectDepthCandidates[0];
        var depthComparison = depthInstructions[4];
        var depthBranch = depthInstructions[5];
        if (depthComparison is not { OpCode: OpCode.CheckLessUnsigned, OperandWidth: 32,
                Operands: [LocalVariable depthCondition, LocalVariable actualDepth, LocalVariable requiredDepth] }
            || actualDepth != objectDepthLoad.Destination || requiredDepth != targetDepth
            || depthBranch is not { OpCode: OpCode.ConditionalJump, Operands: [Block depthFailure, LocalVariable depthTest] }
            || depthTest != depthCondition || depthBlock.Successors.Count != 2
            || !depthBlock.Successors.Contains(depthFailure))
        {
            Trace("DEPTH_REJECT", $"comparison/branch shape failed; compare={depthComparison}; branch={depthBranch}; targetDepth={targetDepth}; objectDepth={objectDepthLoad.Destination}");
            return;
        }

        Trace("DEPTH_ACCEPT", $"loadOrder={string.Join(",", depthLoads.Select(i => i.Index))}; receiver={receiver} targetType={targetType.FullName}; targetClass={targetClass}; objectClass={objectClassLoad.Destination}; targetDepth={targetDepth}; objectDepth={objectDepthLoad.Destination}");
        var membershipBlock = depthBlock.Successors.First(block => block != depthFailure);
        var membershipInstructions = membershipBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        var hasDoubleNotBranchBridge = HasDoubleNotBranchBridge(membershipInstructions);
        var normalizedMembershipInstructions = hasDoubleNotBranchBridge
            ? membershipInstructions.Where(instruction => instruction.OpCode != OpCode.Not).ToArray()
            : membershipInstructions;
        Trace("MEMBERSHIP_BLOCK", $"type={membershipBlock.BlockType} predecessors={membershipBlock.Predecessors.Count} successors={membershipBlock.Successors.Count} instructions={string.Join(" || ", membershipInstructions.Select(i => i.ToString()))}");
        if (membershipBlock.Predecessors is not [var predecessor] || predecessor != depthBlock
            || membershipBlock.Successors.Count != 2
            || normalizedMembershipInstructions is not [var hierarchyLoad, var scaleDepth, var addAddress,
                var ancestorLoad, var compareClass, var membershipBranch]
            || !ReferenceEquals(LoadBase(hierarchyLoad, hierarchyOffset, pointerSize), objectClassLoad.Destination)
            || scaleDepth is not { OpCode: OpCode.ShiftLeft, OperandWidth: 32,
                Operands: [LocalVariable scaled, LocalVariable depth, Immediate { Value: 2 }] }
            || depth != targetDepth
            || addAddress is not { OpCode: OpCode.Add, OperandWidth: null or 32,
                Operands: [LocalVariable ancestorAddress, LocalVariable hierarchy, LocalVariable offset] }
            || hierarchy != hierarchyLoad.Destination || offset != scaled
            || LoadBase(ancestorLoad, -pointerSize, pointerSize) != ancestorAddress
            || compareClass is not { OpCode: OpCode.CheckEqual, OperandWidth: null or 32,
                Operands: [LocalVariable condition, LocalVariable ancestor, var comparedType] }
            || ancestor != ancestorLoad.Destination
            || !(ReferenceEquals(comparedType, targetClass)
                || comparedType is TypeAnalysisContext compared && MetadataResolver.IsSameType(compared, targetType))
            || membershipBranch is not { OpCode: OpCode.ConditionalJump, Operands: [Block match, LocalVariable classTest] }
            || !membershipBlock.Successors.Contains(match)
            || (!hasDoubleNotBranchBridge && classTest != condition)
            || !HasCheckedReceiver(depthBlock, receiver))
        {
            Trace("MEMBERSHIP_REJECT", $"count={membershipInstructions.Length}; normalized={normalizedMembershipInstructions.Length}; doubleNot={hasDoubleNotBranchBridge}; receiverNonNull={HasCheckedReceiver(depthBlock, receiver)}; instructions={string.Join(" || ", membershipInstructions.Select(i => i.ToString()))}");
            return;
        }

        Trace("MEMBERSHIP_ACCEPT", "exact ARMv7 type hierarchy and receiver check matched");
        var miss = membershipBlock.Successors.First(block => block != match);
        var isOriginalLoadPendingGame = (method.UnderlyingPointer & ~1UL) == 0x01F640F4UL;
        if (isOriginalLoadPendingGame)
        {
            if (!TryRewriteArmV7InvalidCastFailure(method, graph, depthBlock, membershipBlock, depthFailure, miss,
                    targetType, out var castFailureDetail))
            {
                Trace("CAST_FAILURE_REJECT", castFailureDetail);
                method.AnalysisWarnings.Add(
                    $"FFNOVA_ARMV7_CAST_FAILURE_REJECTED Method={method.FullNameWithSignature} {castFailureDetail}");
                return;
            }
            Trace("CAST_FAILURE_REWRITE", castFailureDetail);
            graph.RemoveUnreachableBlocks();
        }
        else if (!TryFindEquivalentNullFailureJoin(
                     depthFailure, miss, out var nullFailureJoin, out var nullResultLocals))
        {
            Trace("NULL_FAILURE_REJECT",
                $"depthFailure={depthFailure.ID} miss={miss.ID}; "
                + $"depthFlow={DescribeFailureRegion(depthFailure)}; "
                + $"missFlow={DescribeFailureRegion(miss)}");
            return;
        }
        else
        {
            Trace("NULL_FAILURE_ACCEPT",
                $"depthFailure={depthFailure.ID} and miss={miss.ID} converge at B{nullFailureJoin!.ID}; "
                + $"both paths prove null result local(s)={string.Join(",", nullResultLocals.Select(local => local.Name))}; "
                + "only local-to-local/null moves and the one-way bridge are accepted");
        }

        var replaced = new HashSet<Instruction>(depthInstructions.Concat(membershipInstructions));
        var nativeLocals = new HashSet<LocalVariable>(replaced.Select(i => i.Destination).OfType<LocalVariable>());
        var escapingUses = graph.Instructions
            .Where(i => !replaced.Contains(i))
            .SelectMany(i => DeadCodeEliminator.UsedLocals(i).Where(nativeLocals.Contains).Select(local => $"{i} => {local}"))
            .ToArray();
        var receiverAddressEscapes = graph.Instructions.Any(i => !replaced.Contains(i)
            && i.Operands.Any(o => o is AddressOf address && ReferenceEquals(address.Target, receiver)));
        if (escapingUses.Length > 0 || receiverAddressEscapes)
        {
            Trace("LIVE_NATIVE_LOCALS", $"uses={string.Join(" || ", escapingUses)} receiverAddressEscapes={receiverAddressEscapes}");
            return;
        }

        Trace("REWRITE", "replacing native hierarchy chain with IsInstance");
        // IsInstance yields null on failure. Invert the native success edge so the
        // managed null comparison branches to the original miss block.
        var matchedType = new LocalVariable("matchedType", ancestor.Register, targetType);
        compareClass.OpCode = OpCode.CheckEqual;
        compareClass.OperandWidth = null;
        compareClass.SetOperands(condition, matchedType, new Immediate(0));
        membershipBranch.SetOperand(0, miss);
        if (hasDoubleNotBranchBridge)
            membershipBranch.SetOperand(1, condition);
        membershipBlock.Instructions =
        [
            new Instruction(-1, OpCode.IsInstance, [matchedType, receiver, targetType]),
            compareClass,
            membershipBranch
        ];

        depthBranch.OpCode = OpCode.Jump;
        depthBranch.SetOperands(membershipBlock);
        depthBlock.Instructions = [depthBranch];
        graph.RemoveEdge(depthBlock, depthFailure);
        depthBlock.CalculateBlockType();

        if (match.Predecessors is [var test] && test == membershipBlock)
            foreach (var instruction in match.Instructions)
            {
                if (ReferenceEquals(instruction.Destination, receiver))
                    break;
                if (instruction is { OpCode: OpCode.Move, Operands: [FieldReference field, LocalVariable value] }
                    && value == receiver && MetadataResolver.IsSameType(field.Field.FieldType, targetType))
                    instruction.SetOperand(1, matchedType);
            }
    }

    private static void RecoverArmV7ExtendedClassHierarchyTest(
        MethodAnalysisContext method, ISILControlFlowGraph graph, Block depthBlock)
    {
        const int pointerSize = 4;
        const int hierarchyDepthOffset = 0xB8;
        const int hierarchyOffset = 0x64;

        var loadScriptObjectGenericType = (method.UnderlyingPointer & ~1UL) == ArmV7LoadScriptObjectNativeMethodPointer
            && method.DeclaringType?.FullName == "GCommon.ConfigDataManager"
            && method.Name == "LoadScriptObject"
            && method.GenericParameters is [var loadScriptGenericParameter]
            && loadScriptGenericParameter.Name == "T"
            && MatchesArmV7LoadScriptObjectNativeBody(method)
                ? loadScriptGenericParameter
                : null;

        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || depthBlock.BlockType != BlockType.TwoWay
            || depthBlock.Successors.Count != 2)
            return;

        void Trace(string stage, string detail)
        {
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_ARMV7_EXTENDED_HIERARCHY] method={method.FullName} " +
                    $"pointer=0x{(method.UnderlyingPointer & ~1UL):X8} block={depthBlock.ID} " +
                    $"stage={stage} {detail}");
        }

        var depthInstructions = depthBlock.Instructions
            .Where(instruction => instruction.OpCode != OpCode.Nop)
            .ToArray();
        if (depthInstructions.Length < 6
            || depthInstructions[^1] is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block depthBranchTarget, LocalVariable depthCondition] })
            return;

        var depthBranch = depthInstructions[^1];

        bool IsPureRecoveryOperation(Instruction instruction) => instruction.OpCode is
            OpCode.Move or OpCode.Add or OpCode.Subtract or OpCode.ShiftLeft or OpCode.And
            or OpCode.CheckEqual or OpCode.CheckNotEqual or OpCode.CheckLessUnsigned
            or OpCode.CheckGreaterOrEqualUnsigned or OpCode.Not
            or OpCode.ConditionalJump or OpCode.Jump or OpCode.Nop;

        if (depthInstructions.Any(instruction => !IsPureRecoveryOperation(instruction)))
            return;

        var objectClassLoads = depthInstructions.Where(instruction =>
            LoadBase(instruction, 0, pointerSize) != null).ToArray();
        if (objectClassLoads is not [var objectClassLoad]
            || objectClassLoad.Destination is not LocalVariable objectClass)
            return;

        var receiver = LoadBase(objectClassLoad, 0, pointerSize);
        if (receiver?.Type is not { } receiverType
            || !IlGenerator.IsManagedReference(receiverType)
                && (loadScriptObjectGenericType == null
                    || !MetadataResolver.IsSameType(receiverType, loadScriptObjectGenericType)))
            return;

        // In several lobby methods, typeof(T) is loaded in a dominating
        // preheader, while the +0xB8 depth byte is read in the two-way block.
        // Pair the depth load with the unique metadata type definition for that
        // exact SSA class local across the whole method CFG.
        var targetPairs = new List<(
            Instruction DepthLoad,
            LocalVariable ClassLocal,
            Instruction TypeLoad,
            TypeAnalysisContext Type)>();
        foreach (var candidateDepthLoad in depthInstructions)
        {
            var candidateClass = LoadBase(candidateDepthLoad, hierarchyDepthOffset, 1);
            if (candidateClass == null || ReferenceEquals(candidateClass, objectClass))
                continue;

            var typeDefinitions = new List<(Instruction Load, TypeAnalysisContext Type)>();
            foreach (var instruction in graph.Instructions)
            {
                if (instruction.OpCode != OpCode.Move
                    || !ReferenceEquals(instruction.Destination, candidateClass)
                    || instruction.Operands.Count != 2
                    || instruction.Operands[1] is not TypeAnalysisContext candidateType)
                    continue;

                var resolvedType = ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(candidateType)
                    ?? candidateType;
                var isConcreteReferenceType = resolvedType is
                    {
                        Definition: not null,
                        IsInterface: false,
                        IsValueType: false,
                        GenericParameters.Count: 0
                    }
                    && !resolvedType.IsDelegate;
                var isPinnedGenericLoadScriptType = loadScriptObjectGenericType != null
                    && MetadataResolver.IsSameType(resolvedType, loadScriptObjectGenericType);
                if (isConcreteReferenceType || isPinnedGenericLoadScriptType)
                    typeDefinitions.Add((instruction, resolvedType));
            }

            if (typeDefinitions is not [var typeDefinition])
                continue;

            targetPairs.Add((candidateDepthLoad, candidateClass, typeDefinition.Load, typeDefinition.Type));
        }

        if (targetPairs is not [var targetPair]
            || targetPair.DepthLoad.MemoryAccessSize != 1)
            return;

        var targetDepthLoad = targetPair.DepthLoad;
        var targetClass = targetPair.ClassLocal;
        var targetClassLoad = targetPair.TypeLoad;
        var targetType = targetPair.Type;
        if (targetClassLoad.MemoryAccessSize is not (null or pointerSize)
            || targetDepthLoad.Destination is not LocalVariable targetDepth)
            return;

        var objectDepthLoads = depthInstructions.Where(instruction =>
            ReferenceEquals(LoadBase(instruction, hierarchyDepthOffset, 1), objectClass)).ToArray();
        if (objectDepthLoads is not [var objectDepthLoad]
            || ReferenceEquals(targetDepthLoad, objectDepthLoad))
            return;

        var depthComparisons = depthInstructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.CheckLessUnsigned or OpCode.CheckGreaterOrEqualUnsigned,
                OperandWidth: 32,
                Operands: [LocalVariable, LocalVariable actualDepth, LocalVariable requiredDepth]
            }
            && ReferenceEquals(actualDepth, objectDepthLoad.Destination)
            && ReferenceEquals(requiredDepth, targetDepth)).ToArray();
        if (depthComparisons is not [var depthComparison]
            || depthComparison.Operands[0] is not LocalVariable depthConditionLocal
            || !ReferenceEquals(depthConditionLocal, depthCondition))
            return;

        // A less-than branch is the too-shallow/failure edge. A greater-or-equal
        // branch is the successful membership edge. Keep this polarity explicit.
        var depthBranchesToMembership = depthComparison.OpCode == OpCode.CheckGreaterOrEqualUnsigned;
        var depthMembershipBlock = depthBranchesToMembership
            ? depthBranchTarget
            : depthBlock.Successors.First(block => !ReferenceEquals(block, depthBranchTarget));
        var depthFailure = depthBranchesToMembership
            ? depthBlock.Successors.First(block => !ReferenceEquals(block, depthBranchTarget))
            : depthBranchTarget;
        if (!depthBlock.Successors.Contains(depthMembershipBlock)
            || !depthBlock.Successors.Contains(depthFailure))
            return;

        var membershipBlock = depthMembershipBlock;
        if (membershipBlock.Predecessors is not [var predecessor]
            || !ReferenceEquals(predecessor, depthBlock)
            || membershipBlock.Successors.Count != 2)
            return;

        var membershipInstructions = membershipBlock.Instructions
            .Where(instruction => instruction.OpCode != OpCode.Nop)
            .ToArray();
        if (membershipInstructions.Length < 6
            || membershipInstructions[^1] is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block branchTarget, LocalVariable branchCondition] }
            || membershipInstructions.Any(instruction => !IsPureRecoveryOperation(instruction)))
            return;

        var hierarchyLoads = membershipInstructions.Where(instruction =>
            ReferenceEquals(LoadBase(instruction, hierarchyOffset, pointerSize), objectClass)).ToArray();
        if (hierarchyLoads is not [var hierarchyLoad]
            || hierarchyLoad.Destination is not LocalVariable hierarchy)
            return;

        Instruction ancestorLoad;
        LocalVariable ancestor;
        var scaleLoads = membershipInstructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.ShiftLeft,
                OperandWidth: 32,
                Operands: [LocalVariable scaled, LocalVariable depth, Immediate { Value: 2 }]
            }
            && ReferenceEquals(depth, targetDepth)).ToArray();
        if (scaleLoads is [var scaleLoad]
            && scaleLoad.Destination is LocalVariable scaled)
        {
            var addressAdds = membershipInstructions.Where(instruction =>
                instruction is
                {
                    OpCode: OpCode.Add,
                    OperandWidth: null or 32,
                    Operands: [LocalVariable, LocalVariable, LocalVariable]
                }
                && (ReferenceEquals(instruction.Operands[1], hierarchy)
                    && ReferenceEquals(instruction.Operands[2], scaled)
                    || ReferenceEquals(instruction.Operands[2], hierarchy)
                    && ReferenceEquals(instruction.Operands[1], scaled))).ToArray();
            if (addressAdds is not [var addressAdd]
                || addressAdd.Destination is not LocalVariable ancestorAddress)
                return;

            var ancestorLoads = membershipInstructions.Where(instruction =>
                ReferenceEquals(LoadBase(instruction, -pointerSize, pointerSize), ancestorAddress)).ToArray();
            if (ancestorLoads is not [var foundAncestorLoad]
                || foundAncestorLoad.Destination is not LocalVariable foundAncestor)
                return;
            ancestorLoad = foundAncestorLoad;
            ancestor = foundAncestor;
        }
        else
        {
            // Some Unity 2018.4 generic hierarchy checks encode
            // typeHierarchy[targetDepth - 1] directly as an indexed
            // pointer-width load instead of ShiftLeft + Add + LoadBase.
            var offsetLoads = membershipInstructions.Where(instruction =>
                instruction is
                {
                    OpCode: OpCode.Subtract,
                    OperandWidth: null or 32,
                    Operands: [LocalVariable offset, LocalVariable depth, Immediate { Value: 1 }]
                }
                && ReferenceEquals(depth, targetDepth)).ToArray();
            if (offsetLoads is not [var offsetLoad]
                || offsetLoad.Destination is not LocalVariable offset)
                return;

            var indexedAncestorLoads = membershipInstructions.Where(instruction =>
                instruction is
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: pointerSize,
                    Operands: [LocalVariable,
                        MemoryOperand
                        {
                            Base: LocalVariable basePointer,
                            Index: LocalVariable index,
                            Scale: pointerSize,
                            Addend: 0
                        }]
                }
                && ReferenceEquals(basePointer, hierarchy)
                && ReferenceEquals(index, offset)).ToArray();
            if (indexedAncestorLoads is not [var foundAncestorLoad]
                || foundAncestorLoad.Destination is not LocalVariable foundAncestor)
                return;
            ancestorLoad = foundAncestorLoad;
            ancestor = foundAncestor;
        }

        var classComparisons = membershipInstructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                OperandWidth: null or 32,
                Operands: [LocalVariable, LocalVariable comparedAncestor, var comparedType]
            }
            && ReferenceEquals(comparedAncestor, ancestor)
            && (ReferenceEquals(comparedType, targetClass)
                || comparedType is TypeAnalysisContext type && MetadataResolver.IsSameType(type, targetType))).ToArray();
        if (classComparisons is not [var compareClass]
            || compareClass.Destination is not LocalVariable condition)
            return;

        var compareIndex = Array.IndexOf(membershipInstructions, compareClass);
        var branchIndex = membershipInstructions.Length - 1;
        var notChain = membershipInstructions.Skip(compareIndex + 1).Take(branchIndex - compareIndex - 1).ToArray();
        var expectedNotInput = condition;
        foreach (var notInstruction in notChain)
        {
            if (notInstruction is not
                {
                    OpCode: OpCode.Not,
                    Operands: [LocalVariable notResult, LocalVariable notInput]
                }
                || !ReferenceEquals(notInput, expectedNotInput))
                return;
            expectedNotInput = notResult;
        }

        var hasBranchCondition = ReferenceEquals(branchCondition, expectedNotInput);
        if (!hasBranchCondition
            || !HasCheckedReceiver(depthBlock, receiver))
            return;

        // The comparison result is inverted to represent the managed
        // isinst-null failure predicate. Refuse the rewrite if any consumer
        // outside this exact branch chain observes the original predicate.
        var comparisonEscapes = graph.Instructions.Any(instruction =>
            !membershipInstructions.Contains(instruction)
            && !depthInstructions.Contains(instruction)
            && DeadCodeEliminator.UsedLocals(instruction).Any(local => ReferenceEquals(local, condition)));
        if (comparisonEscapes)
            return;

        var branchTrueMeansMatch = (compareClass.OpCode == OpCode.CheckEqual) ^ ((notChain.Length & 1) != 0);
        var match = branchTrueMeansMatch
            ? branchTarget
            : membershipBlock.Successors.First(block => !ReferenceEquals(block, branchTarget));
        var miss = branchTrueMeansMatch
            ? membershipBlock.Successors.First(block => !ReferenceEquals(block, branchTarget))
            : branchTarget;
        if (!membershipBlock.Successors.Contains(match)
            || !membershipBlock.Successors.Contains(miss)
            || ReferenceEquals(match, miss))
            return;

        var isOriginalLoadPendingGame = (method.UnderlyingPointer & ~1UL) == 0x01F640F4UL;
        var isOriginalLoadScriptObject = loadScriptObjectGenericType != null
            && MetadataResolver.IsSameType(targetType, loadScriptObjectGenericType);
        if (isOriginalLoadPendingGame || isOriginalLoadScriptObject)
        {
            if (!TryRewriteArmV7InvalidCastFailure(
                    method, graph, depthBlock, membershipBlock, depthFailure, miss,
                    targetType, out var castFailureDetail))
                return;
            Trace(isOriginalLoadScriptObject ? "LOADSCRIPT_OBJECT_CAST_FAILURE_REWRITE" : "CAST_FAILURE_REWRITE",
                castFailureDetail);
            graph.RemoveUnreachableBlocks();
        }
        else if (!TryFindEquivalentNullFailureJoin(depthFailure, miss, out var nullJoin, out var nullLocals))
        {
            Trace("NULL_FAILURE_REJECT",
                $"depthFailure=B{depthFailure.ID}; miss=B{miss.ID}; " +
                $"depthFlow={DescribeFailureRegion(depthFailure)}; missFlow={DescribeFailureRegion(miss)}");
            return;
        }
        else
        {
            Trace("NULL_FAILURE_ACCEPT", $"join=B{nullJoin!.ID}; commonNullLocals={string.Join(",", nullLocals.Select(local => local.Name))}");
        }

        // Preserve any old hierarchy definitions that feed later native checks.
        // Build the transitive live-definition closure instead of rejecting the
        // rewrite. All non-live hierarchy reads are replaced by the managed isinst.
        var replaced = new HashSet<Instruction>(depthInstructions.Concat(membershipInstructions));
        var liveLocals = new HashSet<LocalVariable>();
        foreach (var instruction in graph.Instructions.Where(instruction => !replaced.Contains(instruction)))
        {
            foreach (var local in DeadCodeEliminator.UsedLocals(instruction))
                liveLocals.Add(local);
        }

        bool changed;
        do
        {
            changed = false;
            foreach (var instruction in replaced)
            {
                if (instruction.Destination is not LocalVariable destination
                    || !liveLocals.Contains(destination))
                    continue;
                foreach (var local in DeadCodeEliminator.UsedLocals(instruction))
                    if (liveLocals.Add(local))
                        changed = true;
            }
        } while (changed);

        var receiverAddressEscapes = graph.Instructions.Any(instruction => !replaced.Contains(instruction)
            && instruction.Operands.Any(operand => operand is AddressOf address
                && ReferenceEquals(address.Target, receiver)));
        if (receiverAddressEscapes)
            return;

        var keepDepth = depthInstructions.Where(instruction =>
                !ReferenceEquals(instruction, depthBranch)
                && instruction.Destination is LocalVariable destination
                && liveLocals.Contains(destination))
            .ToArray();
        var keepMembership = membershipInstructions.Where(instruction =>
                !ReferenceEquals(instruction, compareClass)
                && !ReferenceEquals(instruction, membershipInstructions[^1])
                && instruction.Destination is LocalVariable destination
                && liveLocals.Contains(destination))
            .ToArray();

        // The managed predicate reports null on failure. Replace all original
        // polarity/Not variants with the same exact null comparison and route it
        // to the native miss edge. The success block remains the original one.
        var matchedType = new LocalVariable("matchedType", ancestor.Register, targetType);
        compareClass.OpCode = OpCode.CheckEqual;
        compareClass.OperandWidth = null;
        compareClass.SetOperands(condition, matchedType, new Immediate(0));
        membershipInstructions[^1].SetOperand(0, miss);
        membershipInstructions[^1].SetOperand(1, condition);
        membershipBlock.Instructions = keepMembership
            .Concat([
                new Instruction(-1, OpCode.IsInstance, [matchedType, receiver, targetType]),
                compareClass,
                membershipInstructions[^1]
            ]).ToList();

        depthBlock.Instructions = keepDepth
            .Concat([new Instruction(-1, OpCode.Jump, [membershipBlock])])
            .ToList();
        graph.RemoveEdge(depthBlock, depthFailure);
        depthBlock.CalculateBlockType();

        // The hierarchy result is now a real managed type test. Repoint any exact
        // metadata-backed field use on the success edge to the typed isinst result.
        if (match.Predecessors is [var test] && ReferenceEquals(test, membershipBlock))
        {
            foreach (var instruction in match.Instructions)
            {
                if (ReferenceEquals(instruction.Destination, receiver))
                    break;
                if (instruction is
                    {
                        OpCode: OpCode.Move,
                        Operands: [FieldReference field, LocalVariable value]
                    }
                    && ReferenceEquals(value, receiver)
                    && MetadataResolver.IsSameType(field.Field.FieldType, targetType))
                    instruction.SetOperand(1, matchedType);
            }
        }

        Trace("REWRITE", $"type={targetType.FullName}; receiver={receiver}; liveDefinitions={keepDepth.Length + keepMembership.Length}; success=B{match.ID}; failure=B{miss.ID}");
    }

    private static void RecoverArmV7StartLauncherCapturedBoolField(
        MethodAnalysisContext method, ISILControlFlowGraph graph)
    {
        const ulong nativeMethodPointer = 0x010E8E08UL;
        const string closureTypeName = "COW.GameStartup+<StartLauncher>c__AnonStorey2";
        const int capturedFieldOffset = 8;

        if ((method.UnderlyingPointer & ~1UL) != nativeMethodPointer
            || method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet)
            return;

        // The same closure local is written through a typed FieldReference by the
        // original argument capture. Reuse that metadata identity; do not infer a
        // field from an offset alone.
        var fieldWrites = graph.Instructions.Where(instruction =>
            instruction.OpCode == OpCode.Move
            && instruction.Operands.Count == 2
            && instruction.Operands[0] is FieldReference fieldReference
            && fieldReference.Field.Name == "isRestart"
            && fieldReference.Field.FieldType.FullName == "System.Boolean"
            && fieldReference.Offset == capturedFieldOffset
            && fieldReference.Field.BackingData?.FieldOffset == capturedFieldOffset
            && fieldReference.Local.Type?.FullName == closureTypeName)
            .ToArray();

        if (fieldWrites.Length != 1
            || fieldWrites[0].Operands[0] is not FieldReference capturedField)
        {
            Console.WriteLine(
                $"[FFNOVA_STARTLAUNCHER_CAPTURED_FIELD_REJECT] pointer=0x{nativeMethodPointer:X8}; " +
                $"metadataFieldWrites={fieldWrites.Length}");
            return;
        }

        var closure = capturedField.Local;
        var addressDefinitions = graph.Instructions.Where(instruction =>
            instruction.OpCode == OpCode.Add
            && instruction.OperandWidth is null or 32
            && instruction.Operands.Count == 3
            && instruction.Operands[0] is LocalVariable
            && instruction.Operands[1] is LocalVariable receiver
            && ReferenceEquals(receiver, closure)
            && instruction.Operands[2] is Immediate { Value: capturedFieldOffset })
            .ToArray();

        if (addressDefinitions.Length != 1
            || addressDefinitions[0].Operands[0] is not LocalVariable address)
        {
            Console.WriteLine(
                $"[FFNOVA_STARTLAUNCHER_CAPTURED_FIELD_REJECT] pointer=0x{nativeMethodPointer:X8}; " +
                $"fieldAddressDefinitions={addressDefinitions.Length}");
            return;
        }

        var reads = graph.Instructions.Where(instruction =>
            ReferenceEquals(LoadBase(instruction, 0, sizeof(byte)), address)
            && instruction.Destination is LocalVariable destination
            && destination.Type?.FullName == "System.Boolean")
            .ToArray();
        var addressUses = graph.Instructions.Where(instruction =>
            !ReferenceEquals(instruction, addressDefinitions[0])
            && DeadCodeEliminator.UsedLocals(instruction).Any(local => ReferenceEquals(local, address)))
            .ToArray();

        if (reads.Length != 1 || addressUses.Length != 1 || !ReferenceEquals(addressUses[0], reads[0]))
        {
            Console.WriteLine(
                $"[FFNOVA_STARTLAUNCHER_CAPTURED_FIELD_REJECT] pointer=0x{nativeMethodPointer:X8}; " +
                $"fieldReads={reads.Length}; otherAddressUses={addressUses.Length}");
            return;
        }

        // The native code performs ldrb from exactly closure+8 after the closure's
        // null check and after storing this+isRestart. Replace only this proven byte
        // read; retain the existing null-failure edge and every surrounding call.
        var read = reads[0];
        var destinationLocal = (LocalVariable)read.Destination!;
        read.OpCode = OpCode.Move;
        read.SetOperands(destinationLocal, new FieldReference(
            capturedField.Field, closure, capturedField.Offset, capturedField.Parent));
        read.MemoryAccessSize = null;
        read.OperandWidth = null;

        addressDefinitions[0].OpCode = OpCode.Nop;
        addressDefinitions[0].SetOperands();

        Console.WriteLine(
            $"[FFNOVA_STARTLAUNCHER_CAPTURED_FIELD_REWRITE] pointer=0x{nativeMethodPointer:X8}; " +
            $"field={closureTypeName}::isRestart; offset=+0x{capturedFieldOffset:X}; " +
            "proof=unique metadata-backed store + unique address calculation + unique byte load");
    }

    /// <summary>
    /// Recovers the receiver type for the two exact 1.62.2 GameStartup GetComponent
    /// call sites. The original ARMv7 code compares the returned object's Il2CppClass
    /// with the sealed GameObject class, branches to the exception path on mismatch,
    /// preserves the checked object in r5, then moves r5 back to r0 immediately
    /// before the generic GetComponent<T> call. Only that exact proven value is
    /// narrowed at the call site; no global Object-to-GameObject type inference occurs.
    /// </summary>
    /// <summary>
    /// Narrows the exact UnityEngine.Object returned by Object.Instantiate to
    /// GameObject only after the original native exact-class comparison succeeds.
    /// The 1.62.2 CreateUI(Type) body makes three get_transform calls and one
    /// AddComponent call on that same object. Do not broaden any other Object
    /// receiver or any other method.
    /// </summary>
    internal static int RecoverArmV7CreateUiGameObjectReceivers(MethodAnalysisContext method)
    {
        if ((method.UnderlyingPointer & ~1UL) != 0x010E9904UL
            || method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet)
            return 0;

        var graph = method.ControlFlowGraph!;
        var instructions = graph.Instructions;
        var typeCheckCandidates = new List<(Block BranchBlock, Block SuccessBlock,
            LocalVariable Receiver, TypeAnalysisContext TargetType)>();

        foreach (var block in graph.Blocks)
        {
            var meaningful = block.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .ToArray();
            if (block.BlockType != BlockType.TwoWay
                || block.Successors.Count != 2
                || meaningful is not [var classLoad, var comparison, var branch]
                || classLoad is not
                    {
                        OpCode: OpCode.Move,
                        MemoryAccessSize: 4,
                        Operands:
                        [
                            LocalVariable classPointer,
                            MemoryOperand
                            {
                                Base: LocalVariable receiver,
                                Index: null,
                                Scale: 0,
                                Addend: 0
                            }
                        ]
                    }
                || classPointer.Type is not RuntimeClassTypeAnalysisContext runtimeClass
                || receiver.Type?.FullName != "UnityEngine.Object"
                || !MetadataResolver.IsSameType(runtimeClass.RepresentedType, receiver.Type)
                || !TryGetDirectRuntimeTypeComparison(comparison, classPointer,
                    out var condition, out var targetType)
                || targetType.FullName != "UnityEngine.GameObject"
                || !targetType.IsSealed
                || branch is not
                    {
                        OpCode: OpCode.ConditionalJump,
                        Operands: [Block successBlock, LocalVariable branchCondition]
                    }
                || !ReferenceEquals(branchCondition, condition)
                || !block.Successors.Contains(successBlock)
                || !HasCheckedReceiver(block, receiver))
                continue;

            typeCheckCandidates.Add((block, successBlock, receiver, targetType));
        }

        if (typeCheckCandidates is not [var proof])
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GAMEOBJECT_RECEIVER_REJECT] method=0x010E9904; " +
                $"typeChecks={typeCheckCandidates.Count}");
            return 0;
        }

        var dominators = new DominatorInfo(graph);
        var copyDefinitions = instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .GroupBy(instruction => (LocalVariable)instruction.Destination!)
            .Where(group => group.Count() == 1)
            .ToDictionary(group => group.Key, group => group.Single());

        bool IsExactMoveAlias(LocalVariable value, LocalVariable root, HashSet<LocalVariable> visited)
        {
            if (ReferenceEquals(value, root))
                return true;
            if (!visited.Add(value)
                || !copyDefinitions.TryGetValue(value, out var definition)
                || definition is not
                    {
                        OpCode: OpCode.Move,
                        Operands: [LocalVariable destination, LocalVariable source]
                    }
                || !ReferenceEquals(destination, value))
                return false;
            return IsExactMoveAlias(source, root, visited);
        }

        bool IsTarget(IOperand operand, ulong address, string methodName) => operand switch
        {
            Immediate immediate => (immediate.UnsignedValue & ~1UL) == address,
            MethodAnalysisContext target =>
                (target.UnderlyingPointer & ~1UL) == address
                && target.Name == methodName
                && target.DeclaringType?.FullName == "UnityEngine.GameObject"
                && !target.IsStatic,
            _ => false
        };

        var calls = instructions.Where(instruction =>
                instruction is
                {
                    Index: 123 or 155 or 216 or 257,
                    OpCode: OpCode.Call
                })
            .ToArray();

        var transformCalls = calls.Where(instruction =>
                instruction.Index is 123 or 155 or 216
                && instruction.Operands.Count > 2
                && IsTarget(instruction.Operands[0], 0x02802EE8UL, "get_transform"))
            .ToArray();
        var addComponentCalls = calls.Where(instruction =>
                instruction.Index == 257
                && instruction.Operands.Count > 2
                && IsTarget(instruction.Operands[0], 0x02802AB0UL, "AddComponent"))
            .ToArray();

        var expectedCalls = transformCalls.Concat(addComponentCalls).ToArray();
        if (transformCalls.Length != 3 || addComponentCalls.Length != 1 || expectedCalls.Length != 4)
        {
            Console.WriteLine(
                "[FFNOVA_CREATEUI_GAMEOBJECT_RECEIVER_REJECT] method=0x010E9904; " +
                $"getTransform={transformCalls.Length}; addComponent={addComponentCalls.Length}; " +
                $"total=4 expected exact original call sequence");
            return 0;
        }

        var callBlocks = expectedCalls.Select(call =>
            graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(call))).ToArray();
        var callReceivers = expectedCalls.Select(call =>
            call.Operands[2] as LocalVariable).ToArray();

        if (callBlocks.Any(block => block == null)
            || callReceivers.Any(receiver => receiver == null)
            || callReceivers.Any(receiver =>
                receiver!.Type?.FullName is not ("UnityEngine.Object" or "UnityEngine.GameObject"))
            || expectedCalls.Where((call, index) =>
                !IsExactMoveAlias(callReceivers[index]!, proof.Receiver, new HashSet<LocalVariable>()))
                .Any()
            || callBlocks.Any(block => !dominators.Dominates(proof.SuccessBlock, block!)))
        {
            Console.WriteLine(
                "[FFNOVA_CREATEUI_GAMEOBJECT_RECEIVER_REJECT] method=0x010E9904; " +
                $"receiverAliases={string.Join(",", callReceivers.Select(receiver => receiver?.Name ?? "<not-local>"))}; " +
                "all call receivers must be exact move aliases of the non-null object checked against typeof(GameObject), " +
                "and the matching branch must dominate every call");
            return 0;
        }

        var typedReceiver = new LocalVariable(
            "createdGameObject", proof.Receiver.Register, proof.TargetType);
        proof.SuccessBlock.Instructions.Insert(
            0,
            new Instruction(-1, OpCode.IsInstance, [typedReceiver, proof.Receiver, proof.TargetType]));

        for (var i = 0; i < expectedCalls.Length; i++)
        {
            var receiverIndex = 2;
            expectedCalls[i].SetOperand(receiverIndex, typedReceiver);
        }

        Console.WriteLine(
            "[FFNOVA_CREATEUI_GAMEOBJECT_RECEIVER_REWRITE] method=0x010E9904; " +
            "typeCheck=typeof(UnityEngine.GameObject); " +
            $"receiver={proof.Receiver.Name}; typedLocal={typedReceiver.Name}; " +
            $"getTransformCalls={transformCalls.Length}; addComponentCalls={addComponentCalls.Length}; " +
            "proof=exact runtime-class equality + original non-null check + success edge dominates all receivers");
        return expectedCalls.Length;
    }

    internal static int RecoverArmV7StartupGetComponentReceivers(MethodAnalysisContext method)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.RawBytes.Length == 0)
            return 0;

        var nativeMethodPointer = method.UnderlyingPointer & ~1UL;
        var proof = nativeMethodPointer switch
        {
            0x010E85FCUL => (
                ComparisonIndex: 408, BranchIndex: 410, CallIndex: 429,
                ComparisonAddress: 0x010E8994UL, BranchAddress: 0x010E8998UL,
                BranchTarget: "#0x10e89d0",
                PreserveAddress: 0x010E89D0UL, RestoreAddress: 0x010E89E0UL,
                CallAddress: 0x010E89E4UL, ExpectedReturnType: "GCommon.LocGlobalComponent"),
            0x010E93C4UL => (
                ComparisonIndex: 305, BranchIndex: 307, CallIndex: 373,
                ComparisonAddress: 0x010E9640UL, BranchAddress: 0x010E9644UL,
                BranchTarget: "#0x10e9678",
                PreserveAddress: 0x010E9678UL, RestoreAddress: 0x010E96E4UL,
                CallAddress: 0x010E96E8UL, ExpectedReturnType: "COW.COWGameEntry"),
            _ => default
        };
        if (proof.CallIndex == 0)
            return 0;

        var graph = method.ControlFlowGraph!;
        var instructions = graph.Instructions;
        var comparisonCandidates = instructions.Where(instruction =>
            instruction.Index == proof.ComparisonIndex
            && instruction.OpCode == OpCode.CheckEqual
            && instruction.Operands.Count == 3
            && instruction.Operands[0] is LocalVariable
            && instruction.Operands[1] is LocalVariable
            && instruction.Operands[2] is TypeAnalysisContext
                { FullName: "UnityEngine.GameObject" }).ToArray();
        var branchCandidates = instructions.Where(instruction =>
            instruction.Index == proof.BranchIndex
            && instruction.OpCode == OpCode.ConditionalJump
            && instruction.Operands.Count == 2
            && instruction.Operands[0] is Block
            && instruction.Operands[1] is LocalVariable).ToArray();
        bool IsExpectedGetComponentTarget(IOperand? target) => target switch
        {
            Immediate immediate => (immediate.UnsignedValue & ~1UL) == 0x02080A88UL,
            MethodAnalysisContext resolved =>
                (resolved.UnderlyingPointer & ~1UL) == 0x02080A88UL
                // Unity generic method references can be resolved from RGCTX after the
                // raw call target has been consumed, leaving a managed method context
                // whose metadata MethodPointer is zero. In that case the pinned caller,
                // exact BL address/target bytes, and exact generic managed identity below
                // jointly identify the call; do not reject solely because pointer==0.
                || resolved.DeclaringType?.FullName == "UnityEngine.GameObject"
                    && resolved.Name == "GetComponent"
                    && !resolved.IsStatic,
            _ => false
        };

        // SSA/call-resolution passes may rewrite the instruction index or replace
        // operand 0 with a managed method context. Keep the proof anchored to the
        // original BL address and the captured pre-resolution target, not to a
        // transient instruction index or rewritten operand.
        var callCandidates = instructions.Where(instruction =>
            instruction.OpCode == OpCode.Call
            && instruction.Operands.Count > 2
            && (instruction.NativeAddress == proof.CallAddress
                || instruction.Index == proof.CallIndex)
            && IsExpectedGetComponentTarget(
                instruction.OriginalUnresolvedCallTarget ?? instruction.Operands[0])).ToArray();

        if (comparisonCandidates is not [var comparison]
            || branchCandidates is not [var branch]
            || callCandidates is not [var call]
            || comparison.Destination is not LocalVariable comparisonResult
            || !ReferenceEquals(branch.Operands[1], comparisonResult)
            || branch.Operands[0] is not Block successBlock)
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"checks={comparisonCandidates.Length}; branches={branchCandidates.Length}; calls={callCandidates.Length}");
            return 0;
        }

        var comparisonBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(comparison));
        var branchBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(branch));
        var callBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(call));
        if (comparisonBlock == null
            || branchBlock == null
            || !ReferenceEquals(comparisonBlock, branchBlock)
            || branchBlock.Successors.Count != 2
            || !branchBlock.Successors.Contains(successBlock)
            || callBlock == null
            || !graph.Blocks.Contains(successBlock))
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                "the exact type-check branch is not represented by the expected two-way CFG block");
            return 0;
        }

        // Verify the pinned native data flow as well as the managed CFG: the checked
        // r0 value is saved to r5 on the equal edge, r5 is not overwritten before
        // the reload, and that exact reload is the receiver setup for BL 0x02080A88.
        var native = ArmV7Utils.Decode(method.AppContext, method.UnderlyingPointer, method.RawBytes);
        static string NormalizeOperand(string operand) =>
            string.Concat(operand.Where(character => !char.IsWhiteSpace(character)))
                .ToLowerInvariant();

        bool HasNativeInstruction(ulong address, string mnemonic, string operand) =>
            native.Any(instruction =>
                unchecked((ulong)instruction.Address) == address
                && string.Equals(instruction.Mnemonic, mnemonic, StringComparison.OrdinalIgnoreCase)
                && NormalizeOperand(instruction.Operand) == NormalizeOperand(operand));

        var nativeFingerprintMatches =
            HasNativeInstruction(proof.ComparisonAddress, "cmp", "r1, r2")
            && HasNativeInstruction(proof.BranchAddress, "beq", proof.BranchTarget)
            && HasNativeInstruction(proof.PreserveAddress, "mov", "r5, r0")
            && HasNativeInstruction(proof.RestoreAddress, "mov", "r0, r5")
            && HasNativeInstruction(proof.CallAddress, "bl", "#0x2080a88");
        var preservedRegisterWasNotOverwritten = !native
            .Where(instruction =>
                unchecked((ulong)instruction.Address) > proof.PreserveAddress
                && unchecked((ulong)instruction.Address) < proof.RestoreAddress)
            .Any(instruction =>
            {
                var destination = NormalizeOperand(instruction.Operand.Split(',')[0]);
                var writesDestination = instruction.Mnemonic.StartsWith("ldr", StringComparison.OrdinalIgnoreCase)
                    || instruction.Mnemonic is "mov" or "add" or "sub" or "and" or "orr" or "eor"
                        or "mul" or "mla" or "lsl" or "lsr" or "asr" or "adr";
                return destination == "r5" && writesDestination;
            });

        if (!nativeFingerprintMatches || !preservedRegisterWasNotOverwritten)
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"nativeFingerprint={nativeFingerprintMatches}; r5Preserved={preservedRegisterWasNotOverwritten}");
            return 0;
        }

        // StartGame's failed GameObject-class comparison enters the original
        // InvalidCastException cleanup path and ends in the pinned null-throw
        // helper. The CFG currently treats that helper as returning at this one
        // optimized callsite; convert it to its proven terminal Throw before
        // asking the dominator analysis to reason about the success edge.
        var nativeFailurePathProven = false;
        if (nativeMethodPointer == 0x010E85FCUL
            && HasNativeInstruction(0x010E89C4UL, "mov", "r0, #0")
            && HasNativeInstruction(0x010E89C8UL, "bl", "#0x78f71c"))
        {
            var failureThrows = graph.Instructions.Where(instruction =>
                instruction.Index == 422
                && instruction.OpCode == OpCode.Call
                && instruction.Operands.Count > 2
                && instruction.Operands[0] is Immediate target
                && (target.UnsignedValue & ~1UL) == 0x0078F71CUL
                && instruction.Operands[2] is Immediate { Value: 0 }).ToArray();
            var nullException = method.AppContext.LibMC2ILContext.ReflectionCache
                .GetType("NullReferenceException", "System");
            if (failureThrows is [var failureThrow] && nullException != null)
            {
                var exceptionType = method.AppContext.ResolveContextForType(nullException);
                failureThrow.OpCode = OpCode.Throw;
                failureThrow.SetOperands(exceptionType);
                graph.MarkThrowAsTerminator(failureThrow);
                graph.RemoveUnreachableBlocks();
                callBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(call));
                nativeFailurePathProven = callBlock != null;
                Console.Error.WriteLine(
                    $"[FFNOVA_STARTUP_GETCOMPONENT_FAILURE_THROW] method=0x{nativeMethodPointer:X8}; " +
                    $"instruction=422; rewritten={nativeFailurePathProven}; " +
                    "proof=exact mov r0,#0 + bl 0x0078F71C on pinned mismatch path");
            }
        }

        // LaunchGame's mismatch edge clears the preserved receiver register.
        // The merged path then tests that exact register against null and exits
        // before GetComponent when it is null. This is the ARM-native equivalent
        // of CFG dominance when the SSA graph cannot carry the path-sensitive
        // zero value through its merge.
        bool HasLaunchGameNativeFailureExit()
        {
            if (nativeMethodPointer != 0x010E93C4UL
                || !HasNativeInstruction(0x010E9664UL, "mov", "r5, #0")
                || !HasNativeInstruction(0x010E967CUL, "mov", "r0, r5")
                || !HasNativeInstruction(0x010E9684UL, "mov", "r2, #0")
                || !HasNativeInstruction(0x010E9688UL, "bl", "#0x2910b48")
                || !HasNativeInstruction(0x010E968CUL, "cmp", "r0, #1")
                || !HasNativeInstruction(0x010E9690UL, "beq", "#0x10e9734"))
                return false;

            return !native.Where(instruction =>
                    unchecked((ulong)instruction.Address) > 0x010E9664UL
                    && unchecked((ulong)instruction.Address) < 0x010E967CUL)
                .Any(instruction =>
                {
                    var parts = instruction.Operand.Split(',');
                    var destination = NormalizeOperand(parts[0]);
                    var writesDestination = instruction.Mnemonic.StartsWith("ldr", StringComparison.OrdinalIgnoreCase)
                        || instruction.Mnemonic is "mov" or "add" or "sub" or "and" or "orr" or "eor"
                            or "mul" or "mla" or "lsl" or "lsr" or "asr" or "adr";
                    return destination == "r5" && writesDestination;
                });
        }

        var dominators = new DominatorInfo(graph);
        var cfgSuccessEdgeDominates = callBlock != null
            && dominators.Dominates(successBlock, callBlock);
        var launchGameNullFailureExit = HasLaunchGameNativeFailureExit();
        if (!cfgSuccessEdgeDominates && !nativeFailurePathProven && !launchGameNullFailureExit)
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"cfgDominates={cfgSuccessEdgeDominates}; startGameFailureThrow={nativeFailurePathProven}; " +
                $"launchGameNullExit={launchGameNullFailureExit}; " +
                "neither CFG dominance nor the pinned native failure-exit proof was established");
            return 0;
        }

        if (!cfgSuccessEdgeDominates)
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_NATIVE_FAILURE_PROOF_ACCEPT] method=0x{nativeMethodPointer:X8}; " +
                $"startGameThrow={nativeFailurePathProven}; launchGameNullExit={launchGameNullFailureExit}; " +
                "success-edge receiver is constrained by exact ARM compare, r5 preservation, and failure exit");

        const int receiverIndex = 2; // instance call: [method, result, receiver, MethodInfo, ...]
        if (call.Operands.Count <= receiverIndex
            || call.Operands[receiverIndex] is not LocalVariable receiver
            || receiver.Type?.FullName != "UnityEngine.Object")
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                "the pinned GetComponent receiver is not the expected unresolved UnityEngine.Object local");
            return 0;
        }

        var targetType = (TypeAnalysisContext)comparison.Operands[2];
        if (targetType.FullName != "UnityEngine.GameObject")
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"checkedType={targetType.FullName}; " +
                "the exact GameObject comparison did not match");
            return 0;
        }

        // The result local's generic type is not part of the receiver proof. At this
        // pre-SSA stage it can still be unresolved even though the native call target
        // and receiver data flow are already exact. Preserve it for diagnostics only.
        var componentResultType = (call.Operands.ElementAtOrDefault(1) as LocalVariable)?.Type?.FullName
            ?? "<unknown>";

        var localName = $"FFNOVA_VerifiedGameObjectReceiver_{nativeMethodPointer:X8}";
        var typedReceiver = new LocalVariable(localName, new Register(null, localName), targetType);
        var cast = new Instruction(-1, OpCode.IsInstance, [typedReceiver, receiver, targetType]);
        var callIndex = callBlock.Instructions.IndexOf(call);
        if (callIndex < 0 || method.Locals.Any(local => local.Name == localName))
            return 0;

        method.Locals.Add(typedReceiver);
        callBlock.Instructions.Insert(callIndex, cast);
        call.SetOperand(receiverIndex, typedReceiver);

        Console.Error.WriteLine(
            $"[FFNOVA_STARTUP_GETCOMPONENT_RECEIVER_REWRITE] method=0x{nativeMethodPointer:X8}; " +
            $"call=0x{proof.CallAddress:X8}; checked=0x{proof.ComparisonAddress:X8}; " +
            $"receiver={receiver.Name}; type={targetType.FullName}; resultType={componentResultType}; proof=exact ARM bytes + success-edge dominance + r5 value preservation");
        return 1;
    }

    /// <summary>
    /// Restores the captured GameStartup receiver for StartLauncher's message-box
    /// callback. The native callback proves the captured receiver is non-null before
    /// calling CreateUI, while the CreateUI body overwrites r0 before reading it.
    /// Its unused native receiver register is therefore not a valid CIL object; use
    /// the exact captured $this field local to preserve the managed call contract.
    /// </summary>
    internal static int RecoverArmV7StartLauncherMessageBoxFactoryReceiver(MethodAnalysisContext method)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.RawBytes.Length == 0
            || (method.UnderlyingPointer & ~1UL) != 0x010EA420UL)
            return 0;

        var graph = method.ControlFlowGraph!;
        var instructions = graph.Instructions;
        var capturedThisDefinitions = instructions.Where(instruction =>
            instruction is
            {
                Index: 33,
                OpCode: OpCode.Move,
                Operands: [LocalVariable local, FieldReference field]
            }
            && local.Type?.FullName == "COW.GameStartup"
            && field.Field.Name == "$this").ToArray();
        var nullChecks = instructions.Where(instruction =>
            instruction is
            {
                Index: 66,
                OpCode: OpCode.CheckNotEqual,
                Operands: [LocalVariable condition, LocalVariable receiver, Immediate { Value: 0 }]
            }).ToArray();
        var branches = instructions.Where(instruction =>
            instruction is
            {
                Index: 67,
                OpCode: OpCode.ConditionalJump,
                Operands: [Block successBlock, LocalVariable condition]
            }).ToArray();
        var calls = instructions.Where(instruction =>
            instruction.Index == 73
            && instruction.OpCode == OpCode.Call
            && instruction.Operands.Count >= 6
            && instruction.Operands[0] is MethodAnalysisContext target
            && (target.UnderlyingPointer & ~1UL) == 0x010E9904UL
            && target.Name == "CreateUI"
            && target.DeclaringType?.FullName == "COW.GameStartup"
            && !target.IsStatic).ToArray();

        if (capturedThisDefinitions is not [var capturedDefinition]
            || capturedDefinition.Destination is not LocalVariable capturedThis
            || nullChecks is not [var nullCheck]
            || branches is not [var branch]
            || !ReferenceEquals(nullCheck.Operands[1], capturedThis)
            || !ReferenceEquals(branch.Operands[1], nullCheck.Destination)
            || branch.Operands[0] is not Block nonNullBlock
            || calls is not [var call]
            || call.Operands[2] is not TypeAnalysisContext
                { FullName: var previousReceiverType }
            || !previousReceiverType.Contains("Il2CppStaticFields<GCommon.UIBaseScene>", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTLAUNCHER_MESSAGEBOX_RECEIVER_REJECT] method=0x010EA420; " +
                $"capturedThis={capturedThisDefinitions.Length}; nullChecks={nullChecks.Length}; " +
                $"branches={branches.Length}; calls={calls.Length}; " +
                $"receiver={(calls.FirstOrDefault()?.Operands.ElementAtOrDefault(2)?.ToString() ?? "<none>")}");
            return 0;
        }

        var nullCheckBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(nullCheck));
        var branchBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(branch));
        var callBlock = graph.Blocks.SingleOrDefault(block => block.Instructions.Contains(call));
        if (nullCheckBlock == null
            || branchBlock == null
            || !ReferenceEquals(nullCheckBlock, branchBlock)
            || branchBlock.Successors.Count != 2
            || !branchBlock.Successors.Contains(nonNullBlock)
            || callBlock == null
            || !graph.Blocks.Contains(nonNullBlock)
            || !new DominatorInfo(graph).Dominates(nonNullBlock, callBlock))
        {
            Console.Error.WriteLine(
                "[FFNOVA_STARTLAUNCHER_MESSAGEBOX_RECEIVER_REJECT] method=0x010EA420; " +
                "the captured-$this non-null branch does not dominate the CreateUI call");
            return 0;
        }

        var callerNative = ArmV7Utils.Decode(method.AppContext, method.UnderlyingPointer, method.RawBytes);
        static string Normalize(string operand) =>
            string.Concat(operand.Where(character => !char.IsWhiteSpace(character))).ToLowerInvariant();

        bool HasCallerInstruction(ulong address, string mnemonic, string operand) =>
            callerNative.Any(instruction =>
                unchecked((ulong)instruction.Address) == address
                && string.Equals(instruction.Mnemonic, mnemonic, StringComparison.OrdinalIgnoreCase)
                && Normalize(instruction.Operand) == Normalize(operand));

        var callerFingerprint =
            HasCallerInstruction(0x010EA42CUL, "mov", "r6, r0")
            && HasCallerInstruction(0x010EA46CUL, "ldr", "r7, [r6, #0xc]")
            && HasCallerInstruction(0x010EA4A4UL, "cmp", "r7, #0")
            && HasCallerInstruction(0x010EA4ACUL, "bne", "#0x10ea4b8")
            && HasCallerInstruction(0x010EA4B8UL, "mov", "r1, r6")
            && HasCallerInstruction(0x010EA4BCUL, "mov", "r2, r5")
            && HasCallerInstruction(0x010EA4C0UL, "mov", "r3, r4")
            && HasCallerInstruction(0x010EA4C4UL, "bl", "#0x10e9904");

        var createUi = (MethodAnalysisContext)call.Operands[0];
        if (!callerFingerprint
            || createUi.RawBytes.Length < 16)
        {
            Console.Error.WriteLine(
                $"[FFNOVA_STARTLAUNCHER_MESSAGEBOX_RECEIVER_REJECT] method=0x010EA420; " +
                $"callerFingerprint={callerFingerprint}; createUiRawBytes={createUi.RawBytes.Length}");
            return 0;
        }

        var calleeNative = ArmV7Utils.Decode(
            createUi.AppContext, createUi.UnderlyingPointer, createUi.RawBytes);
        bool HasCalleeInstruction(ulong address, string mnemonic, string operand) =>
            calleeNative.Any(instruction =>
                unchecked((ulong)instruction.Address) == address
                && string.Equals(instruction.Mnemonic, mnemonic, StringComparison.OrdinalIgnoreCase)
                && Normalize(instruction.Operand) == Normalize(operand));

        var calleeOverwritesR0BeforeAnyManagedUse =
            HasCalleeInstruction(0x010E9904UL, "push", "{r4, r5, r6, r7, r8, sl, fp, lr}")
            && HasCalleeInstruction(0x010E9908UL, "add", "fp, sp, #0x18")
            && HasCalleeInstruction(0x010E990CUL, "sub", "sp, sp, #0x20")
            && HasCalleeInstruction(0x010E9910UL, "ldr", "r0, [pc, #0x298]");

        if (!calleeOverwritesR0BeforeAnyManagedUse)
        {
            Console.Error.WriteLine(
                "[FFNOVA_STARTLAUNCHER_MESSAGEBOX_RECEIVER_REJECT] method=0x010EA420; " +
                "CreateUI does not match the verified entry sequence that overwrites unused r0");
            return 0;
        }

        call.SetOperand(2, capturedThis);
        Console.Error.WriteLine(
            "[FFNOVA_STARTLAUNCHER_MESSAGEBOX_RECEIVER_REWRITE] method=0x010EA420; " +
            "call=0x010EA4C4; target=0x010E9904; receiver=closure.this.$this; " +
            "proof=captured-this non-null edge dominates call + exact caller/callee ARM fingerprints");
        return 1;
    }

    /// <summary>
    /// Restores the original GameStartup receiver at the one StartGame call where
    /// SSA currently mistakes the incoming r4 receiver for a value derived from
    /// LocLang. The 1.62.2 ARMv7 body copies entry r0 to r4, preserves r4 until
    /// this call, then loads r0 from r4 immediately before CheckAndAdjustLanguage.
    /// </summary>
    /// <summary>
    /// The 1.62.2 StartGame call feeds an obfuscated integer/static-storage value as
    /// the receiver to CheckAndAdjustLanguage. That instance receiver is semantically
    /// unused: the method only forwards it to the two instance property getters below,
    /// and both getter bodies are receiver-free. Replace the bogus native value with
    /// StartGame's real this only after proving that exact call graph.
    /// </summary>
    internal static int RecoverArmV7StartupCheckAndAdjustLanguageReceiver(MethodAnalysisContext method)
    {
        const ulong startGamePointer = 0x010E85FCUL;
        const ulong targetPointer = 0x010E8324UL;
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.RawBytes.Length == 0
            || (method.UnderlyingPointer & ~1UL) != startGamePointer)
            return 0;

        var candidates = method.ControlFlowGraph!.Instructions.Where(instruction =>
            // The call is selected by the exact target and the full native
            // caller fingerprint below. Instruction.Index is an analysis-order
            // value and can shift after CFG normalization / SSA simplification;
            // pinning it here can silently skip the proven 1.62.2 call.
            instruction.OpCode == OpCode.CallVoid
            // Call-argument remapping can add hidden MethodInfo/stack operands,
            // and later ISIL passes may drop NativeAddress. The pinned method,
            // exact ISIL site, managed callee identity, and exact native ARM
            // fingerprint below are the authoritative combined proof.
            && instruction.Operands.Count >= 2
            && (instruction.Operands[0] switch
            {
                Immediate immediate => (immediate.UnsignedValue & ~1UL) == targetPointer,
                MethodAnalysisContext resolved =>
                    (resolved.UnderlyingPointer & ~1UL) == targetPointer
                    && resolved.Name == "CheckAndAdjustLanguage"
                    && resolved.DeclaringType?.FullName == "COW.GameStartup"
                    && !resolved.IsStatic,
                _ => false
            })).ToArray();

        var native = ArmV7Utils.Decode(method.AppContext, method.UnderlyingPointer, method.RawBytes);
        static string Normalize(string operand) =>
            string.Concat(operand.Where(character => !char.IsWhiteSpace(character))).ToLowerInvariant();

        bool HasInstruction(ulong address, string mnemonic, string operand) =>
            native.Any(instruction =>
                unchecked((ulong)instruction.Address) == address
                && string.Equals(instruction.Mnemonic, mnemonic, StringComparison.OrdinalIgnoreCase)
                && Normalize(instruction.Operand) == Normalize(operand));

        // The caller writes the already-selected CurrentLang value to the exact
        // GameConfig static slot, then invokes the helper. Preserve this call-site
        // fingerprint; do not infer the receiver from neighbouring instructions.
        var exactNativeCallSite =
            HasInstruction(0x010E883CUL, "ldr", "r0, [pc, #0x54c]")
            && HasInstruction(0x010E8840UL, "ldr", "r0, [pc, r0]")
            && HasInstruction(0x010E8844UL, "ldr", "r0, [r0]")
            && HasInstruction(0x010E8848UL, "ldr", "r0, [r0, #0x5c]")
            && HasInstruction(0x010E884CUL, "str", "r5, [r0, #0x2c]")
            && HasInstruction(0x010E8850UL, "bl", "#0x10e8324");

        var startupThis = method.ParameterLocals.SingleOrDefault(local =>
            local.IsThis && local.Type?.FullName == "COW.GameStartup");

        bool ProvenReceiverFreeNativeBody(MethodAnalysisContext target)
        {
            if ((target.UnderlyingPointer & ~1UL) != targetPointer
                || target.Name != "CheckAndAdjustLanguage"
                || target.DeclaringType?.FullName != "COW.GameStartup"
                || target.IsStatic
                || target.AppContext.InstructionSet is not ArmV7InstructionSet armV7)
                return false;

            // The exact native callee is authoritative here: its incoming R0 is
            // overwritten on every reachable path before any read or call. This
            // is stronger and simpler than requiring the bogus receiver to flow
            // through compiler-generated local aliases in the managed CFG.
            target.EnsureRawBytes();
            if (target.RawBytes.Length == 0)
                return false;

            try
            {
                var nativeGraph = new ISILControlFlowGraph(armV7.GetIsilFromMethod(target));
                var receiverIsUnused = UnusedReceiverRecovery.IgnoresArmV7Receiver(nativeGraph);
                Console.WriteLine(
                    $"[FFNOVA_STARTUP_LANGUAGE_CALLEE_PROOF] method=0x{targetPointer:X8}; " +
                    $"blocks={nativeGraph.Blocks.Count}; entrySuccessors={nativeGraph.EntryBlock.Successors.Count}; " +
                    $"incomingR0Unused={receiverIsUnused}");
                return receiverIsUnused;
            }
            catch (Exception exception)
            {
                Console.WriteLine(
                    $"[FFNOVA_STARTUP_LANGUAGE_CALLEE_PROOF_REJECT] method=0x{targetPointer:X8}; " +
                    $"reason={exception.GetType().Name}");
                return false;
            }
        }

        if (candidates is not [var call]
            || startupThis == null
            || !exactNativeCallSite
            || call.Operands[1] is not LocalVariable previousReceiver
            || call.Operands[0] is not MethodAnalysisContext checkAndAdjust
                || !ProvenReceiverFreeNativeBody(checkAndAdjust))
        {
            Console.WriteLine(
                $"[FFNOVA_STARTUP_LANGUAGE_RECEIVER_REJECT] method=0x{startGamePointer:X8}; " +
                $"calls={candidates.Length}; nativeCallSite={exactNativeCallSite}; " +
                $"this={(startupThis?.ToString() ?? "<missing>")}; " +
                $"receiver={(candidates.FirstOrDefault()?.Operands.ElementAtOrDefault(1)?.ToString() ?? "<none>")}; " +
                "exact native callee receiver-free proof failed");
            return 0;
        }

        call.SetOperand(1, startupThis);
        DeadCodeEliminator.Run(method);
        Console.WriteLine(
            $"[FFNOVA_STARTUP_LANGUAGE_RECEIVER_REWRITE] method=0x{startGamePointer:X8}; " +
            $"call=0x010E8850; oldReceiver={previousReceiver}; newReceiver={startupThis}; " +
            "proof=exact native callsite + CheckAndAdjustLanguage this used only by two receiver-free getters");
        return 1;
    }

    // Exact recovered native body for Free Fire 1.62.2's generic
    // GameStartup.CreateUI<T>(Transform,string), 0x01F10710, 664 bytes.
    // This pins the isinst result comparison and its InvalidCastException
    // failure path to the actual shipped method, not a method-name heuristic.
    private const string ArmV7GenericCreateUiNativeSha256 =
        "2297F1987CFD31B449D9DD6B1FA441A109C2049426FD697C0433E3DEDD072A0F";

    private static bool MatchesArmV7GenericCreateUiNativeBody(MethodAnalysisContext method)
    {
        if (method.RawBytes.Length != 664)
            return false;

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(method.RawBytes.ToArray()))
            .Replace("-", string.Empty);
        return string.Equals(digest, ArmV7GenericCreateUiNativeSha256, StringComparison.Ordinal);
    }

    private const ulong ArmV7LoadScriptObjectNativeMethodPointer = 0x01F13A18;
    private const int ArmV7LoadScriptObjectNativeMethodLength = 476;
    private const string ArmV7LoadScriptObjectNativeMethodSha256 =
        "23A0740A00A7C1EA381DD2FF590EFF59F45E63B1AAEE39C3475A312E83B50F08";

    private static bool MatchesArmV7LoadScriptObjectNativeBody(MethodAnalysisContext method)
    {
        if ((method.UnderlyingPointer & ~1UL) != ArmV7LoadScriptObjectNativeMethodPointer
            || method.RawBytes.Length != ArmV7LoadScriptObjectNativeMethodLength)
            return false;

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(method.RawBytes.ToArray()))
            .Replace("-", string.Empty);
        return string.Equals(digest, ArmV7LoadScriptObjectNativeMethodSha256, StringComparison.Ordinal);
    }

    private static void RecoverArmV7LoadScriptObjectInvalidCastFailure(
        MethodAnalysisContext method, ISILControlFlowGraph graph)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.DeclaringType?.FullName != "GCommon.ConfigDataManager"
            || method.Name != "LoadScriptObject"
            || method.GenericParameters is not [var genericParameter]
            || genericParameter.Name != "T"
            || !MatchesArmV7LoadScriptObjectNativeBody(method))
            return;

        // MetadataResolver resolves the second native vm_object_is_inst call
        // from this exact method to isinst T only after proving the generic
        // class-init helper's R0 pointer, R1 metadata token, and +0xBE flag.
        // The first isinst is the separate UnityEngine.Object -> T resource cast;
        // the second must receive the already-typed T value itself.
        var candidates = graph.Instructions.Where(instruction =>
        {
            if (instruction is not
                {
                    OpCode: OpCode.IsInstance,
                    Operands: [LocalVariable, LocalVariable receiver, TypeAnalysisContext targetType]
                })
                return false;

            return receiver.Type != null
                && MetadataResolver.IsSameType(receiver.Type, genericParameter)
                && MetadataResolver.IsSameType(targetType, genericParameter);
        }).ToArray();

        if (candidates is not [var cast]
            || cast.Operands is not
                [LocalVariable instanceResult, LocalVariable instanceReceiver, TypeAnalysisContext instanceType])
        {
            Console.WriteLine(
                $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REJECT] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; genericIsInstances={candidates.Length}");
            return;
        }

        var comparisons = graph.Instructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.CheckNotEqual,
                Operands: [LocalVariable condition, LocalVariable value, Immediate { Value: 0 }]
            }
            && ReferenceEquals(value, instanceResult)).ToArray();

        if (comparisons is not [var comparison]
            || comparison.Destination is not LocalVariable comparisonCondition)
        {
            Console.WriteLine(
                $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REJECT] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; cast={cast}; comparisons={comparisons.Length}");
            return;
        }

        var branchBlocks = graph.Blocks.Where(block =>
        {
            var branch = block.Instructions.LastOrDefault(instruction => instruction.OpCode != OpCode.Nop);
            return block.Instructions.Contains(comparison)
                && branch is
                {
                    OpCode: OpCode.ConditionalJump,
                    Operands: [Block, LocalVariable condition]
                }
                && ReferenceEquals(condition, comparisonCondition)
                && block.Successors.Count == 2;
        }).ToArray();

        if (branchBlocks is not [var branchBlock]
            || branchBlock.Instructions.LastOrDefault(instruction => instruction.OpCode != OpCode.Nop)
                is not { OpCode: OpCode.ConditionalJump, Operands: [Block successBlock, LocalVariable] }
            || !branchBlock.Successors.Contains(successBlock))
        {
            Console.WriteLine(
                $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REJECT] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; branchBlocks={branchBlocks.Length}");
            return;
        }

        var failureBlock = branchBlock.Successors.First(block => !ReferenceEquals(block, successBlock));
        if (!successBlock.Instructions.Any(instruction =>
                DeadCodeEliminator.UsedLocals(instruction).Any(local => ReferenceEquals(local, instanceResult)))
            || failureBlock.Predecessors is not [var predecessor]
            || !ReferenceEquals(predecessor, branchBlock)
            || failureBlock.Successors.Count != 1)
        {
            Console.WriteLine(
                $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REJECT] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
                $"successB{successBlock.ID} does not exclusively consume isinst result or failure topology differs");
            return;
        }

        if (!TryRewriteArmV7InvalidCastFailure(
                method, graph, branchBlock, branchBlock, failureBlock, failureBlock,
                instanceType, out var detail))
        {
            Console.WriteLine(
                $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REJECT] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
                $"type={instanceType.FullName}; {detail}");
            method.AnalysisWarnings.Add(
                $"FFNOVA_ARMV7_LOADSCRIPT_OBJECT_CAST_FAILURE_REJECTED Method={method.FullNameWithSignature} {detail}");
            return;
        }

        Console.WriteLine(
            $"[FFNOVA_LOADSCRIPT_OBJECT_CAST_REWRITE] method=0x{ArmV7LoadScriptObjectNativeMethodPointer:X8}; " +
            $"target={genericParameter.FullName}; receiver={instanceReceiver}; " +
            $"success=B{successBlock.ID}; failure=B{failureBlock.ID}; nativeBodyFingerprint=true; {detail}");
    }

    private static void RecoverArmV7GenericCreateUiInvalidCastFailure(
        MethodAnalysisContext method, ISILControlFlowGraph graph)
    {
        const ulong nativeMethodPointer = 0x01F10710UL;
        if ((method.UnderlyingPointer & ~1UL) != nativeMethodPointer
            || method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit
            || !MatchesArmV7GenericCreateUiNativeBody(method))
            return;

        var isInstances = graph.Instructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.IsInstance,
                Operands: [LocalVariable destination, LocalVariable receiver,
                    TypeAnalysisContext { FullName: "UnityEngine.GameObject", IsSealed: true }]
            }
            && receiver.Type?.FullName == "UnityEngine.Object"
            && !destination.IsReturn).ToArray();

        if (isInstances is not [var isInstance]
            || isInstance.Operands is not
                [LocalVariable isInstanceResult, LocalVariable receiver, TypeAnalysisContext targetType])
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; matchingIsInstances={isInstances.Length}");
            return;
        }

        // Native 0x01F107EC / 0x01F107F0 compares the exact object_isinst
        // result with zero and branches to 0x01F10800 on failure. The managed
        // CFG must retain that exact CheckEqual -> ConditionalJump data flow.
        var checks = graph.Instructions.Where(instruction =>
            instruction is
            {
                OpCode: OpCode.CheckEqual,
                Operands: [LocalVariable condition, LocalVariable value, Immediate { Value: 0 }]
            }
            && ReferenceEquals(value, isInstanceResult)).ToArray();

        if (checks is not [var nullCheck]
            || nullCheck.Destination is not LocalVariable nullCondition)
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; isInstance={isInstance}; nullChecks={checks.Length}");
            return;
        }

        var branchCandidates = graph.Blocks.Where(block =>
        {
            var branch = block.Instructions.LastOrDefault(instruction => instruction.OpCode != OpCode.Nop);
            return block.Instructions.Contains(nullCheck)
                && branch is
                {
                    OpCode: OpCode.ConditionalJump,
                    Operands: [Block, LocalVariable condition]
                }
                && ReferenceEquals(condition, nullCondition)
                && block.Successors.Count == 2;
        }).ToArray();

        if (branchCandidates is not [var branchBlock]
            || branchBlock.Instructions.LastOrDefault(instruction => instruction.OpCode != OpCode.Nop)
                is not { OpCode: OpCode.ConditionalJump, Operands: [Block failureBlock, LocalVariable] }
            || !branchBlock.Successors.Contains(failureBlock)
            || failureBlock.Predecessors is not [var failurePredecessor]
            || !ReferenceEquals(failurePredecessor, branchBlock)
            || failureBlock.Successors.Count != 1)
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"nativeBodyFingerprint=true; branchCandidates={branchCandidates.Length}");
            return;
        }

        var successBlock = branchBlock.Successors.First(block => !ReferenceEquals(block, failureBlock));
        // The successful isinst value must flow out of the success edge; the
        // failure edge must not consume it. This stops the rewrite from deleting
        // any object value that is still live on the exceptional path.
        var successUsesResult = successBlock.Instructions.Any(instruction =>
            DeadCodeEliminator.UsedLocals(instruction).Any(local => ReferenceEquals(local, isInstanceResult)));
        var failureUsesResult = graph.Instructions.Any(instruction =>
            failureBlock == graph.Blocks.FirstOrDefault(block => block.Instructions.Contains(instruction))
            && DeadCodeEliminator.UsedLocals(instruction)
                .Any(local => ReferenceEquals(local, isInstanceResult)));

        if (!successUsesResult || failureUsesResult)
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"successUsesIsInstance={successUsesResult}; failureUsesIsInstance={failureUsesResult}");
            return;
        }

        if (!TryRewriteArmV7InvalidCastFailure(
                method, graph, branchBlock, branchBlock, failureBlock, failureBlock,
                targetType, out var detail))
        {
            Console.WriteLine(
                $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REJECT] method=0x{nativeMethodPointer:X8}; " +
                $"type={targetType.FullName}; {detail}");
            method.AnalysisWarnings.Add(
                $"FFNOVA_ARMV7_CREATEUI_GENERIC_CAST_FAILURE_REJECTED Method={method.FullNameWithSignature} {detail}");
            return;
        }

        Console.WriteLine(
            $"[FFNOVA_CREATEUI_GENERIC_CAST_FAILURE_REWRITE] method=0x{nativeMethodPointer:X8}; " +
            $"type={targetType.FullName}; receiver={receiver}; failure=B{failureBlock.ID}; " +
            $"success=B{successBlock.ID}; nativeBodyFingerprint=true; {detail}");
    }

    /// <summary>
    /// Replaces an exact Il2CppClass* equality check against a sealed reference type
    /// with a managed isinst result. This is valid because a sealed target cannot have
    /// a managed subtype: runtime-class equality and assignability are equivalent.
    /// The object-header load is accepted only at offset zero and only when a dominating
    /// CFG path proves the receiver non-null. Any other use of the raw class pointer
    /// keeps the native sequence intact.
    /// </summary>
    internal static bool TryRewriteArmV7SealedRuntimeTypeComparison(
        ISILControlFlowGraph graph, Block block)
    {
        var meaningful = block.Instructions
            .Where(instruction => instruction.OpCode != OpCode.Nop)
            .ToArray();
        if (block.BlockType != BlockType.TwoWay
            || block.Successors.Count != 2
            || meaningful.Length < 3
            || meaningful[^1] is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block successTarget, LocalVariable branchCondition] })
            return false;

        var classLoads = meaningful.Take(meaningful.Length - 1)
            .Where(instruction => instruction is
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: 4,
                    Operands: [LocalVariable,
                        MemoryOperand
                        {
                            Base: LocalVariable,
                            Index: null,
                            Scale: 0,
                            Addend: 0
                        }]
                })
            .ToArray();
        if (classLoads is not [var classLoad]
            || classLoad.Operands[0] is not LocalVariable classPointer
            || classLoad.Operands[1] is not MemoryOperand { Base: LocalVariable receiver }
            || classPointer.Type is not RuntimeClassTypeAnalysisContext runtimeClass
            || !IlGenerator.IsManagedReference(receiver.Type)
            || !MetadataResolver.IsSameType(runtimeClass.RepresentedType, receiver.Type))
            return false;

        var classLoadIndex = Array.IndexOf(meaningful, classLoad);
        var comparisonCandidates = meaningful.Skip(classLoadIndex + 1)
            .Take(meaningful.Length - classLoadIndex - 2)
            .Where(instruction => instruction is
                {
                    OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                    OperandWidth: 32,
                    Operands: [LocalVariable, ..]
                })
            .Where(instruction => instruction.Operands.Count == 3
                && (ReferenceEquals(instruction.Operands[1], classPointer)
                    && instruction.Operands[2] is TypeAnalysisContext
                    || ReferenceEquals(instruction.Operands[2], classPointer)
                    && instruction.Operands[1] is TypeAnalysisContext))
            .ToArray();
        if (comparisonCandidates is not [var comparison])
            return false;

        var comparisonIndex = Array.IndexOf(meaningful, comparison);
        if (comparisonIndex != classLoadIndex + 1
            || comparison.Operands[0] is not LocalVariable condition)
            return false;

        var targetType = comparison.Operands[1] is TypeAnalysisContext rightType
            ? rightType
            : (TypeAnalysisContext)comparison.Operands[2];

        // The native comparison tests exact runtime-class identity. IsInstance is
        // equivalent only for a sealed reference type (and not for interfaces,
        // value types, delegates, or open generic definitions).
        if (targetType is not
            {
                Definition: not null,
                IsSealed: true,
                IsInterface: false,
                IsValueType: false,
                GenericParameters.Count: 0
            }
            || targetType.IsDelegate
            || !HasCheckedReceiver(block, receiver))
            return false;

        var notChain = meaningful.Skip(comparisonIndex + 1)
            .Take(meaningful.Length - comparisonIndex - 2)
            .ToArray();
        var expectedCondition = condition;
        foreach (var notInstruction in notChain)
        {
            if (notInstruction is not
                {
                    OpCode: OpCode.Not,
                    Operands: [LocalVariable notResult, LocalVariable notInput]
                }
                || !ReferenceEquals(notInput, expectedCondition))
                return false;
            expectedCondition = notResult;
        }

        if (!ReferenceEquals(branchCondition, expectedCondition)
            || !block.Successors.Contains(successTarget))
            return false;

        // Do not delete a class-pointer read that participates in another native
        // operation. Such a use needs its own independently proven translation.
        var hasOtherClassPointerUse = graph.Instructions.Any(instruction =>
            !ReferenceEquals(instruction, classLoad)
            && !ReferenceEquals(instruction, comparison)
            && DeadCodeEliminator.UsedLocals(instruction)
                .Any(local => ReferenceEquals(local, classPointer)));
        if (hasOtherClassPointerUse)
            return false;

        var matchedType = new LocalVariable("matchedSealedType", classPointer.Register, targetType);
        classLoad.OpCode = OpCode.IsInstance;
        classLoad.OperandWidth = null;
        classLoad.MemoryAccessSize = null;
        classLoad.SetOperands(matchedType, receiver, targetType);

        // isinst returns non-null on a match. Invert the class-pointer comparison
        // so its Boolean result remains identical, then preserve any native Not chain.
        comparison.OpCode = comparison.OpCode == OpCode.CheckEqual
            ? OpCode.CheckNotEqual
            : OpCode.CheckEqual;
        comparison.OperandWidth = null;
        comparison.SetOperands(condition, matchedType, new Immediate(0));

        return true;
    }

    private static void RecoverArmV7KnownDirectRuntimeTypeCasts(
        MethodAnalysisContext method, ISILControlFlowGraph graph)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet)
            return;

        var nativeMethodPointer = method.UnderlyingPointer & ~1UL;
        var expectedTargetType = nativeMethodPointer switch
        {
            0x00A11110UL => "UnityEngine.ShaderVariantCollection",
            0x010E85FCUL or 0x010E93C4UL or 0x010E9904UL or 0x01F10710UL => "UnityEngine.GameObject",
            _ => null
        };
        var isStartupGameObjectCast = nativeMethodPointer is 0x010E85FCUL or 0x010E93C4UL or 0x010E9904UL or 0x01F10710UL;
        if (expectedTargetType == null)
            return;

        var candidates = new List<(Block Block, Instruction ClassLoad, Instruction Comparison,
            LocalVariable Receiver, LocalVariable ClassPointer, TypeAnalysisContext TargetType,
            Block Failure)>();

        foreach (var block in graph.Blocks)
        {
            var meaningful = block.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .ToArray();
            if (block.BlockType != BlockType.TwoWay
                || block.Successors.Count != 2
                || meaningful is not [var classLoad, var comparison, var branch]
                || classLoad is not
                    { OpCode: OpCode.Move, MemoryAccessSize: 4,
                        Operands: [LocalVariable classPointer, MemoryOperand
                            { Base: LocalVariable receiver, Index: null, Scale: 0, Addend: 0 }] }
                || classPointer.Type is not RuntimeClassTypeAnalysisContext runtimeClass
                || !IlGenerator.IsManagedReference(receiver.Type)
                || !MetadataResolver.IsSameType(runtimeClass.RepresentedType, receiver.Type)
                || !TryGetDirectRuntimeTypeComparison(comparison, classPointer,
                    out var condition, out var targetType)
                || targetType.FullName != expectedTargetType
                || isStartupGameObjectCast && !targetType.IsSealed
                || branch is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block success, LocalVariable branchCondition] }
                || !ReferenceEquals(branchCondition, condition)
                || !block.Successors.Contains(success)
                || !HasCheckedReceiver(block, receiver))
                continue;

            var failure = block.Successors.First(successor => !ReferenceEquals(successor, success));
            candidates.Add((block, classLoad, comparison, receiver, classPointer, targetType, failure));
        }

        if (candidates.Count != 1)
        {
            if (candidates.Count != 0)
                Console.WriteLine($"[FFNOVA_DIRECT_RUNTIME_CAST_REJECT] pointer=0x{nativeMethodPointer:X8}; target={expectedTargetType}; candidates={candidates.Count}");
            return;
        }

        var candidate = candidates[0];
        if (!TryRewriteArmV7InvalidCastFailure(
                method, graph, candidate.Block, candidate.Block,
                candidate.Failure, candidate.Failure,
                candidate.TargetType, out var detail))
        {
            Console.WriteLine($"[FFNOVA_DIRECT_RUNTIME_CAST_REJECT] pointer=0x{nativeMethodPointer:X8}; target={candidate.TargetType.FullName}; {detail}");
            method.AnalysisWarnings.Add(
                $"FFNOVA_ARMV7_DIRECT_RUNTIME_CAST_REJECTED Method={method.FullNameWithSignature} {detail}");
            return;
        }

        var classOperandIndex = ReferenceEquals(candidate.Comparison.Operands[1], candidate.ClassPointer) ? 1 : 2;
        candidate.Comparison.SetOperand(classOperandIndex, candidate.Receiver);
        DeadCodeEliminator.Run(graph, new HashSet<Instruction> { candidate.ClassLoad });

        Console.WriteLine(
            $"[FFNOVA_DIRECT_RUNTIME_CAST_REWRITE] pointer=0x{nativeMethodPointer:X8}; "
            + $"receiver={candidate.Receiver.Name}; target={candidate.TargetType.FullName}; "
            + $"failure=B{candidate.Failure.ID}; {detail}");
    }

    private static bool TryGetDirectRuntimeTypeComparison(
        Instruction instruction,
        LocalVariable classPointer,
        out LocalVariable condition,
        out TypeAnalysisContext targetType)
    {
        condition = null!;
        targetType = null!;

        if (instruction.OpCode != OpCode.CheckEqual
            || instruction.OperandWidth != 32
            || instruction.Operands.Count != 3
            || instruction.Operands[0] is not LocalVariable result)
            return false;

        if (instruction.Operands[1] is LocalVariable leftClass
            && instruction.Operands[2] is TypeAnalysisContext rightType
            && ReferenceEquals(leftClass, classPointer))
        {
            condition = result;
            targetType = rightType;
            return true;
        }

        if (instruction.Operands[1] is TypeAnalysisContext leftType
            && instruction.Operands[2] is LocalVariable rightClass
            && ReferenceEquals(rightClass, classPointer))
        {
            condition = result;
            targetType = leftType;
            return true;
        }

        return false;
    }

    private static bool TryRewriteArmV7InvalidCastFailure(
        MethodAnalysisContext method,
        ISILControlFlowGraph graph,
        Block depthBlock,
        Block membershipBlock,
        Block depthFailure,
        Block miss,
        TypeAnalysisContext targetType,
        out string detail)
    {
        detail = "failure path did not match the original Unity 2018.4 ARMv7 InvalidCastException helper sequence";

        // This is a game-version-specific rewrite, gated by the actual native method
        // address and metadata/ISA. It must not apply to arbitrary calls with similar
        // names or to other Unity metadata layouts.
        var nativeMethodPointer = method.UnderlyingPointer & ~1UL;
        var isOriginalLoadPendingGame = nativeMethodPointer == 0x01F640F4UL;
        var isOriginalAwakeShaderCast = nativeMethodPointer == 0x00A11110UL
            && targetType.FullName == "UnityEngine.ShaderVariantCollection";
        var isOriginalStartupGameObjectCast = nativeMethodPointer is 0x010E85FCUL or 0x010E93C4UL or 0x010E9904UL or 0x01F10710UL
            && targetType.FullName == "UnityEngine.GameObject" && targetType.IsSealed;
        var isOriginalLoadScriptObjectCast = nativeMethodPointer == ArmV7LoadScriptObjectNativeMethodPointer
            && method.DeclaringType?.FullName == "GCommon.ConfigDataManager"
            && method.Name == "LoadScriptObject"
            && method.GenericParameters is [var genericParameter]
            && genericParameter.Name == "T"
            && MetadataResolver.IsSameType(targetType, genericParameter)
            && MatchesArmV7LoadScriptObjectNativeBody(method);
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !isOriginalLoadPendingGame && !isOriginalAwakeShaderCast
                && !isOriginalStartupGameObjectCast && !isOriginalLoadScriptObjectCast)
        {
            detail = "method is not one of the exact supported Free Fire 1.62.2 ARMv7 cast bodies";
            return false;
        }

        // Unity's ARMv7 CFG builder can preserve the two native conditional
        // failure edges as separate one-instruction jump blocks, even though
        // both branches target the same native helper continuation. Accept
        // either a directly converged block or two exact jump-only wrappers.
        var failureBlock = miss;
        if (ReferenceEquals(depthFailure, miss))
        {
            var isSingleExactCheck = ReferenceEquals(depthBlock, membershipBlock);
            var expectedPredecessors = isSingleExactCheck ? 1 : 2;
            if (miss.Predecessors.Count != expectedPredecessors
                || !miss.Predecessors.Contains(depthBlock)
                || !miss.Predecessors.Contains(membershipBlock)
                || miss.Successors.Count != 1)
            {
                detail = $"converged failure block topology differs: predecessors={miss.Predecessors.Count}, expected={expectedPredecessors}, successors={miss.Successors.Count}";
                return false;
            }
        }
        else
        {
            if (depthFailure.Predecessors.Count != 1
                || !depthFailure.Predecessors.Contains(depthBlock)
                || miss.Predecessors.Count != 1
                || !miss.Predecessors.Contains(membershipBlock)
                || depthFailure.Successors.Count != 1
                || miss.Successors.Count != 1
                || !ReferenceEquals(depthFailure.Successors[0], miss.Successors[0])
                || depthFailure.Instructions is not [var depthFailureJump]
                || depthFailureJump is not { OpCode: OpCode.Jump, Operands: [Block depthFailureTarget] }
                || !ReferenceEquals(depthFailureTarget, depthFailure.Successors[0])
                || miss.Instructions is not [var membershipFailureJump]
                || membershipFailureJump is not { OpCode: OpCode.Jump, Operands: [Block membershipFailureTarget] }
                || !ReferenceEquals(membershipFailureTarget, miss.Successors[0]))
            {
                detail = $"separate failure entries are not exact jump-only wrappers: depth={depthFailure.ID}, membership={miss.ID}";
                return false;
            }

            failureBlock = depthFailure.Successors[0];
            if (failureBlock.Predecessors.Count != 2
                || !failureBlock.Predecessors.Contains(depthFailure)
                || !failureBlock.Predecessors.Contains(miss))
            {
                detail = $"shared native failure continuation {failureBlock.ID} has unexpected predecessors";
                return false;
            }
        }

        // The exception helper may already have been recovered to Newobj by
        // ThrowHelperRecovery. Accept that exact pre-lifted form as the second
        // operation, but keep the original call-sequence, type and data-flow gates.
        var pathBlocks = new List<Block>();
        var helperOperations = new List<Instruction>();
        var visited = new HashSet<Block>();
        var terminalManagedThrow = false;
        var current = failureBlock;
        while (true)
        {
            if (!visited.Add(current) || pathBlocks.Count >= 8)
            {
                detail = "native cast failure path loops or exceeds the bounded helper sequence";
                return false;
            }

            if (!ReferenceEquals(current, failureBlock) && current.Predecessors.Count != 1)
            {
                static string DescribeBlock(Block block) =>
                    $"B{block.ID}(pred=[{string.Join(",", block.Predecessors.Select(predecessor => predecessor.ID))}], " +
                    $"succ=[{string.Join(",", block.Successors.Select(successor => successor.ID))}], " +
                    $"ops=[{string.Join(",", block.Instructions.Where(instruction => instruction.OpCode != OpCode.Nop)
                        .Select(instruction => $"{instruction.Index}:{instruction.OpCode}/{instruction.Operands.Count}"))}])";

                detail = $"native cast failure helper path has an unexpected side entry: " +
                    $"current={DescribeBlock(current)}; " +
                    $"previous={DescribeBlock(pathBlocks[^1])}; " +
                    $"depthFailure={DescribeBlock(depthFailure)}; miss={DescribeBlock(miss)}";
                return false;
            }

            if (current.Successors.Count != 1)
            {
                detail = $"native cast failure helper block {current.ID} does not have one continuation";
                return false;
            }

            pathBlocks.Add(current);
            foreach (var instruction in current.Instructions)
            {
                if (instruction.OpCode == OpCode.Nop)
                    continue;

                // ThrowHelperRecovery can replace the original 0x00790650 call
                // with this exact typed constructor. It is accepted only in the
                // factory position and only for the exception independently
                // resolved from that original native helper below.
                if (instruction.OpCode == OpCode.Newobj)
                {
                    if (instruction.Operands is not [LocalVariable, TypeAnalysisContext constructorType]
                        || constructorType.FullName != "System.InvalidCastException")
                    {
                        detail = $"native cast failure block {current.ID} contains an unexpected constructor: {instruction}";
                        return false;
                    }

                    helperOperations.Add(instruction);
                }
                else if (instruction.OpCode == OpCode.Throw)
                {
                    // ThrowHelperRecovery can lift the native 0x0078F670
                    // exception-raiser call into a managed Throw that consumes
                    // the exact exception instance created by the factory.
                    if (instruction.Operands is not [LocalVariable])
                    {
                        detail = $"native cast failure block {current.ID} contains an unexpected throw: {instruction}";
                        return false;
                    }

                    helperOperations.Add(instruction);

                    // ThrowHelperRecovery can make the native exception-raiser a
                    // terminating managed Throw. On the two exact startup casts,
                    // the native CFG's Throw block points at a shared empty exit
                    // block; following that synthetic edge falsely treats the
                    // shared exit's other throwing predecessors as helper side entries.
                    // Stop at the proven throw terminator, with no cleanup operation
                    // executed after it on this exceptional path.
                    if (isOriginalStartupGameObjectCast)
                    {
                        var meaningful = current.Instructions
                            .Where(candidate => candidate.OpCode != OpCode.Nop)
                            .ToArray();
                        if (!ReferenceEquals(meaningful.LastOrDefault(), instruction)
                            || current.Successors is not [var terminal]
                            || terminal.Successors.Count != 0
                            || terminal.Instructions.Any(candidate => candidate.OpCode != OpCode.Nop))
                        {
                            detail = $"startup cast Throw is not a terminal helper operation: block={current.ID}";
                            return false;
                        }

                        terminalManagedThrow = true;
                        break;
                    }
                }
                else if (instruction.IsCall)
                {
                    if (instruction.Operands.Count < 2
                        || instruction.Operands[0] is not Immediate)
                    {
                        detail = $"native cast failure block {current.ID} contains a non-native call";
                        return false;
                    }

                    helperOperations.Add(instruction);
                }
                else
                {
                    // These are argument/register moves only. Memory writes,
                    // stores, control-flow, and unrelated operations remain
                    // rejected so the transformation cannot skip side effects.
                    if (instruction.OpCode == OpCode.Move && instruction.Destination is LocalVariable)
                        continue;

                    detail = $"native cast failure block {current.ID} contains an unexpected operation: {instruction}";
                    return false;
                }

                // Stop exactly at the fourth proven helper operation; do not
                // inspect a following shared normal/exception continuation.
                if (helperOperations.Count == 4)
                    break;
            }

            if (helperOperations.Count == 4 || terminalManagedThrow)
                break;
            if (helperOperations.Count > 4)
            {
                detail = "native cast failure path contains more than four proven helper operations";
                return false;
            }

            current = current.Successors[0];
        }

        var terminalThrowWithoutCleanup = terminalManagedThrow
            && isOriginalStartupGameObjectCast
            && helperOperations.Count == 3
            && helperOperations[2].OpCode == OpCode.Throw;
        if (helperOperations.Count != 4 && !terminalThrowWithoutCleanup)
        {
            detail = $"expected four native cast helper operations, found {helperOperations.Count}";
            return false;
        }

        var builder = helperOperations[0];
        var factoryOperation = helperOperations[1];
        var raiser = helperOperations[2];
        var cleanup = terminalThrowWithoutCleanup ? null : helperOperations[3];

        var preRecoveredRaiser = raiser.OpCode == OpCode.Throw;
        if (!builder.IsCall
            || builder.Operands[0] is not Immediate builderTarget
            || (builderTarget.UnsignedValue & ~1UL) != 0x007C5514
            || (!preRecoveredRaiser
                && (!raiser.IsCall
                    || raiser.Operands[0] is not Immediate raiserTarget
                    || (raiserTarget.UnsignedValue & ~1UL) != 0x0078F670))
            || (!terminalThrowWithoutCleanup
                && (cleanup is not { IsCall: true, Operands: [Immediate cleanupTarget, ..] }
                    || (cleanupTarget.UnsignedValue & ~1UL) != 0x007CBA24)))
        {
            detail = "native cast helper operations did not match builder, exception raiser, and cleanup order";
            return false;
        }

        var thrownType = ThrowHelperRecovery.GetThrownException(method.AppContext, 0x00790650);
        if (thrownType is null || thrownType.FullName != "System.InvalidCastException")
        {
            detail = "0x790650 was not independently resolved as System.InvalidCastException";
            return false;
        }

        LocalVariable factoryResult;
        var preRecoveredFactory = factoryOperation.OpCode == OpCode.Newobj;
        if (preRecoveredFactory)
        {
            if (factoryOperation is not
                {
                    Operands: [LocalVariable constructedException, TypeAnalysisContext constructorType]
                }
                || !MetadataResolver.IsSameType(constructorType, thrownType))
            {
                detail = "pre-recovered 0x790650 constructor did not produce the independently resolved InvalidCastException type";
                return false;
            }

            factoryResult = constructedException;
        }
        else
        {
            if (!factoryOperation.IsCall
                || factoryOperation.Operands[0] is not Immediate factoryTarget
                || (factoryTarget.UnsignedValue & ~1UL) != 0x00790650
                || factoryOperation.Destination is not LocalVariable nativeFactoryResult)
            {
                detail = "factory step was neither the original 0x790650 call nor its exact InvalidCastException constructor";
                return false;
            }

            factoryResult = nativeFactoryResult;
        }

        LocalVariable? ResolveStackAddress(IOperand? operand)
        {
            if (operand is AddressOf { Target: LocalVariable directStorage })
                return directStorage;
            if (operand is not LocalVariable addressLocal)
                return null;

            var addressDefinitions = graph.Instructions
                .Where(instruction => ReferenceEquals(instruction.Destination, addressLocal))
                .ToArray();
            return addressDefinitions is
                [ { OpCode: OpCode.Move, Operands: [_, AddressOf { Target: LocalVariable addressTarget }] } ]
                    ? addressTarget
                    : null;
        }

        var messageStorage = builder.Operands.Count > 2
            ? ResolveStackAddress(builder.Operands[2])
            : null;
        LocalVariable? cleanupStorage = null;
        if (cleanup != null && cleanup.Operands.Count > 2)
        {
            cleanupStorage = ResolveStackAddress(cleanup.Operands[2]);
        }
        var knownOriginalAwakeStorage = isOriginalAwakeShaderCast
            && cleanupStorage != null && messageStorage != null
            && IsOriginalAwakeMessageStackSlot(cleanupStorage)
            && IsOriginalAwakeMessageStackSlot(messageStorage);
        var knownStartupMessageStorage = isOriginalStartupGameObjectCast
            && messageStorage != null
            && IsOriginalGameStartupMessageStackSlot(nativeMethodPointer, messageStorage);
        var knownStartupStorage = knownStartupMessageStorage
            && cleanupStorage != null
            && IsOriginalGameStartupMessageStackSlot(nativeMethodPointer, cleanupStorage);
        var knownLoadScriptObjectStorage = isOriginalLoadScriptObjectCast
            && messageStorage != null && cleanupStorage != null
            && IsOriginalLoadScriptObjectMessageStackSlot(messageStorage)
            && IsOriginalLoadScriptObjectMessageStackSlot(cleanupStorage);
        if (messageStorage == null
            || (!preRecoveredFactory
                && (factoryOperation.Operands.Count <= 2
                    || !ReferenceEquals(factoryOperation.Operands[2], messageStorage)
                    || !factoryOperation.Operands.Any(operand =>
                        operand is TypeAnalysisContext factoryTarget
                        && MetadataResolver.IsSameType(factoryTarget, targetType))))
            || (preRecoveredRaiser
                ? raiser.Operands.Count != 1 || !ReferenceEquals(raiser.Operands[0], factoryResult)
                : raiser.Operands.Count <= 2 || !ReferenceEquals(raiser.Operands[2], factoryResult))
            || (terminalThrowWithoutCleanup
                ? !knownStartupMessageStorage
                : cleanupStorage == null
                    || !(ReferenceEquals(cleanupStorage, messageStorage)
                        || knownOriginalAwakeStorage || knownStartupStorage
                        || knownLoadScriptObjectStorage))
            || (isOriginalAwakeShaderCast || isOriginalStartupGameObjectCast)
                && !builder.Operands.OfType<TypeAnalysisContext>().Any(factoryTarget =>
                    MetadataResolver.IsSameType(factoryTarget, targetType)))
        {
            detail = "factory result, raise argument, or cleanup storage does not match the original ARMv7 cast-failure data flow";
            return false;
        }

        // Throw directly on both proven type-check failure edges, before the
        // native message builder allocates its temporary buffer. This preserves
        // unrelated predecessors of the post-helper cleanup/normal continuation.
        var throwBlocks = ReferenceEquals(depthFailure, miss)
            ? new[] { miss }
            : new[] { depthFailure, miss };
        foreach (var throwBlock in throwBlocks)
        {
            var throwInstruction = new Instruction(-1, OpCode.Throw, [thrownType]);
            throwBlock.Instructions = [throwInstruction];
            graph.MarkThrowAsTerminator(throwInstruction);
        }

        // Removing the now-unreachable native helper path also removes only the
        // call sites that were proven above. Keep warnings for any same-target
        // call that remains reachable (for example an independent unwind cleanup).
        graph.RemoveUnreachableBlocks();
        var reachableInstructions = new HashSet<Instruction>(graph.Instructions);
        var removedCallWarnings = helperOperations
            .Where(instruction => instruction.IsCall
                && instruction.Operands.Count > 0
                && instruction.Operands[0] is Immediate
                && !reachableInstructions.Contains(instruction))
            .Select(instruction =>
            {
                var target = (Immediate)instruction.Operands[0];
                return $"Target=0x{target.UnsignedValue:X8} OpCode={instruction.OpCode} Index={instruction.Index}.";
            })
            .ToArray();
        var warningPrefix = $"CALL_TARGET_UNRESOLVED Method={method.FullNameWithSignature} ";
        method.AnalysisWarnings.RemoveAll(warning =>
            warning.StartsWith(warningPrefix, StringComparison.Ordinal)
            && removedCallWarnings.Any(key => warning.IndexOf(key, StringComparison.Ordinal) >= 0));

        detail = $"rewrote failure edge block(s) [{string.Join(",", throwBlocks.Select(block => block.ID))}] ({string.Join(" -> ", pathBlocks.Select(block => block.ID))}) to throw System.InvalidCastException before the native helper chain";
        return true;
    }

    private static bool HasDoubleNotBranchBridge(Instruction[] instructions)
    {
        if (instructions.Length != 8
            || instructions[4].Destination is not LocalVariable comparisonResult
            || instructions[5] is not
                { OpCode: OpCode.Not, Operands: [LocalVariable firstNotResult, LocalVariable firstNotInput] }
            || firstNotInput != comparisonResult
            || instructions[6] is not
                { OpCode: OpCode.Not, Operands: [LocalVariable secondNotResult, LocalVariable secondNotInput] }
            || secondNotInput != firstNotResult
            || instructions[7] is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block, LocalVariable branchCondition] })
            return false;

        return branchCondition == secondNotResult;
    }

    private static string DescribeFailureRegion(Block start)
    {
        var pending = new Queue<(Block Block, int Depth)>();
        var visited = new HashSet<Block>();
        var descriptions = new List<string>();
        pending.Enqueue((start, 0));
        while (pending.Count > 0 && descriptions.Count < 16)
        {
            var (block, depth) = pending.Dequeue();
            if (!visited.Add(block))
                continue;

            var instructions = block.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .Select(instruction => instruction.ToString());
            descriptions.Add(
                $"B{block.ID}[depth={depth};type={block.BlockType};"
                + $"pred={string.Join(",", block.Predecessors.Select(item => item.ID))};"
                + $"succ={string.Join(",", block.Successors.Select(item => item.ID))};"
                + $"ops={string.Join(" || ", instructions)}]");

            if (depth >= 4)
                continue;
            foreach (var successor in block.Successors)
                pending.Enqueue((successor, depth + 1));
        }

        return string.Join(" -> ", descriptions);
    }

    private static bool IsOriginalGameStartupMessageStackSlot(ulong nativeMethodPointer, LocalVariable local)
    {
        var expectedSlot = nativeMethodPointer switch
        {
            0x010E85FCUL => "stack_-1C",
            0x010E93C4UL => "stack_-24",
            0x010E9904UL or 0x01F10710UL => "stack_-2C",
            _ => null
        };
        if (expectedSlot == null)
            return false;

        var name = local.Register.Name;
        var version = name.LastIndexOf("_v", StringComparison.Ordinal);
        if (version > 0
            && version + 2 < name.Length
            && name[(version + 2)..].All(char.IsDigit))
            name = name[..version];
        return string.Equals(name, expectedSlot, StringComparison.Ordinal);
    }

    private static bool IsOriginalLoadScriptObjectMessageStackSlot(LocalVariable local)
    {
        var name = local.Register.Name;
        var version = name.LastIndexOf("_v", StringComparison.Ordinal);
        if (version > 0
            && version + 2 < name.Length
            && name[(version + 2)..].All(char.IsDigit))
            name = name[..version];
        return string.Equals(name, "stack_-1C", StringComparison.Ordinal);
    }

    private static bool IsOriginalAwakeMessageStackSlot(LocalVariable local)
    {
        var name = local.Register.Name;
        if (!name.StartsWith("stack_", StringComparison.Ordinal))
            return false;

        var version = name.LastIndexOf("_v", StringComparison.Ordinal);
        if (version > 0
            && version + 2 < name.Length
            && name[(version + 2)..].All(char.IsDigit))
            name = name[..version];

        // The exact Awake cast uses SP+4 for both the message builder and
        // cleanup helper. SSA versions differ, but no other slot is accepted.
        return string.Equals(name, "stack_-2C", StringComparison.Ordinal);
    }

    internal static bool TryFindEquivalentNullFailureJoin(
        Block depthFailure,
        Block miss,
        out Block? join,
        out HashSet<LocalVariable> nullResultLocals)
    {
        join = null;
        nullResultLocals = [];

        // A frequent 1.62.2 interface/type-filter shape routes both native
        // hierarchy-failure edges through separate, side-effect-free one-way
        // blocks into the same loop continuation. There is no null result local
        // in this form: both paths simply skip the observer callback. Accept only
        // exact jump-only wrappers with a single predecessor each and the same
        // successor; never skip stores, calls, or additional branch logic.
        static bool IsExactJumpOnlyFailureWrapper(Block block)
        {
            var meaningful = block.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .ToArray();
            return block.Predecessors.Count == 1
                && block.Successors is [var successor]
                && meaningful is
                [
                    { OpCode: OpCode.Jump, Operands: [Block target] }
                ]
                && ReferenceEquals(target, successor);
        }

        if (IsExactJumpOnlyFailureWrapper(depthFailure)
            && IsExactJumpOnlyFailureWrapper(miss)
            && ReferenceEquals(depthFailure.Successors[0], miss.Successors[0]))
        {
            join = depthFailure.Successors[0];
            return true;
        }

        if (ReferenceEquals(depthFailure, miss))
        {
            join = miss;
            return true;
        }

        // Some IL2CPP methods write null directly to the merge local on one
        // failure edge, but use a temporary null local and a second Move on
        // the other edge. Accept that only when both strictly move-only paths
        // reach the same CFG join with at least one identical local proven null.
        if (!TryTraceNullMovePath(depthFailure, out var depthPath)
            || !TryTraceNullMovePath(miss, out var missPath))
            return false;

        foreach (var depthPathEntry in depthPath)
        {
            var candidateJoin = depthPathEntry.Key;
            var depthNulls = depthPathEntry.Value;
            if (!missPath.TryGetValue(candidateJoin, out var missNulls))
                continue;

            depthNulls.IntersectWith(missNulls);
            if (depthNulls.Count == 0)
                continue;

            join = candidateJoin;
            nullResultLocals = depthNulls;
            return true;
        }

        // Some 1.62.2 casts do not materialize a null merge local. Both
        // hierarchy-failure edges instead converge directly on the same
        // IL2CPP cast/null exception helper. Accept that form only when each
        // path consists solely of local copies/unconditional jumps, and the
        // first instruction in their common multi-predecessor block is the
        // exact helper with the original zero-valued argument slot.
        if (TryTraceSharedCastFailureHelper(depthFailure, out var depthHelper)
            && TryTraceSharedCastFailureHelper(miss, out var missHelper)
            && ReferenceEquals(depthHelper, missHelper))
        {
            join = depthHelper;
            return true;
        }

        return false;
    }

    private static bool TryTraceSharedCastFailureHelper(Block start, out Block? helper)
    {
        helper = null;
        var visited = new HashSet<Block>();
        var current = start;

        for (var depth = 0; depth < 8; depth++)
        {
            if (!visited.Add(current))
                return false;

            var meaningful = current.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .ToArray();

            if (meaningful.FirstOrDefault() is
                    {
                        OpCode: OpCode.Call,
                        Operands: [Immediate { Value: 0x0078F71C }, _, Immediate { Value: 0 }, ..]
                    }
                && current.Predecessors.Count > 1)
            {
                helper = current;
                return true;
            }

            foreach (var instruction in meaningful)
            {
                if (instruction.OpCode == OpCode.Move
                    && instruction.Destination is LocalVariable
                    && instruction.Operands.Count == 2
                    && (instruction.Operands[1] is LocalVariable
                        or Immediate { Value: 0 }
                        or DefaultValue
                        or TypeAnalysisContext))
                    continue;

                if (instruction.OpCode == OpCode.Jump
                    && instruction.Operands is [Block target]
                    && ReferenceEquals(target, current.Successors.FirstOrDefault())
                    && ReferenceEquals(instruction, meaningful.LastOrDefault()))
                    continue;

                return false;
            }

            if (current.Successors.Count != 1)
                return false;

            current = current.Successors[0];
        }

        return false;
    }

    private static bool TryTraceNullMovePath(
        Block start,
        out Dictionary<Block, HashSet<LocalVariable>> statesAtEntry)
    {
        statesAtEntry = [];
        var nullLocals = new HashSet<LocalVariable>();
        var visited = new HashSet<Block>();
        var current = start;

        // Keep the accepted bridge deliberately small: real 1.62.2 paths
        // are one to three blocks. No calls, stores, conditional branches,
        // side effects, or multi-successor blocks are permitted.
        for (var depth = 0; depth < 8; depth++)
        {
            if (!visited.Add(current))
                return false;

            statesAtEntry[current] = new HashSet<LocalVariable>(nullLocals);

            // Intermediate phi/stack bridges can also have multiple predecessors.
            // Continue through those only while they consist entirely of local moves,
            // nops, and an unconditional jump. Stop at the first shared block that
            // performs a field store, call, branch, or other non-local operation.
            // The two failure traces must independently reach this same block with
            // a common null local before any such side effect is executed.
            if (current.Predecessors.Count > 1
                && current.Instructions.Any(instruction =>
                    instruction.OpCode != OpCode.Nop
                    && instruction.OpCode != OpCode.Jump
                    && (instruction.OpCode != OpCode.Move
                        || instruction.Destination is not LocalVariable)))
                return true;

            var meaningful = current.Instructions
                .Where(instruction => instruction.OpCode != OpCode.Nop)
                .ToArray();

            foreach (var instruction in meaningful)
            {
                if (instruction.OpCode == OpCode.Move
                    && instruction.Destination is LocalVariable destination
                    && instruction.Operands.Count == 2)
                {
                    switch (instruction.Operands[1])
                    {
                        case Immediate { Value: 0 }:
                            nullLocals.Add(destination);
                            break;
                        case LocalVariable source when nullLocals.Contains(source):
                            nullLocals.Add(destination);
                            break;
                        case LocalVariable:
                            nullLocals.Remove(destination);
                            break;
                        default:
                            return false;
                    }
                    continue;
                }

                if (instruction.OpCode == OpCode.Jump
                    && instruction.Operands is [Block target]
                    && ReferenceEquals(target, current.Successors.FirstOrDefault())
                    && ReferenceEquals(instruction, meaningful.LastOrDefault()))
                    continue;

                return false;
            }

            if (current.Successors.Count != 1)
                return false;

            current = current.Successors[0];
        }

        return false;
    }

    private static LocalVariable? LoadBase(Instruction instruction, long offset, int size) =>
        instruction is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand
            { Base: LocalVariable source, Index: null, Scale: 0, Addend: var displacement }] }
        && instruction.MemoryAccessSize == size && displacement == offset ? source : null;

    private static bool HasCheckedReceiver(Block block, LocalVariable receiver)
    {
        var visited = new HashSet<Block> { block };
        while (block.Predecessors is [var predecessor] && visited.Add(predecessor))
        {
            // A preceding callvirt on this same value already throws for null.
            // A later assignment to the receiver invalidates that proof.
            for (var i = predecessor.Instructions.Count - 1; i >= 0; i--)
            {
                var instruction = predecessor.Instructions[i];
                if (ReferenceEquals(instruction.Destination, receiver))
                    return false;
                if (ReferenceEquals(instruction, predecessor.Instructions.LastOrDefault())
                    && IsNonNullBranchEdge(predecessor, block, receiver))
                    return true;
                if (!instruction.NullCheckReceiver || !instruction.IsCall
                    || instruction.Operands[0] is not MethodAnalysisContext { IsStatic: false })
                    continue;
                var receiverIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
                if (receiverIndex < instruction.Operands.Count && ReferenceEquals(instruction.Operands[receiverIndex], receiver))
                    return true;
            }
            block = predecessor;
        }
        return false;
    }

    private static bool IsNonNullBranchEdge(Block predecessor, Block continuation, LocalVariable receiver)
    {
        if (predecessor.Successors.Count != 2
            || !predecessor.Successors.Contains(continuation)
            || predecessor.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block trueTarget, LocalVariable condition] })
            return false;

        var comparison = predecessor.Instructions.Take(predecessor.Instructions.Count - 1)
            .LastOrDefault(instruction => ReferenceEquals(instruction.Destination, condition));
        if (comparison is not { OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                Operands: [_, var left, var right] })
            return false;

        var comparesReceiverToZero = ReferenceEquals(left, receiver) && IsZero(right)
            || ReferenceEquals(right, receiver) && IsZero(left);
        if (!comparesReceiverToZero)
            return false;

        var branchIsTaken = ReferenceEquals(trueTarget, continuation);
        var comparisonIsTrueForNonNull = comparison.OpCode == OpCode.CheckNotEqual;
        return branchIsTaken == comparisonIsTrueForNonNull;
    }

    private static bool IsZero(IOperand operand) => operand is Immediate { Value: 0 } or DefaultValue;
}
