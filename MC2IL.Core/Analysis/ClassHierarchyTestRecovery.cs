using System;
using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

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
            foreach (var block in graph.Blocks)
                if (block.BlockType == BlockType.TwoWay)
                    RecoverArmV7Guard(method, graph, block);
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
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine($"[FFNOVA_ARMV7_CLASS_HIERARCHY] method={method.FullName} block={depthBlock} stage={stage} {detail}");
        }

        var depthInstructions = depthBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        Trace("DEPTH_BLOCK", $"type={depthBlock.BlockType} predecessors={depthBlock.Predecessors.Count} successors={depthBlock.Successors.Count} instructions={string.Join(" || ", depthInstructions.Select(i => i.ToString()))}");
        // The 1.62.2 native sequence loads targetDepth before objectDepth:
        //   [targetClass + 0xB8] -> targetDepth
        //   [objectClass + 0xB8] -> objectDepth
        // Keep this order explicit; swapping the two silently rejects the real
        // Free Fire pattern because the compare operands are objectDepth,targetDepth.
        if (depthInstructions is not [var targetClassLoad, var objectClassLoad, var targetDepthLoad,
                var objectDepthLoad, var depthComparison, var depthBranch]
            || LoadBase(objectClassLoad, 0, pointerSize) is not { Type: { } receiverType } receiver
            || !IlGenerator.IsManagedReference(receiverType)
            || targetClassLoad is not { OpCode: OpCode.Move,
                Operands: [LocalVariable targetClass, TypeAnalysisContext targetType] }
            || targetClassLoad.MemoryAccessSize is not (null or pointerSize)
            || targetType is not { Definition: not null, IsInterface: false, IsValueType: false, GenericParameters.Count: 0 }
            || targetType.IsDelegate
            || !ReferenceEquals(LoadBase(targetDepthLoad, hierarchyDepthOffset, 1), targetClass)
            || !ReferenceEquals(LoadBase(objectDepthLoad, hierarchyDepthOffset, 1), objectClassLoad.Destination)
            || targetDepthLoad.Destination is not LocalVariable targetDepth
            || depthComparison is not { OpCode: OpCode.CheckLessUnsigned, OperandWidth: 32,
                Operands: [LocalVariable depthCondition, LocalVariable actualDepth, LocalVariable requiredDepth] }
            || actualDepth != objectDepthLoad.Destination || requiredDepth != targetDepth
            || depthBranch is not { OpCode: OpCode.ConditionalJump, Operands: [Block depthFailure, LocalVariable depthTest] }
            || depthTest != depthCondition || depthBlock.Successors.Count != 2
            || !depthBlock.Successors.Contains(depthFailure))
        {
            Trace("DEPTH_REJECT", $"count={depthInstructions.Length}; expected=6; instructions={string.Join(" || ", depthInstructions.Select(i => i.ToString()))}");
            return;
        }

        Trace("DEPTH_ACCEPT", $"receiver={receiver} targetType={targetType.FullName}; targetClass={targetClass}; objectClass={objectClassLoad.Destination}; targetDepth={targetDepth}; objectDepth={objectDepthLoad.Destination}");
        var membershipBlock = depthBlock.Successors.First(block => block != depthFailure);
        var membershipInstructions = membershipBlock.Instructions.Where(i => i.OpCode != OpCode.Nop).ToArray();
        Trace("MEMBERSHIP_BLOCK", $"type={membershipBlock.BlockType} predecessors={membershipBlock.Predecessors.Count} successors={membershipBlock.Successors.Count} instructions={string.Join(" || ", membershipInstructions.Select(i => i.ToString()))}");
        if (membershipBlock.Predecessors is not [var predecessor] || predecessor != depthBlock
            || membershipBlock.Successors.Count != 2
            || membershipInstructions is not [var hierarchyLoad, var scaleDepth, var addAddress,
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
            || !membershipBlock.Successors.Contains(match) || classTest != condition
            || !HasCheckedReceiver(depthBlock, receiver))
        {
            Trace("MEMBERSHIP_REJECT", $"count={membershipInstructions.Length}; expected=6; receiverNonNull={HasCheckedReceiver(depthBlock, receiver)}; instructions={string.Join(" || ", membershipInstructions.Select(i => i.ToString()))}");
            return;
        }

        Trace("MEMBERSHIP_ACCEPT", "exact ARMv7 type hierarchy and receiver check matched");
        var miss = membershipBlock.Successors.First(block => block != match);
        if (!TryRewriteArmV7InvalidCastFailure(method, graph, depthBlock, membershipBlock, depthFailure, miss,
                targetType, out var castFailureDetail))
        {
            Trace("CAST_FAILURE_REJECT", castFailureDetail);
            return;
        }
        Trace("CAST_FAILURE_REWRITE", castFailureDetail);
        graph.RemoveUnreachableBlocks();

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
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || (method.UnderlyingPointer & ~1UL) != 0x01F640F4)
        {
            detail = "method is not the original Free Fire 1.62.2 LoadPendingGame body";
            return false;
        }

        // Unity's ARMv7 CFG builder can preserve the two native conditional
        // failure edges as separate one-instruction jump blocks, even though
        // both branches target the same native helper continuation. Accept
        // either a directly converged block or two exact jump-only wrappers.
        var failureBlock = miss;
        if (ReferenceEquals(depthFailure, miss))
        {
            if (miss.Predecessors.Count != 2
                || !miss.Predecessors.Contains(depthBlock)
                || !miss.Predecessors.Contains(membershipBlock)
                || miss.Successors.Count != 1)
            {
                detail = $"converged failure block topology differs: predecessors={miss.Predecessors.Count}, successors={miss.Successors.Count}";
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

        // Find the first real merge between the successful cast edge and the
        // native failure continuation. In the original 1.62.2 CFG, the success
        // edge first enters a pure local-copy block, while the failure helper
        // chain and the null-instance path converge at a later join block.
        // Treating the first success block as the join would incorrectly reject
        // that valid topology (or risk cutting through the success assignment).
        var successStart = membershipBlock.Successors.FirstOrDefault(block => !ReferenceEquals(block, miss));
        if (successStart == null)
        {
            detail = "could not identify the successful BaseGame cast edge";
            return false;
        }

        var successPathBlocks = new List<Block>();
        var successVisited = new HashSet<Block>();
        var successCurrent = successStart;
        var successPrevious = membershipBlock;
        Block? join = null;
        while (successPathBlocks.Count < 8)
        {
            if (!successVisited.Add(successCurrent))
            {
                detail = "successful BaseGame cast path loops before its common join";
                return false;
            }

            if (successCurrent.Predecessors.Count != 1
                || !successCurrent.Predecessors.Contains(successPrevious))
            {
                join = successCurrent;
                break;
            }

            if (successCurrent.Successors.Count != 1)
            {
                detail = $"successful BaseGame cast path branches before its common join at block {successCurrent.ID}";
                return false;
            }

            foreach (var instruction in successCurrent.Instructions)
            {
                if (instruction.OpCode == OpCode.Nop)
                    continue;
                if (instruction.OpCode == OpCode.Move && instruction.Destination is LocalVariable)
                    continue;
                if (instruction is { OpCode: OpCode.Jump, Operands: [Block target] }
                    && ReferenceEquals(target, successCurrent.Successors[0]))
                    continue;

                detail = $"successful BaseGame cast path contains a non-local operation before its common join: {instruction}";
                return false;
            }

            successPathBlocks.Add(successCurrent);
            successPrevious = successCurrent;
            successCurrent = successCurrent.Successors[0];
        }

        if (join == null || !join.Predecessors.Contains(successPrevious))
        {
            detail = "could not prove a bounded common join for success and cast-failure paths";
            return false;
        }

        // The native cast-failure helper continuation is linear up to that
        // proven join. Its only non-local operations may be the four exact
        // native helper calls validated below.
        var pathBlocks = new List<Block>();
        var callInstructions = new List<Instruction>();
        var visited = new HashSet<Block>();
        var current = failureBlock;
        Block? failurePrevious = null;
        while (!ReferenceEquals(current, join))
        {
            if (!visited.Add(current) || pathBlocks.Count >= 8)
            {
                detail = "native cast failure path loops or exceeds the bounded helper sequence";
                return false;
            }

            if (!ReferenceEquals(current, failureBlock)
                && (current.Predecessors.Count != 1 || !current.Predecessors.Contains(failurePrevious)))
            {
                detail = $"native cast failure path has an unexpected side entry at block {current.ID}: predecessors=[{string.Join(",", current.Predecessors.Select(block => block.ID))}], previous={failurePrevious?.ID}";
                return false;
            }

            if (current.Successors.Count != 1)
            {
                detail = $"native cast failure path branches at block {current.ID}";
                return false;
            }

            pathBlocks.Add(current);
            foreach (var instruction in current.Instructions)
            {
                if (instruction.OpCode == OpCode.Nop)
                    continue;
                if (instruction is { OpCode: OpCode.Jump, Operands: [Block target] }
                    && ReferenceEquals(target, current.Successors[0]))
                    continue;

                if (instruction.IsCall)
                {
                    if (instruction.Operands.Count < 2
                        || instruction.Operands[0] is not Immediate)
                    {
                        detail = $"native cast failure block {current.ID} contains a non-native call";
                        return false;
                    }
                    callInstructions.Add(instruction);
                    continue;
                }

                // These are argument/register moves only. Memory writes, stores,
                // additional control-flow, or unrelated operations make the pattern
                // ambiguous and are deliberately rejected.
                if (instruction.OpCode == OpCode.Move && instruction.Destination is LocalVariable)
                    continue;

                detail = $"native cast failure block {current.ID} contains an unexpected operation: {instruction}";
                return false;
            }

            failurePrevious = current;
            current = current.Successors[0];
        }

        if (failurePrevious == null || !join.Predecessors.Contains(failurePrevious))
        {
            detail = "common post-cast join is not reached by the validated native failure continuation";
            return false;
        }

        var expectedTargets = new ulong[] { 0x007C5514, 0x00790650, 0x0078F670, 0x007CBA24 };
        if (callInstructions.Count != expectedTargets.Length)
        {
            detail = $"expected four native cast helper calls, found {callInstructions.Count}";
            return false;
        }

        for (var i = 0; i < expectedTargets.Length; i++)
        {
            if (callInstructions[i].Operands[0] is not Immediate callTarget
                || (callTarget.UnsignedValue & ~1UL) != expectedTargets[i])
            {
                detail = $"native cast helper #{i + 1} did not match 0x{expectedTargets[i]:X8}";
                return false;
            }
        }

        var builder = callInstructions[0];
        var factory = callInstructions[1];
        var raiser = callInstructions[2];
        var cleanup = callInstructions[3];

        if (ThrowHelperRecovery.GetThrownException(method.AppContext, 0x00790650) is not { } thrownType
            || thrownType.FullName != "System.InvalidCastException")
        {
            detail = "0x790650 was not independently resolved as System.InvalidCastException";
            return false;
        }

        if (builder.Operands.Count <= 2
            || builder.Operands[2] is not AddressOf { Target: LocalVariable messageStorage }
            || factory.Operands.Count <= 2
            || !ReferenceEquals(factory.Operands[2], messageStorage)
            || !factory.Operands.Any(operand =>
                operand is TypeAnalysisContext factoryTarget && MetadataResolver.IsSameType(factoryTarget, targetType))
            || factory.Destination is not LocalVariable factoryResult
            || raiser.Operands.Count <= 2
            || !ReferenceEquals(raiser.Operands[2], factoryResult)
            || cleanup.Operands.Count <= 2
            || cleanup.Operands[2] is not AddressOf { Target: var cleanupStorage }
            || !ReferenceEquals(cleanupStorage, messageStorage))
        {
            detail = "factory result, raise argument, or cleanup storage does not match the original ARMv7 cast-failure data flow";
            return false;
        }

        // Model the proven native failure branch as the managed semantics it implements:
        // allocate the exact exception type identified in the native factory, then throw it.
        // This also prevents opaque helper implementation details from keeping native
        // Il2CppClass/layout pointers live after the hierarchy test has been replaced.
        foreach (var successor in failureBlock.Successors.ToArray())
            graph.RemoveEdge(failureBlock, successor);

        // Throw(TypeAnalysisContext) emits a real parameterless exception
        // constructor followed by CIL throw; a standalone Newobj would need
        // a paired constructor call in the ISIL representation.
        failureBlock.Instructions =
        [
            new Instruction(-1, OpCode.Throw, [thrownType])
        ];
        failureBlock.CalculateBlockType();

        // ResolveCalls recorded these as opaque-call warnings before this later
        // CFG proof removed the entire native helper chain. Remove only the four
        // exact warnings whose call instructions are now unreachable and deleted.
        var removedCallTargets = new[]
        {
            "Target=0x007C5514 ",
            "Target=0x00790650 ",
            "Target=0x0078F670 ",
            "Target=0x007CBA24 ",
            "Target=0x007CBA25 "
        };
        var warningPrefix = $"CALL_TARGET_UNRESOLVED Method={method.FullNameWithSignature} ";
        method.AnalysisWarnings.RemoveAll(warning =>
            warning.StartsWith(warningPrefix, StringComparison.Ordinal)
            && removedCallTargets.Any(target => warning.IndexOf(target, StringComparison.Ordinal) >= 0));

        detail = $"rewrote the shared native cast-failure continuation {failureBlock.ID} ({string.Join(" -> ", pathBlocks.Select(block => block.ID))}) from the proven 7C5514/790650/78F670/7CBA24 chain to throw System.InvalidCastException";
        return true;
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
