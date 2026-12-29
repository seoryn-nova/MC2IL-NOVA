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
