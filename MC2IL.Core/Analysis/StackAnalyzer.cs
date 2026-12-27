using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

public class StackAnalyzer
{
    [DebuggerDisplay("Size = {Size}")]
    private class StackState
    {
        public int Size;
        public bool IsUnknown;

        public StackState Copy() => new() { Size = Size, IsUnknown = IsUnknown };
        public static StackState Unknown() => new() { IsUnknown = true };
    }

    private Dictionary<Block, StackState> _inComingState = [];
    private Dictionary<Block, StackState> _outGoingState = [];
    private Dictionary<Instruction, StackState> _instructionState = [];

    /// <summary>
    /// Optional safety ceiling for stack-dataflow block processing. The default is unlimited:
    /// the dataflow lattice only moves from unreached to a known height, then at most once to
    /// unknown, so loops cannot cause unbounded reprocessing.
    /// </summary>
    public static int MaxBlockVisitCount = -1;

    public static void Analyze(MethodAnalysisContext method)
    {
        var analyzer = new StackAnalyzer();

        var graph = method.ControlFlowGraph!;
        graph.RemoveUnreachableBlocks(); // Without this indirect jumps (in try catch i think) cause some weird stuff

        analyzer._inComingState = new Dictionary<Block, StackState> { { graph.EntryBlock, new StackState() } };

        analyzer.TraverseGraph(graph, graph.EntryBlock);

        // Some ARM frame-pointer epilogues restore SP with an expression such as
        // "sub sp, fp, #0x1c". The initial stack-height pass cannot evaluate that
        // expression because it depends on a frame alias. Resolve aliases once without
        // rewriting memory operands, convert only proven SP assignments into ShiftStack,
        // then recompute stack heights before normalizing any stack-relative accesses.
        if (analyzer.ResolveFrameAliases(graph,
                normalizeStackPointerAssignments: true,
                rewriteMemoryOperands: false))
        {
            analyzer._inComingState.Clear();
            analyzer._outGoingState.Clear();
            analyzer._instructionState.Clear();
            analyzer._inComingState[graph.EntryBlock] = new StackState();
            analyzer.TraverseGraph(graph, graph.EntryBlock);
        }

        // The exit block has no outgoing state if it was never reached (e.g. every path loops or
        // throws). That's fine - just skip the end-of-method stack balance check in that case.
        if (analyzer._outGoingState.TryGetValue(graph.ExitBlock, out var outDelta))
        {
            if (outDelta.IsUnknown)
                method.AddWarning("Stack height diverges between control-flow paths; stack-relative offsets in affected blocks are approximate.");
            else if (outDelta.Size != 0)
            {
                var outText = outDelta.Size < 0 ? "-" + (-(long)outDelta.Size).ToString("X") : outDelta.Size.ToString("X");
                method.AddWarning($"Method ends with non empty stack ({outText}), the output could be wrong!");
            }
        }

        analyzer.ResolveFrameAliases(graph,
            normalizeStackPointerAssignments: false,
            rewriteMemoryOperands: true);
        analyzer.CaptureOutgoingStackArguments(graph, method);
        analyzer.CorrectOffsets(graph, method);
        ReplaceStackWithRegisters(method);

        graph.RemoveNops();
        graph.RemoveEmptyBlocks();
    }

    // Track registers that are known to contain a stack-frame-relative address.
    // This is a forward must-analysis: an alias survives a control-flow join only
    // when every predecessor that has been reached agrees on the same offset.
    private bool ResolveFrameAliases(
        ISILControlFlowGraph graph,
        bool normalizeStackPointerAssignments,
        bool rewriteMemoryOperands)
    {
        var normalizedStackPointer = false;
        var incomingAliases = new Dictionary<Block, Dictionary<string, int>>();
        var outgoingAliases = new Dictionary<Block, Dictionary<string, int>>();
        var pending = new Queue<Block>();
        var queued = new HashSet<Block>();
        var unstableBlocks = new HashSet<Block>();
        var outputChangeCounts = new Dictionary<Block, int>();

        incomingAliases[graph.EntryBlock] = NewAliasMap();
        Enqueue(graph.EntryBlock);

        while (pending.Count > 0)
        {
            var block = pending.Dequeue();
            queued.Remove(block);

            if (unstableBlocks.Contains(block))
                continue;

            Dictionary<string, int> blockInput;
            if (ReferenceEquals(block, graph.EntryBlock))
            {
                blockInput = NewAliasMap();
            }
            else
            {
                // Work with the predecessors whose outgoing state is already known.
                // A later predecessor arrival re-enqueues this block and narrows the
                // intersection before any operands are rewritten.
                var availablePredecessors = block.Predecessors
                    .Where(outgoingAliases.ContainsKey)
                    .Select(predecessor => outgoingAliases[predecessor])
                    .ToList();

                if (availablePredecessors.Count == 0)
                    continue;

                blockInput = IntersectAliasStates(availablePredecessors);
            }

            incomingAliases[block] = blockInput;
            var blockOutput = TransferFrameAliases(block, blockInput);

            if (outgoingAliases.TryGetValue(block, out var previousOutput)
                && AliasMapsEqual(previousOutput, blockOutput))
                continue;

            var changeCount = outputChangeCounts.TryGetValue(block, out var previousCount)
                ? previousCount + 1
                : 1;
            outputChangeCounts[block] = changeCount;

            // A block can be revisited once for each arriving predecessor plus a small
            // allowance for loop convergence. Do not scale this guard to the entire method:
            // a 700KB method can have many blocks but each individual merge stays local.
            var maxOutputChanges = Math.Max(16, block.Predecessors.Count + 8);
            if (changeCount > maxOutputChanges)
            {
                // A register whose frame-relative offset changes on every loop
                // iteration is not a stable stack alias. Widen this block to no
                // aliases rather than allowing the data-flow pass to run forever.
                unstableBlocks.Add(block);
                outgoingAliases[block] = NewAliasMap();
                foreach (var successor in block.Successors)
                    Enqueue(successor);
                continue;
            }

            outgoingAliases[block] = blockOutput;
            foreach (var successor in block.Successors)
                Enqueue(successor);
        }

        // Apply the converged states in a separate pass. This avoids committing an
        // optimistic alias while a second predecessor of a join is still unvisited.
        foreach (var block in graph.Blocks)
        {
            if (unstableBlocks.Contains(block)
                || !incomingAliases.TryGetValue(block, out var input))
                continue;

            var aliases = new Dictionary<string, int>(input, System.StringComparer.Ordinal);

            foreach (var instruction in block.Instructions)
            {
                if (_instructionState.TryGetValue(instruction, out var state) && !state.IsUnknown)
                {
                    // Convert a proven frame-pointer-based SP assignment into a stack delta.
                    // This updates the stack-height dataflow for the following instructions.
                    // Do not guess when the frame alias or current stack height is unknown.
                    if (normalizeStackPointerAssignments
                        && instruction.Destination is Register { Name: "sp" }
                        && TryResolveFrameAlias(instruction, aliases, state.Size,
                            out var destinationName, out var destinationOffset)
                        && destinationName == "sp")
                    {
                        var delta = (long)destinationOffset - state.Size;
                        if (delta is >= int.MinValue and <= int.MaxValue)
                        {
                            instruction.OpCode = OpCode.ShiftStack;
                            instruction.SetOperands(new Immediate(delta));
                            aliases["sp"] = destinationOffset;
                            normalizedStackPointer = true;
                        }
                    }

                    if (rewriteMemoryOperands)
                    {
                        for (var i = 0; i < instruction.Operands.Count; i++)
                        {
                            if (instruction.Operands[i] is not MemoryOperand
                                {
                                    Index: null,
                                    Scale: 0,
                                    Base: Register frameBase
                                } memory
                                || !aliases.TryGetValue(frameBase.Name, out var baseOffset))
                                continue;

                            var resolved = (long)baseOffset + memory.Addend - state.Size;
                            if (resolved >= int.MinValue && resolved <= int.MaxValue)
                                instruction.SetOperand(i, new StackOffset((int)resolved));
                        }
                    }
                }

                TransferFrameAliasInstruction(instruction, aliases);
            }
        }

        void Enqueue(Block block)
        {
            if (queued.Add(block))
                pending.Enqueue(block);
        }

        return normalizedStackPointer;
    }

    private Dictionary<string, int> TransferFrameAliases(
        Block block,
        Dictionary<string, int> incoming)
    {
        var aliases = new Dictionary<string, int>(incoming, System.StringComparer.Ordinal);

        foreach (var instruction in block.Instructions)
            TransferFrameAliasInstruction(instruction, aliases);

        return aliases;
    }

    private void TransferFrameAliasInstruction(
        Instruction instruction,
        Dictionary<string, int> aliases)
    {
        int? stackSize = _instructionState.TryGetValue(instruction, out var state) && !state.IsUnknown
            ? state.Size
            : null;

        if (TryResolveFrameAlias(instruction, aliases, stackSize,
                out var destinationName, out var destinationOffset))
        {
            aliases[destinationName] = destinationOffset;
        }
        else if (instruction.Destination is Register written)
        {
            aliases.Remove(written.Name);
        }

        // ARM AAPCS permits a call to overwrite r0-r3, r12/ip and lr. Do not
        // carry a derived stack pointer in one of those registers across a call.
        if (instruction.OpCode is OpCode.Call or OpCode.CallVoid or OpCode.IndirectCall)
        {
            aliases.Remove("r0");
            aliases.Remove("r1");
            aliases.Remove("r2");
            aliases.Remove("r3");
            aliases.Remove("r12");
            aliases.Remove("ip");
            aliases.Remove("lr");
        }

        if (instruction.ImplicitDefinition is { } implicitDefinition)
            aliases.Remove(implicitDefinition.Name);
    }

    private static Dictionary<string, int> IntersectAliasStates(
        IReadOnlyList<Dictionary<string, int>> states)
    {
        var result = new Dictionary<string, int>(states[0], System.StringComparer.Ordinal);

        for (var stateIndex = 1; stateIndex < states.Count && result.Count > 0; stateIndex++)
        {
            var other = states[stateIndex];
            foreach (var name in result.Keys.ToArray())
                if (!other.TryGetValue(name, out var offset) || result[name] != offset)
                    result.Remove(name);
        }

        return result;
    }

    private static bool AliasMapsEqual(
        IReadOnlyDictionary<string, int> left,
        IReadOnlyDictionary<string, int> right)
    {
        if (left.Count != right.Count)
            return false;

        foreach (var alias in left)
        {
            var name = alias.Key;
            var offset = alias.Value;
            if (!right.TryGetValue(name, out var otherOffset) || offset != otherOffset)
                return false;
        }

        return true;
    }

    private static Dictionary<string, int> NewAliasMap() =>
        new(System.StringComparer.Ordinal);

    private static bool TryResolveFrameAlias(
        Instruction instruction,
        IReadOnlyDictionary<string, int> aliases,
        int? stackSize,
        out string registerName,
        out int frameOffset)
    {
        registerName = string.Empty;
        frameOffset = 0;

        if (instruction.Operands.Count < 2
            || instruction.Operands[0] is not Register destination)
            return false;

        if (instruction.OpCode == OpCode.Move)
        {
            if (instruction.Operands[1] is AddressOf { Target: StackOffset addressed })
            {
                if (stackSize == null)
                    return false;
                return SetFrameAlias(destination, (long)stackSize.Value + addressed.Offset,
                    out registerName, out frameOffset);
            }

            if (instruction.Operands[1] is Register { Name: "rsp" })
            {
                if (stackSize == null)
                    return false;
                return SetFrameAlias(destination, stackSize.Value,
                    out registerName, out frameOffset);
            }

            if (instruction.Operands[1] is Register source
                && aliases.TryGetValue(source.Name, out var copiedOffset))
                return SetFrameAlias(destination, copiedOffset,
                    out registerName, out frameOffset);
        }

        if (instruction.OpCode is OpCode.Add or OpCode.Subtract
            && instruction.Operands.Count >= 3
            && instruction.Operands[1] is Register baseRegister
            && instruction.Operands[2] is Immediate immediate
            && aliases.TryGetValue(baseRegister.Name, out var baseOffset))
        {
            var delta = instruction.OpCode == OpCode.Add
                ? immediate.Value
                : -immediate.Value;

            return SetFrameAlias(destination, (long)baseOffset + delta,
                out registerName, out frameOffset);
        }

        return false;
    }

    private static bool SetFrameAlias(
        Register destination,
        long offset,
        out string registerName,
        out int frameOffset)
    {
        registerName = string.Empty;
        frameOffset = 0;

        if (offset < int.MinValue || offset > int.MaxValue)
            return false;

        registerName = destination.Name;
        frameOffset = (int)offset;
        return true;
    }

    // Preserve possible outgoing ARMv7 stack arguments at unresolved call sites.
    // The additional StackOffset operands are normalized and renamed by the same stack/SSA
    // pipeline as ordinary stack loads, so a later virtual/MethodInfo resolution can select
    // the value that actually reached that call rather than inventing a default.
    private void CaptureOutgoingStackArguments(ISILControlFlowGraph graph, MethodAnalysisContext method)
    {
        if (method.AppContext?.InstructionSet is not ArmV7InstructionSet)
            return;

        const int maximumCapturedOffset = 0x100;
        var initializedFrameSlots = new HashSet<int>();
        var keyFunctionAddresses = method.AppContext.GetOrCreateKeyFunctionAddresses();

        foreach (var instruction in graph.Instructions)
        {
            if (instruction is not { OpCode: OpCode.Move, Operands: [StackOffset destination, ..] }
                || !_instructionState.TryGetValue(instruction, out var state)
                || state.IsUnknown)
                continue;

            var byteCount = instruction.MemoryAccessSize ?? 4;
            var wordCount = Math.Max(1, (byteCount + 3) / 4);
            for (var word = 0; word < wordCount; word++)
            {
                var frameOffset = (long)state.Size + destination.Offset + word * 4L;
                if (frameOffset is >= int.MinValue and <= int.MaxValue)
                    initializedFrameSlots.Add((int)frameOffset);
            }
        }

        // Incoming stack parameters and the trailing MethodInfo* can also be forwarded
        // without a new store in this method. Include the hidden runtime argument: generic
        // shared bodies frequently forward it directly to another managed call, and it may
        // itself be stack-passed after the declared managed parameters.
        for (var i = 0; i < method.ParameterOperands.Count; i++)
        {
            if (method.ParameterOperands[i] is Register { Name: { } name }
                && TryParseStackSlotName(name, out var frameOffset))
                initializedFrameSlots.Add(frameOffset);
        }

        foreach (var call in graph.Instructions)
        {
            if (call.OpCode is not (OpCode.Call or OpCode.CallVoid or OpCode.IndirectCall)
                || call.Operands.Count == 0
                || call.Operands[0] is MethodAnalysisContext
                || !_instructionState.TryGetValue(call, out var callState)
                || callState.IsUnknown)
                continue;

            if (call.Operands[0] is Immediate target)
            {
                var targetAddress = target.UnsignedValue;
                var normalizedTargetAddress = targetAddress & ~1UL;
                if (keyFunctionAddresses.IsKeyFunctionAddress(targetAddress)
                    || keyFunctionAddresses.IsKeyFunctionAddress(normalizedTargetAddress)
                    || method.AppContext.Binary.IsExportedFunction(targetAddress)
                    || method.AppContext.Binary.IsExportedFunction(normalizedTargetAddress))
                    continue;
            }

            var argBase = call.OpCode == OpCode.CallVoid ? 1 : 2;
            // The raw ARMv7 call shape is target, [return], r0-r3. Do not append
            // snapshots to a call that already has a signature-specific argument list.
            if (call.Operands.Count != argBase + 4)
                continue;

            foreach (var frameOffset in initializedFrameSlots
                .Select(offset => (long)offset - callState.Size)
                .Where(offset => offset is >= 0 and <= maximumCapturedOffset && offset % 4 == 0)
                .Select(offset => (int)offset)
                .Distinct()
                .OrderBy(offset => offset))
            {
                if (call.CapturedStackArgumentOperandIndices.ContainsKey(frameOffset))
                    continue;

                call.CapturedStackArgumentOperandIndices.Add(frameOffset, call.Operands.Count);
                call.AddOperands([new StackOffset(frameOffset)]);
            }
        }
    }

    private static bool TryParseStackSlotName(string name, out int offset)
    {
        offset = 0;
        const string prefix = "stack_";
        if (!name.StartsWith(prefix, StringComparison.Ordinal))
            return false;

        var suffix = name.Substring(prefix.Length);
        var negative = suffix.StartsWith("-", StringComparison.Ordinal);
        if (negative)
            suffix = suffix.Substring(1);

        if (!int.TryParse(suffix, System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out var magnitude))
            return false;

        offset = negative ? -magnitude : magnitude;
        return true;
    }

    private void CorrectOffsets(ISILControlFlowGraph graph, MethodAnalysisContext method)
    {
        var hasUnresolvedStackSlots = false;
        foreach (var block in graph.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                if (instruction is { OpCode: OpCode.ShiftStack })
                {
                    // Nop the shift stack instruction
                    instruction.OpCode = OpCode.Nop;
                    instruction.SetOperands();
                    continue;
                }

                if (!_instructionState.TryGetValue(instruction, out var instructionState)
                    || instructionState.IsUnknown)
                {
                    if (instruction.Operands.Any(operand => operand is StackOffset
                        or AddressOf { Target: StackOffset }))
                        hasUnresolvedStackSlots = true;
                    continue;
                }

                int? state = null;

                // Correct offset for stack operands.
                for (var i = 0; i < instruction.Operands.Count; i++)
                {
                    var op = instruction.Operands[i];

                    var slot = op switch
                    {
                        StackOffset direct => direct,
                        AddressOf { Target: StackOffset addressed } => addressed,
                        _ => (StackOffset?)null
                    };

                    if (slot is { } offset)
                    {
                        // This can only be done before modifying any of the instruction operands,
                        // as doing so will make the dictionary lookup impossible.
                        state ??= instructionState.Size;

                        var actual = new StackOffset(state.Value + offset.Offset);
                        instruction.SetOperand(i, op is AddressOf ? new AddressOf(actual) : actual);
                    }
                }
            }
        }

        if (hasUnresolvedStackSlots)
            method.AddWarning("Some stack-relative operands could not be normalized because stack height was inconsistent across control-flow paths.");
    }

    // Compute stack height using a forward must-analysis. A join keeps a known height only
    // when every predecessor seen so far agrees. A mismatch widens to Unknown, which is
    // absorbing; this prevents a malformed/unbalanced loop from re-enqueuing 500,000 times.
    private void TraverseGraph(ISILControlFlowGraph graph, Block initialBlock)
    {
        var pending = new Queue<Block>();
        var queued = new HashSet<Block>();
        _inComingState[initialBlock] = new StackState();
        Enqueue(initialBlock);
        var processed = 0;

        while (pending.Count > 0)
        {
            var block = pending.Dequeue();
            queued.Remove(block);
            var currentState = _inComingState[block].Copy();

            foreach (var instruction in block.Instructions)
            {
                _instructionState[instruction] = currentState.Copy();

                if (instruction.OpCode == OpCode.ShiftStack && !currentState.IsUnknown)
                {
                    var offset = (int)((Immediate)instruction.Operands[0]).Value;
                    var next = (long)currentState.Size + offset;
                    if (next is < int.MinValue or > int.MaxValue)
                        currentState = StackState.Unknown();
                    else
                        currentState.Size = (int)next;
                }
            }

            // Tail calls clear stack, matching the native epilogue transfer semantics.
            if (block.BlockType == BlockType.TailCall)
                currentState = new StackState();

            if (!_outGoingState.TryGetValue(block, out var oldOutput)
                || !StackStatesEqual(oldOutput, currentState))
            {
                _outGoingState[block] = currentState.Copy();
                processed++;
                if (MaxBlockVisitCount > 0 && processed > MaxBlockVisitCount)
                {
                    // A caller may set an explicit ceiling. Preserve the rest of the method
                    // and mark yet-unprocessed regions unknown instead of aborting the method.
                    while (pending.Count > 0)
                    {
                        var unresolved = pending.Dequeue();
                        queued.Remove(unresolved);
                        _inComingState[unresolved] = StackState.Unknown();
                        _outGoingState[unresolved] = StackState.Unknown();
                        foreach (var instruction in unresolved.Instructions)
                            _instructionState[instruction] = StackState.Unknown();
                    }
                    foreach (var successor in block.Successors)
                    {
                        _inComingState[successor] = StackState.Unknown();
                        _outGoingState[successor] = StackState.Unknown();
                        foreach (var instruction in successor.Instructions)
                            _instructionState[instruction] = StackState.Unknown();
                    }
                    return;
                }

                foreach (var successor in block.Successors)
                {
                    var predecessorStates = successor.Predecessors
                        .Where(_outGoingState.ContainsKey)
                        .Select(predecessor => _outGoingState[predecessor])
                        .ToList();
                    if (ReferenceEquals(successor, initialBlock))
                        predecessorStates.Add(new StackState()); // method entry is also an incoming path
                    if (predecessorStates.Count == 0)
                        continue;

                    var incoming = MergeStackStates(predecessorStates);
                    if (!_inComingState.TryGetValue(successor, out var previousInput)
                        || !StackStatesEqual(previousInput, incoming))
                    {
                        _inComingState[successor] = incoming;
                        Enqueue(successor);
                    }
                }
            }
        }

        void Enqueue(Block block)
        {
            if (queued.Add(block))
                pending.Enqueue(block);
        }
    }

    private static StackState MergeStackStates(IReadOnlyList<StackState> states)
    {
        if (states.Count == 0 || states.Any(state => state.IsUnknown))
            return StackState.Unknown();

        var height = states[0].Size;
        return states.All(state => state.Size == height)
            ? new StackState { Size = height }
            : StackState.Unknown();
    }

    private static bool StackStatesEqual(StackState left, StackState right) =>
        left.IsUnknown == right.IsUnknown && (left.IsUnknown || left.Size == right.Size);

    private static void ReplaceStackWithRegisters(MethodAnalysisContext method)
    {
        var instructions = method.ControlFlowGraph!.Instructions;

        // Replace stack offset operands
        foreach (var instruction in instructions)
        {
            for (var i = 0; i < instruction.Operands.Count; i++)
            {
                var operand = instruction.Operands[i];

                if (operand is StackOffset offset)
                    instruction.SetOperand(i, new Register(null, NameForSlot(offset)));

                if (operand is AddressOf { Target: StackOffset addressed })
                    instruction.SetOperand(i, new AddressOf(new Register(null, NameForSlot(addressed))));
            }
        }

        // Replace params
        for (var i = 0; i < method.ParameterOperands.Count; i++)
        {
            var parameter = method.ParameterOperands[i];

            if (parameter is StackOffset offset)
                method.ParameterOperands[i] = new Register(null, NameForSlot(offset));
        }
    }

    private static string NameForSlot(StackOffset offset) => offset.Offset < 0 ? $"stack_-{-offset.Offset:X}" : $"stack_{offset.Offset:X}";
}
