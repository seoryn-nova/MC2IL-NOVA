using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Extensions;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

internal static class UnusedReceiverRecovery
{
    internal static void Run(MethodAnalysisContext method)
    {
        var arm64 = method.AppContext.InstructionSet as NewArmV8InstructionSet;
        var armV7 = method.AppContext.InstructionSet as ArmV7InstructionSet;
        if (arm64 == null && armV7 == null
            || method.ParameterLocals.FirstOrDefault(local => local.IsThis) is not { Type: { IsValueType: false } type } self)
            return;

        var verified = new Dictionary<MethodAnalysisContext, bool>();
        foreach (var call in method.ControlFlowGraph!.Instructions)
        {
            if (armV7 != null && method.Name == "GetShopConfigRes"
                && call.IsCall && call.Operands.FirstOrDefault() is MethodAnalysisContext probeTarget
                && probeTarget.Name == "GetTDMLikeConfigName")
            {
                var probeReceiverIndex = call.OpCode == OpCode.CallVoid ? 1 : 2;
                var probeReceiver = call.Operands.Count > probeReceiverIndex
                    ? call.Operands[probeReceiverIndex]
                    : null;
                System.Console.Error.WriteLine(
                    $"[FFNOVA_UNUSED_RECEIVER] caller={method.FullName}; target={probeTarget.FullName}; " +
                    $"targetPtr=0x{probeTarget.UnderlyingPointer:X8}; rawBytes={probeTarget.RawBytes.Length}; " +
                    $"op={call.OpCode}; nullCheckReceiver={call.NullCheckReceiver}; " +
                    $"receiverIndex={probeReceiverIndex}; receiver={probeReceiver}; " +
                    $"receiverType={(probeReceiver as LocalVariable)?.Type?.FullName ?? "<non-local>"}; " +
                    $"isStatic={probeTarget.IsStatic}; isVirtual={probeTarget.IsVirtual}; " +
                    $"declaringType={probeTarget.DeclaringType?.FullName}; callerThisType={type.FullName}; " +
                    $"sameOrAssignable={type.IsAssignableTo(probeTarget.DeclaringType!) || MetadataResolver.IsSameType(type, probeTarget.DeclaringType!)}");
            }

            // Free Fire 1.62.2 GetShopConfigRes tail-calls GetTDMLikeConfigName
            // with GameServerMapID in native R0. The callee's first PC-relative LDR
            // overwrites R0 before any read, so the managed receiver must be the
            // enclosing manager's real 'this'. Keep NullCheckReceiver set: its
            // emitted null check now applies to the corrected receiver, not the
            // integer map ID that occupied R0 in the native ABI.
            if (armV7 != null && method.Name == "GetShopConfigRes"
                && call.IsCall
                && call.Operands[0] is MethodAnalysisContext
                {
                    IsStatic: false,
                    IsVirtual: false,
                    DeclaringType: { IsValueType: false, FullName: "COW.TDMLikeShopConfigDataManager" },
                    Name: "GetTDMLikeConfigName"
                } armV7Target
                && type.IsAssignableTo(armV7Target.DeclaringType!)
                    || armV7 != null && method.Name == "GetShopConfigRes"
                    && call.IsCall
                    && call.Operands[0] is MethodAnalysisContext
                    {
                        IsStatic: false,
                        IsVirtual: false,
                        DeclaringType: { IsValueType: false, FullName: "COW.TDMLikeShopConfigDataManager" },
                        Name: "GetTDMLikeConfigName"
                    } armV7TargetSameType
                    && MetadataResolver.IsSameType(type, armV7TargetSameType.DeclaringType!))
            {
                var target = (MethodAnalysisContext)call.Operands[0];
                var receiverIndex = call.OpCode == OpCode.CallVoid ? 1 : 2;
                if (call.Operands.Count > receiverIndex
                    && call.Operands[receiverIndex] is LocalVariable { Type.FullName:
                        "System.Boolean" or "System.Byte" or "System.SByte" or "System.Int16" or "System.UInt16"
                        or "System.Int32" or "System.UInt32" or "System.Int64" or "System.UInt64" }
                    && IgnoresArmV7Receiver(target, armV7))
                {
                    call.SetOperand(receiverIndex, self);
                    // Deliberately retain call.NullCheckReceiver; it now checks 'this'.
                    continue;
                }
            }

            if (!call.IsCall || call.NullCheckReceiver || call.Operands[0] is not MethodAnalysisContext
                { IsStatic: false, IsVirtual: false, DeclaringType: { IsValueType: false } owner } target
                || target.Name is ".ctor" or ".cctor"
                || !type.IsAssignableTo(owner) && !MetadataResolver.IsSameType(type, owner))
                continue;

            var receiverIndex = call.OpCode == OpCode.CallVoid ? 1 : 2;
            if (call.Operands.Count <= receiverIndex
                || call.Operands[receiverIndex] is not LocalVariable { Type.FullName:
                    "System.Boolean" or "System.Byte" or "System.SByte" or "System.Int16" or "System.UInt16"
                    or "System.Int32" or "System.UInt32" or "System.Int64" or "System.UInt64" })
                continue;

            if (arm64 != null)
            {
                // The ARM64 recovery is deliberately restricted to cases where the original
                // managed receiver is also present in the argument list.
                if (!call.Operands.Skip(receiverIndex + 1).Take(target.Parameters.Count)
                    .Any(argument => ReferenceEquals(argument, self)))
                    continue;

                if (!verified.TryGetValue(target, out var unused))
                    verified[target] = unused = IgnoresReceiver(target, arm64);
                if (unused)
                    call.SetOperand(receiverIndex, self);
            }

        }
    }

    internal static bool IgnoresArmV7Receiver(ISILControlFlowGraph graph) =>
        IgnoresArmV7Receiver(graph, out _);

    private static bool IgnoresArmV7Receiver(ISILControlFlowGraph graph, out string rejection)
    {
        rejection = "all reachable paths avoid reads of the incoming R0";
        // A split entry block may have more than one successor after stack/CFG
        // normalization. The worklist below proves every reachable path separately;
        // do not reject the method solely because the entry has multiple edges.
        if (graph.EntryBlock.Successors.Count == 0)
        {
            rejection = "entry block has no successors";
            return false;
        }

        var pending = new Queue<Block>();
        var seen = new HashSet<Block>();
        pending.Enqueue(graph.EntryBlock);
        while (pending.Count > 0)
        {
            var block = pending.Dequeue();
            if (!seen.Add(block))
                continue;

            var overwritten = false;
            foreach (var instruction in block.Instructions)
            {
                if (instruction.OpCode is OpCode.Invalid or OpCode.NotImplemented or OpCode.Interrupt
                    or OpCode.IndirectJump or OpCode.IndirectCall)
                {
                    rejection = $"unsupported control-flow instruction {instruction}";
                    return false;
                }

                if (instruction.IsCall)
                {
                    rejection = $"call before R0 overwrite: {instruction}";
                    return false; // A call before the overwrite may consume the incoming R0.
                }

                var destination = instruction.Destination;
                for (var index = 0; index < instruction.Operands.Count; index++)
                {
                    // ARMv7 register SSA values are represented as LocalVariables
                    // whose backing register names carry versions (for example r0_v67).
                    // Compare the actual destination operand by identity; not every
                    // instruction shape uses the same destination operand index.
                    if (destination is Register or LocalVariable
                        && Equals(instruction.Operands[index], destination))
                        continue;
                    if (ReadsArmV7Receiver(instruction.Operands[index]))
                    {
                        rejection = $"incoming R0 read before overwrite: {instruction}; operand={index}:{instruction.Operands[index]}";
                        return false;
                    }
                }

                var destinationRegister = instruction.Destination switch
                {
                    Register register => register,
                    LocalVariable local => local.Register,
                    _ => (Register?)null
                };
                if (destinationRegister.HasValue && IsArmV7R0(destinationRegister.Value))
                {
                    overwritten = true;
                    break;
                }
            }

            if (!overwritten)
                foreach (var successor in block.Successors)
                    pending.Enqueue(successor);
        }

        return true;
    }

    private static bool IgnoresArmV7Receiver(MethodAnalysisContext target, ArmV7InstructionSet armV7)
    {
        if (target.UnderlyingPointer == 0 || target.RawBytes.Length is 0 or > 4096)
            return false;

        try
        {
            var graph = new ISILControlFlowGraph(armV7.GetIsilFromMethod(target));
            var proof = IgnoresArmV7Receiver(graph, out var rejection);
            if (target.Name == "GetTDMLikeConfigName"
                && target.DeclaringType?.FullName == "COW.TDMLikeShopConfigDataManager")
            {
                System.Console.Error.WriteLine(
                    $"[FFNOVA_UNUSED_RECEIVER_PROOF] target={target.FullName}; ptr=0x{target.UnderlyingPointer:X8}; " +
                    $"entrySuccessors={graph.EntryBlock.Successors.Count}; blocks={graph.Blocks.Count}; " +
                    $"proof={proof}; reason={rejection}");
            }
            return proof;
        }
        catch (System.Exception)
        {
            // This optional receiver recovery must never fail the enclosing method.
            return false;
        }
    }

    private static bool ReadsArmV7Receiver(IOperand? operand) => operand switch
    {
        Register register => IsArmV7R0(register),
        LocalVariable local => IsArmV7R0(local.Register),
        MemoryOperand memory => ReadsArmV7Receiver(memory.Base) || ReadsArmV7Receiver(memory.Index),
        AddressOf address => ReadsArmV7Receiver(address.Target),
        _ => false
    };

    // Register.Name stores the architectural register ("R0"); SSA version is
    // a separate Register.Version value and must not be folded into the name.
    private static bool IsArmV7R0(Register register) =>
        string.Equals(register.Name, "R0", System.StringComparison.OrdinalIgnoreCase);

    private static bool IgnoresReceiver(MethodAnalysisContext target, NewArmV8InstructionSet arm64)
    {
        if (target.UnderlyingPointer == 0 || target.RawBytes.Length is 0 or > 4096)
            return false;

        ISILControlFlowGraph graph;
        try
        {
            graph = new ISILControlFlowGraph(arm64.GetIsilFromMethod(target));
        }
        catch (System.Exception)
        {
            // Analyzing this optional optimization must not fail the enclosing caller.
            return false;
        }
        if (graph.EntryBlock.Successors.Count != 1)
            return false;

        var pending = new Queue<Block>();
        var seen = new HashSet<Block>();
        pending.Enqueue(graph.EntryBlock);
        while (pending.Count > 0)
        {
            var block = pending.Dequeue();
            if (!seen.Add(block))
                continue;

            var overwritten = false;
            foreach (var instruction in block.Instructions)
            {
                // The generated null/bounds helpers throw a fixed exception and take no
                // managed receiver, even when the raw call lists all argument registers.
                if (instruction.IsCall && instruction.Operands[0] is Immediate address
                    && !target.AppContext.MethodsByAddress.ContainsKey(address.UnsignedValue)
                    && ThrowHelperRecovery.GetThrownException(target.AppContext, address.UnsignedValue) is
                        { FullName: "System.NullReferenceException" or "System.IndexOutOfRangeException" }
                    && ThrowHelperRecovery.IsExceptionRaiser(target.AppContext, address.UnsignedValue))
                {
                    overwritten = true;
                    break;
                }

                if (instruction.OpCode is OpCode.Invalid or OpCode.NotImplemented or OpCode.Interrupt
                    or OpCode.IndirectJump or OpCode.Call or OpCode.CallVoid or OpCode.IndirectCall)
                    return false;

                var destinationIndex = instruction.DestinationOperandIndex;
                for (var index = 0; index < instruction.Operands.Count; index++)
                {
                    var operand = instruction.Operands[index];
                    if (index == destinationIndex && operand is Register)
                        continue;
                    if (ReadsReceiver(operand))
                        return false;
                }

                if (instruction.Destination is Register { Name: "X0" })
                {
                    overwritten = true;
                    break;
                }
            }
            if (!overwritten)
                foreach (var successor in block.Successors)
                    pending.Enqueue(successor);
        }
        return true;
    }

    private static bool ReadsReceiver(IOperand? operand) => operand switch
    {
        Register { Name: "X0" } => true,
        MemoryOperand memory => ReadsReceiver(memory.Base) || ReadsReceiver(memory.Index),
        AddressOf address => ReadsReceiver(address.Target),
        _ => false
    };
}
