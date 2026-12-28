using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Utils;

// Android armeabi-v7a uses base AAPCS for calls even when the body uses VFP.
internal sealed class ArmV7CallingConventionResolver : BaseCallingConventionResolver
{
    private static readonly string[] CoreRegisters = ["r0", "r1", "r2", "r3"];
    private sealed record AggregateCallArgument(
        TypeAnalysisContext Type,
        FieldAnalysisContext[] Fields,
        IOperand[] Lanes) : IOperand;
    private sealed record PairCallArgument(
        TypeAnalysisContext Type,
        IOperand Low,
        IOperand High) : IOperand;
    private sealed record RawAggregateCallArgument(
        TypeAnalysisContext Type,
        IOperand[] Lanes) : IOperand;

    public override Register ReturnRegister(MethodAnalysisContext ctx) => new(null, "r0");
    public override Register? HiddenReturnBufferRegister(MethodAnalysisContext ctx)
        => ReturnsViaHiddenBuffer(ctx) ? ReturnRegister(ctx) : null;

    internal IOperand ReturnValueOperand(MethodAnalysisContext ctx)
    {
        if (ctx.IsVoid)
            return new Immediate(0);

        if (IsPairType(ctx.ReturnType))
        {
            ctx.AddWarning(
                $"ARMv7 {ctx.ReturnType.FullName} return uses a register pair and is not reconstructed; a default return value is emitted.");
            return new UnrecoveredCallArgument(ctx.ReturnType);
        }

        return ReturnValueSourceRegister(ctx);
    }

    public override bool ReturnsViaHiddenBuffer(MethodAnalysisContext ctx) =>
        !ctx.IsVoid && ctx.ReturnType is { IsValueType: true, IsEnumType: false } type
        && !IsFloatingPoint(type) && type.FullName is not ("System.Int64" or "System.UInt64")
        && ArgumentSizeBytes(type) > 4;

    protected override (string[] Integer, string[] Float) RawRegisters(ApplicationAnalysisContext app) => (CoreRegisters, []);
    public override IOperand[] ResolveForManaged(MethodAnalysisContext ctx) => ResolveForManagedEntry(ctx);

    internal IOperand[] ResolveForManagedEntry(
        MethodAnalysisContext ctx,
        Action<Register, TypeAnalysisContext, FieldAnalysisContext[], IOperand[]>? bindAggregateLanes = null,
        Action<Register, TypeAnalysisContext, IOperand, IOperand>? bindPairLanes = null,
        Action<Register, TypeAnalysisContext, IOperand[]>? bindRawAggregateLanes = null)
        => ResolveParameters(ctx, incoming: true,
            (type, fields, lanes, index) =>
            {
                var argument = new Register(null, $"{Arm64CallingConventionResolver.AggregateParameterPrefix}{index}");
                bindAggregateLanes?.Invoke(argument, type, fields, lanes);
                return argument;
            },
            (type, low, high, index) =>
            {
                var argument = new Register(null, $"ARG_ARMV7_PAIR_{index}");
                bindPairLanes?.Invoke(argument, type, low, high);
                return argument;
            },
            bindRawAggregate: (type, lanes, index) =>
            {
                var argument = new Register(null, $"ARG_ARMV7_RAW_AGGREGATE_{index}");
                bindRawAggregateLanes?.Invoke(argument, type, lanes);
                return argument;
            });

    // The caller-aware path is used both before StackAnalyzer (known direct calls)
    // and after SSA (calls resolved through MethodInfo or virtual dispatch).
    public override void RemapRawArguments(Instruction call, MethodAnalysisContext resolved, MethodAnalysisContext caller)
    {
        if (!HasRawArgumentLayout(call, resolved.AppContext))
        {
            base.RemapRawArguments(call, resolved, caller);
            return;
        }

        var argBase = call.OpCode == OpCode.CallVoid ? 1 : 2;
        var beforeStackAnalysis = true;
        for (var i = 0; i < CoreRegisters.Length; i++)
            if (call.Operands[argBase + i] is not Register)
                beforeStackAnalysis = false;

        var raw = call.Operands.ToArray();
        var packs = new List<Instruction>();
        var arguments = ResolveParameters(resolved, incoming: false,
            (type, fields, lanes, index) => new AggregateCallArgument(type, fields, lanes),
            bindRawAggregate: (type, lanes, index) => new RawAggregateCallArgument(type, lanes));

        var managedArgumentCount = (resolved.IsStatic ? 0 : 1) + resolved.Parameters.Count;
        if (arguments.Length != managedArgumentCount + 1)
            return; // ResolveParameters' final entry is the hidden MethodInfo*.

        var managedTypes = new List<TypeAnalysisContext?>(managedArgumentCount);
        if (!resolved.IsStatic)
            managedTypes.Add(resolved.DeclaringType);
        managedTypes.AddRange(resolved.Parameters.Select(parameter => (TypeAnalysisContext?)parameter.ParameterType));

        var operands = raw.Take(argBase).ToList();
        for (var i = 0; i < managedArgumentCount; i++)
        {
            var expectedType = managedTypes[i];
            switch (arguments[i])
            {
                case AggregateCallArgument aggregate:
                {
                    var mappedLanes = new IOperand[aggregate.Lanes.Length];
                    var resolvedAllLanes = true;
                    for (var lane = 0; lane < mappedLanes.Length; lane++)
                    {
                        if (!MapAggregateLane(aggregate.Lanes[lane], aggregate.Fields[lane].FieldType, out mappedLanes[lane]!))
                        {
                            resolvedAllLanes = false;
                            break;
                        }

                        if (mappedLanes[lane] is LocalVariable local)
                            local.Type ??= aggregate.Fields[lane].FieldType;
                    }

                    if (!resolvedAllLanes)
                    {
                        operands.Add(new UnrecoveredCallArgument(aggregate.Type));
                        break;
                    }

                    var resultName = $"TEMP_ARMV7_AGGREGATE_{call.Index}_{i}";
                    IOperand result;
                    if (beforeStackAnalysis)
                    {
                        result = new Register(null, resultName);
                    }
                    else
                    {
                        var local = new LocalVariable($"callAggregate_{call.Index}_{i}",
                            new Register(null, resultName), aggregate.Type);
                        caller.Locals.Add(local);
                        result = local;
                    }

                    var pack = new Instruction(-1, OpCode.PackFloatAggregate, result, aggregate.Type);
                    pack.AddOperands(mappedLanes);
                    packs.Add(pack);
                    operands.Add(result);
                    break;
                }
                case RawAggregateCallArgument aggregate:
                {
                    var mappedLanes = new IOperand[aggregate.Lanes.Length];
                    var resolvedAllLanes = true;
                    for (var lane = 0; lane < mappedLanes.Length; lane++)
                    {
                        if (!MapAggregateLane(
                            aggregate.Lanes[lane], caller.AppContext.SystemTypes.SystemInt32Type,
                            out mappedLanes[lane]!))
                        {
                            resolvedAllLanes = false;
                            break;
                        }

                        if (mappedLanes[lane] is LocalVariable local)
                            local.Type ??= caller.AppContext.SystemTypes.SystemInt32Type;
                    }

                    if (!resolvedAllLanes)
                    {
                        operands.Add(new UnrecoveredCallArgument(aggregate.Type));
                        break;
                    }

                    var resultName = $"TEMP_ARMV7_RAW_AGGREGATE_{call.Index}_{i}";
                    IOperand result;
                    if (beforeStackAnalysis)
                    {
                        result = new Register(null, resultName);
                    }
                    else
                    {
                        var local = new LocalVariable($"callRawAggregate_{call.Index}_{i}",
                            new Register(null, resultName), aggregate.Type);
                        caller.Locals.Add(local);
                        result = local;
                    }

                    var pack = new Instruction(-1, OpCode.PackRawAggregate, result, aggregate.Type);
                    pack.AddOperands(mappedLanes);
                    packs.Add(pack);
                    operands.Add(result);
                    break;
                }
                case PairCallArgument pair:
                {
                    if (!MapPairLane(pair.Low, pair.Type, out var low)
                        || !MapPairLane(pair.High, pair.Type, out var high))
                    {
                        caller.AddWarning(
                            $"ARMv7 64-bit call argument {i} ({pair.Type.FullName}) could not be reconstructed from both AAPCS lanes.");
                        operands.Add(new UnrecoveredCallArgument(pair.Type));
                        break;
                    }

                    var resultName = $"TEMP_ARMV7_PAIR_{call.Index}_{i}";
                    IOperand result;
                    if (beforeStackAnalysis)
                    {
                        result = new Register(null, resultName);
                    }
                    else
                    {
                        var local = new LocalVariable($"callPair_{call.Index}_{i}",
                            new Register(null, resultName), pair.Type);
                        caller.Locals.Add(local);
                        result = local;
                    }

                    packs.Add(new Instruction(-1, OpCode.PackInt64, result, pair.Type, low, high));
                    operands.Add(result);
                    break;
                }
                case UnrecoveredCallArgument missingArgument:
                    caller.AddWarning(
                        $"ARMv7 call argument {i} ({missingArgument.ExpectedType.FullName}) could not be reconstructed from the native AAPCS register/stack layout.");
                    operands.Add(missingArgument);
                    break;
                case Register register:
                {
                    // A value-type receiver is passed by address; ordinary parameters
                    // must be a scalar or a supported float aggregate.
                    var isValueTypeReceiver = !resolved.IsStatic && i == 0;
                    if (!isValueTypeReceiver && !IsSingleWordArgument(expectedType))
                    {
                        operands.Add(new UnrecoveredCallArgument(expectedType!));
                        break;
                    }

                    var registerIndex = Array.IndexOf(CoreRegisters, register.Name);
                    if (registerIndex < 0)
                        return;
                    operands.Add(raw[argBase + registerIndex]);
                    break;
                }
                case StackOffset stackOffset:
                {
                    if (!IsSingleWordArgument(expectedType))
                    {
                        operands.Add(new UnrecoveredCallArgument(expectedType!));
                        break;
                    }

                    if (beforeStackAnalysis)
                    {
                        operands.Add(stackOffset);
                        break;
                    }

                    if (call.CapturedStackArgumentOperandIndices.TryGetValue(stackOffset.Offset, out var operandIndex)
                        && operandIndex >= 0 && operandIndex < raw.Length
                        && IsDefinitelyInitialized(raw[operandIndex], caller, []))
                    {
                        operands.Add(raw[operandIndex]);
                    }
                    else
                    {
                        operands.Add(new UnrecoveredCallArgument(expectedType!));
                    }
                    break;
                }
                default:
                    return;
            }
        }

        // MethodInfo* is a native IL2CPP ABI argument, not a managed C# method parameter.
        // It is deliberately consumed by the native method body context and omitted from emitted CIL calls.
        call.SetOperands(operands);
        if (packs.Count != 0)
        {
            var block = caller.ControlFlowGraph?.Blocks.FirstOrDefault(candidate => candidate.Instructions.Contains(call));
            if (block == null)
                throw new InvalidOperationException("Resolved ARMv7 call is not attached to a caller basic block.");
            block.Instructions.InsertRange(block.Instructions.IndexOf(call), packs);
        }

        bool MapPairLane(IOperand location, TypeAnalysisContext pairType, out IOperand mapped)
        {
            if (location is Register register)
            {
                var registerIndex = Array.IndexOf(CoreRegisters, register.Name);
                if (registerIndex >= 0)
                {
                    mapped = raw[argBase + registerIndex];
                    return true;
                }
            }
            else if (location is StackOffset stackOffset)
            {
                if (beforeStackAnalysis)
                {
                    mapped = stackOffset;
                    return true;
                }

                if (call.CapturedStackArgumentOperandIndices.TryGetValue(stackOffset.Offset, out var operandIndex)
                    && operandIndex >= 0 && operandIndex < raw.Length
                    && IsDefinitelyInitialized(raw[operandIndex], caller, []))
                {
                    mapped = raw[operandIndex];
                    return true;
                }
            }

            mapped = new UnrecoveredCallArgument(pairType);
            return false;
        }

        bool MapAggregateLane(IOperand location, TypeAnalysisContext laneType, out IOperand mapped)
        {
            if (location is Register register)
            {
                var registerIndex = Array.IndexOf(CoreRegisters, register.Name);
                if (registerIndex >= 0)
                {
                    mapped = raw[argBase + registerIndex];
                    return true;
                }

                mapped = null!;
                return false;
            }

            if (location is StackOffset stackOffset)
            {
                if (beforeStackAnalysis)
                {
                    mapped = stackOffset;
                    return true;
                }

                if (call.CapturedStackArgumentOperandIndices.TryGetValue(stackOffset.Offset, out var operandIndex)
                    && operandIndex >= 0 && operandIndex < raw.Length
                    && IsDefinitelyInitialized(raw[operandIndex], caller, []))
                {
                    mapped = raw[operandIndex];
                    return true;
                }
            }

            mapped = new UnrecoveredCallArgument(laneType);
            return false;
        }

    }

    internal bool TryGetMethodInfoOperandIndex(
        MethodAnalysisContext targetMethod,
        MethodAnalysisContext caller,
        Instruction call,
        int firstArgumentOperandIndex,
        out int operandIndex)
    {
        var logicalArguments = ResolveParameters(
            targetMethod, incoming: false, bindAggregate: null, recordWarnings: false);
        if (logicalArguments.Length == 0)
        {
            operandIndex = -1;
            return false;
        }

        // ResolveParameters advances the exact AAPCS32 core-register and stack state for
        // each managed argument (including aligned 64-bit pairs and C.5-split composites).
        // Its final logical argument is the native MethodInfo* slot.
        switch (logicalArguments[^1])
        {
            case Register register:
            {
                var coreIndex = Array.IndexOf(CoreRegisters, register.Name);
                var mappedIndex = firstArgumentOperandIndex + coreIndex;
                if (coreIndex >= 0 && mappedIndex >= 0 && mappedIndex < call.Operands.Count)
                {
                    operandIndex = mappedIndex;
                    return true;
                }
                break;
            }
            case StackOffset stackOffset:
                if (call.CapturedStackArgumentOperandIndices.TryGetValue(stackOffset.Offset, out var capturedIndex)
                    && capturedIndex >= 0 && capturedIndex < call.Operands.Count)
                {
                    operandIndex = capturedIndex;
                    return true;
                }
                break;
        }

        operandIndex = -1;
        return false;
    }

    private static IOperand[] ResolveParameters(
        MethodAnalysisContext ctx,
        bool incoming,
        Func<TypeAnalysisContext, FieldAnalysisContext[], IOperand[], int, IOperand>? bindAggregate,
        Func<TypeAnalysisContext, IOperand, IOperand, int, IOperand>? bindPair = null,
        bool recordWarnings = true,
        Func<TypeAnalysisContext, IOperand[], int, IOperand>? bindRawAggregate = null)
    {
        var result = new List<IOperand>();
        var nextCoreSlot = ctx.AppContext.InstructionSet.CallingConventionResolver?.HiddenReturnBufferRegister(ctx) != null ? 1 : 0;
        var stackOffset = 0;
        var aggregateIndex = 0;
        var pairIndex = 0;
        var abiLayoutUnknown = false;

        if (!ctx.IsStatic)
            Append(null); // 'this' is always a single pointer-sized slot.

        foreach (var parameter in ctx.Parameters)
            Append(parameter.ParameterType);

        Append(null); // MethodInfo*

        return result.ToArray();

        void Append(TypeAnalysisContext? type)
        {
            if (abiLayoutUnknown)
            {
                result.Add(new UnrecoveredCallArgument(type ?? ctx.AppContext.SystemTypes.SystemIntPtrType));
                return;
            }

            if (type != null && GetFloatAggregateFields(type) is { } fields)
            {
                var lanes = new IOperand[fields.Length];
                if (nextCoreSlot <= CoreRegisters.Length - fields.Length)
                {
                    for (var lane = 0; lane < fields.Length; lane++)
                        lanes[lane] = new Register(null, CoreRegisters[nextCoreSlot++]);
                }
                else if (nextCoreSlot < CoreRegisters.Length && stackOffset == 0)
                {
                    // AAPCS32 C.5 permits one composite argument to be split between
                    // the remaining core registers and the initial stack argument area.
                    // Once any argument has been placed on the stack (NSAA != SP), later
                    // composites are allocated wholly to the stack instead.
                    var registerLanes = CoreRegisters.Length - nextCoreSlot;
                    for (var lane = 0; lane < registerLanes; lane++)
                        lanes[lane] = new Register(null, CoreRegisters[nextCoreSlot++]);

                    var stackLanes = fields.Length - registerLanes;
                    for (var lane = 0; lane < stackLanes; lane++)
                        lanes[registerLanes + lane] = incoming
                            ? new Register(null, StackSlotName(stackOffset + lane * 4))
                            : new StackOffset(stackOffset + lane * 4);
                    stackOffset += stackLanes * 4;
                }
                else
                {
                    // The core bank is exhausted or the stack argument area has already
                    // started. Allocate this complete composite at its natural alignment.
                    nextCoreSlot = CoreRegisters.Length;
                    stackOffset = Align(stackOffset, 4);
                    for (var lane = 0; lane < fields.Length; lane++)
                        lanes[lane] = incoming
                            ? new Register(null, StackSlotName(stackOffset + lane * 4))
                            : new StackOffset(stackOffset + lane * 4);
                    stackOffset += fields.Length * 4;
                }

                var aggregate = bindAggregate?.Invoke(type, fields, lanes, aggregateIndex)
                    ?? new Register(null, $"{Arm64CallingConventionResolver.AggregateParameterPrefix}{aggregateIndex}");
                result.Add(aggregate);
                aggregateIndex++;
                return;
            }

            var bytes = ArgumentSizeBytes(type);
            var paired = IsPairType(type);
            if (type is { IsValueType: true, IsEnumType: false }
                && bytes > 4 && !paired
                && GetRawAggregateWordCount(type, ctx.AppContext.Binary.PointerSizeBytes) is var rawAggregateWords
                && rawAggregateWords > 0)
            {
                var lanes = new IOperand[rawAggregateWords];
                var alignment = ArgumentAlignmentBytes(type);
                if (alignment >= 8)
                    nextCoreSlot = Align(nextCoreSlot, 2);

                var availableCoreSlots = CoreRegisters.Length - nextCoreSlot;
                if (rawAggregateWords <= availableCoreSlots)
                {
                    for (var lane = 0; lane < rawAggregateWords; lane++)
                        lanes[lane] = new Register(null, CoreRegisters[nextCoreSlot++]);
                }
                else if (nextCoreSlot < CoreRegisters.Length && stackOffset == 0)
                {
                    var registerLanes = availableCoreSlots;
                    for (var lane = 0; lane < registerLanes; lane++)
                        lanes[lane] = new Register(null, CoreRegisters[nextCoreSlot++]);

                    for (var lane = registerLanes; lane < rawAggregateWords; lane++)
                        lanes[lane] = incoming
                            ? new Register(null, StackSlotName(stackOffset + (lane - registerLanes) * 4))
                            : new StackOffset(stackOffset + (lane - registerLanes) * 4);

                    stackOffset += (rawAggregateWords - registerLanes) * 4;
                }
                else
                {
                    nextCoreSlot = CoreRegisters.Length;
                    stackOffset = Align(stackOffset, Math.Max(4, alignment));
                    for (var lane = 0; lane < rawAggregateWords; lane++)
                        lanes[lane] = incoming
                            ? new Register(null, StackSlotName(stackOffset + lane * 4))
                            : new StackOffset(stackOffset + lane * 4);
                    stackOffset += rawAggregateWords * 4;
                }

                result.Add(bindRawAggregate?.Invoke(type, lanes, aggregateIndex)
                    ?? new UnrecoveredCallArgument(type));
                aggregateIndex++;
                return;
            }

            if (type is { IsValueType: true, IsEnumType: false }
                && bytes > 4 && !paired)
            {
                if (recordWarnings)
                    ctx.AddWarning(
                        $"ARMv7 aggregate parameter {type.FullName} is not a supported field reconstruction; its value is left unresolved while its AAPCS32 argument slots are still consumed.");
                result.Add(new UnrecoveredCallArgument(type));

                if (bytes <= 0)
                {
                    // Unknown size means the next core/stack argument location cannot be
                    // proved. Stop resolving later ABI positions rather than guessing.
                    abiLayoutUnknown = true;
                    nextCoreSlot = CoreRegisters.Length;
                    return;
                }

                var aggregateSlots = Math.Max(1, (bytes + 3) / 4);
                var alignment = ArgumentAlignmentBytes(type);
                if (alignment >= 8)
                    nextCoreSlot = Align(nextCoreSlot, 2);

                var availableCoreSlots = CoreRegisters.Length - nextCoreSlot;
                if (aggregateSlots <= availableCoreSlots)
                {
                    nextCoreSlot += aggregateSlots;
                }
                else if (nextCoreSlot < CoreRegisters.Length && stackOffset == 0)
                {
                    // AAPCS32 C.5: one composite can straddle the remaining core
                    // registers and the initial stack area. Its tail starts at SP.
                    stackOffset += (aggregateSlots - availableCoreSlots) * 4;
                    nextCoreSlot = CoreRegisters.Length;
                }
                else
                {
                    nextCoreSlot = CoreRegisters.Length;
                    stackOffset = Align(stackOffset, Math.Max(4, alignment));
                    stackOffset += aggregateSlots * 4;
                }
                return;
            }
            var slots = Math.Max(1, (bytes + 3) / 4);
            if (paired)
            {
                nextCoreSlot = Align(nextCoreSlot, 2);
                IOperand low;
                IOperand high;
                if (nextCoreSlot <= CoreRegisters.Length - 2)
                {
                    low = new Register(null, CoreRegisters[nextCoreSlot]);
                    high = new Register(null, CoreRegisters[nextCoreSlot + 1]);
                    nextCoreSlot += 2;
                }
                else
                {
                    nextCoreSlot = CoreRegisters.Length;
                    stackOffset = Align(stackOffset, 8);
                    low = incoming
                        ? new Register(null, StackSlotName(stackOffset))
                        : new StackOffset(stackOffset);
                    high = incoming
                        ? new Register(null, StackSlotName(stackOffset + 4))
                        : new StackOffset(stackOffset + 4);
                    stackOffset += 8;
                }

                var pair = bindPair?.Invoke(type!, low, high, pairIndex)
                    ?? (incoming
                        ? new Register(null, $"ARG_ARMV7_PAIR_{pairIndex}")
                        : new PairCallArgument(type!, low, high));
                result.Add(pair);
                pairIndex++;
                return;
            }

            if (nextCoreSlot < CoreRegisters.Length)
            {
                result.Add(new Register(null, CoreRegisters[nextCoreSlot]));
                nextCoreSlot += slots;
                if (nextCoreSlot > CoreRegisters.Length)
                {
                    // AAPCS does not split a doubleword between the last core register
                    // and the stack. Keep the argument unavailable until pair recovery exists.
                    nextCoreSlot = CoreRegisters.Length;
                    if (paired)
                        result[^1] = new UnrecoveredCallArgument(type!);
                }
                return;
            }

            if (paired)
                stackOffset = Align(stackOffset, 8);
            var stack = stackOffset;
            stackOffset += slots * 4;
            result.Add(incoming
                ? new Register(null, StackSlotName(stack))
                : new StackOffset(stack));
        }
    }

    internal static int GetRawAggregateWordCount(TypeAnalysisContext type, int pointerSize)
    {
        if (!type.IsValueType || type.IsEnumType || type.Definition == null
            || type.FullName == "System.Decimal"
            || (type.Attributes & TypeAttributes.LayoutMask) != TypeAttributes.SequentialLayout)
            return 0;

        var size = TypeSizes.UnboxedSize(type, pointerSize);
        if (size <= 4 || size > 256 || size % 4 != 0)
            return 0;

        var fields = type.Fields.Where(field => !field.IsStatic)
            .OrderBy(field => field.Offset).ToArray();
        if (fields.Length == 0)
            return 0;

        var occupiedUntil = 0;
        foreach (var field in fields)
        {
            var fieldSize = RawPrimitiveSize(field.FieldType, pointerSize);
            var offset = field.Offset;
            if (fieldSize <= 0 || offset < occupiedUntil || offset < 0
                || offset + fieldSize > size)
                return 0;

            occupiedUntil = offset + fieldSize;
        }

        return checked((int)(size / 4));
    }

    private static int RawPrimitiveSize(TypeAnalysisContext type, int pointerSize)
        => type.FullName switch
        {
            "System.Boolean" or "System.Byte" or "System.SByte" => 1,
            "System.Char" or "System.Int16" or "System.UInt16" => 2,
            "System.Int32" or "System.UInt32" or "System.Single" => 4,
            "System.Int64" or "System.UInt64" or "System.Double" => 8,
            "System.IntPtr" or "System.UIntPtr" => pointerSize,
            _ => 0
        };

    private static string StackSlotName(int offset) => $"stack_{offset:X}";

    private static int Align(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);

    private static FieldAnalysisContext[]? GetFloatAggregateFields(TypeAnalysisContext type)
    {
        // The metadata fixture may be 32- or 64-bit. Use the metadata's own object-header
        // size to measure the unboxed struct; AAPCS slot width remains fixed at 32 bits below.
        var pointerSize = type.AppContext.Binary.PointerSizeBytes;
        var fields = Arm64CallingConventionResolver.GetFloatAggregateFields(type, pointerSize);
        if (fields == null || fields.Any(field => field.FieldType.FullName != "System.Single"))
            return null;
        return fields;
    }

    private static bool IsPairType(TypeAnalysisContext? type) =>
        type?.FullName is "System.Double" or "System.Int64" or "System.UInt64";

    private static int ArgumentAlignmentBytes(TypeAnalysisContext? type)
        => ArgumentAlignmentBytes(type, new HashSet<TypeAnalysisContext>());

    private static int ArgumentAlignmentBytes(
        TypeAnalysisContext? type,
        HashSet<TypeAnalysisContext> visiting)
    {
        if (type == null || !type.IsValueType)
            return 4;

        var primitiveAlignment = type.FullName switch
        {
            "System.Boolean" or "System.Byte" or "System.SByte" => 1,
            "System.Char" or "System.Int16" or "System.UInt16" => 2,
            "System.Int32" or "System.UInt32" or "System.Single" => 4,
            "System.Int64" or "System.UInt64" or "System.Double" => 8,
            "System.IntPtr" or "System.UIntPtr" => 4,
            _ => 0
        };
        if (primitiveAlignment != 0)
            return primitiveAlignment;

        if (type.IsEnumType)
        {
            var underlying = type.Fields.FirstOrDefault(field => !field.IsStatic)?.FieldType;
            return underlying == null || ReferenceEquals(underlying, type)
                ? 4
                : ArgumentAlignmentBytes(underlying, visiting);
        }

        if (!visiting.Add(type))
            return 4;

        var alignment = 4;
        foreach (var field in type.Fields.Where(field => !field.IsStatic))
            alignment = Math.Max(alignment, ArgumentAlignmentBytes(field.FieldType, visiting));

        visiting.Remove(type);
        // AAPCS32 fundamental/composite object alignment is capped at a doubleword.
        return Math.Min(alignment, 8);
    }

    private static bool IsSingleWordArgument(TypeAnalysisContext? type)
    {
        var size = ArgumentSizeBytes(type);
        return size is > 0 and <= 4;
    }

    // IL2CPP boxed instance sizes include alignment/padding. Do not use them directly
    // for primitive AAPCS slots: System.Int32 and System.Single are always one 32-bit word.
    private static int ArgumentSizeBytes(TypeAnalysisContext? type)
    {
        if (type == null)
            return 4;

        var primitiveSize = type.FullName switch
        {
            "System.Boolean" or "System.Byte" or "System.SByte" => 1,
            "System.Char" or "System.Int16" or "System.UInt16" => 2,
            "System.Int32" or "System.UInt32" or "System.Single"
                or "System.IntPtr" or "System.UIntPtr" => 4,
            "System.Int64" or "System.UInt64" or "System.Double" => 8,
            _ => 0
        };
        if (primitiveSize != 0)
            return primitiveSize;

        if (type.IsEnumType)
        {
            var underlying = type.Fields.FirstOrDefault(field => !field.IsStatic)?.FieldType;
            return underlying == null || ReferenceEquals(underlying, type)
                ? 4
                : ArgumentSizeBytes(underlying);
        }

        if (!type.IsValueType)
            return 4;

        var size = TypeSizes.UnboxedSize(type, type.AppContext.Binary.PointerSizeBytes);
        return size is > 0 and <= int.MaxValue ? (int)size : 0;
    }

    private static bool IsDefinitelyInitialized(IOperand operand, MethodAnalysisContext caller, HashSet<LocalVariable> visiting)
    {
        if (operand is not LocalVariable local)
            return operand is Immediate or FloatLiteral or DoubleLiteral or StringLiteral or TypeAnalysisContext;

        if (caller.ParameterLocals.Contains(local))
            return true;

        if (!visiting.Add(local))
            return false;

        var definition = caller.ControlFlowGraph?.Instructions
            .FirstOrDefault(instruction => instruction.Destination is LocalVariable destination
                && (ReferenceEquals(destination, local)
                    || destination.Register.Number == local.Register.Number
                    && destination.Register.Version == local.Register.Version));
        var initialized = definition != null || local.Register.Version >= 0;
        if (definition?.OpCode == OpCode.Phi)
        {
            for (var i = 1; i < definition.Operands.Count && initialized; i++)
                initialized = IsDefinitelyInitialized(definition.Operands[i], caller, visiting);
        }

        visiting.Remove(local);
        return initialized;
    }
}
