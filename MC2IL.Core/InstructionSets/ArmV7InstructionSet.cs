using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Gee.External.Capstone.Arm;
using MC2IL.Core.Api;
using MC2IL.Core.Il2CppApiFunctions;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using LibMC2IL;
using LibMC2IL.Elf;

namespace MC2IL.Core.InstructionSets;

public class ArmV7InstructionSet : MC2ILInstructionSet
{
    private static readonly ArmV7CallingConventionResolver Convention = new();
    public override BaseCallingConventionResolver CallingConventionResolver => Convention;

    private const ulong FreeFire1622SignedDividePltAddress = 0x0057F0A0;
    private const ulong FreeFire1622SignedDivideGotSlot = 0x040E10B4;
    private const uint FreeFire1622SignedDivideTarget = 0x007EECD4;
    private const int FreeFire1622SignedDivideBodyLength = 220;
    private const string FreeFire1622SignedDivideBodySha256 =
        "515A570BC3116E1E10C989E92352A967A515A57143988297F554D5B66CB7574E";
    private static readonly byte[] FreeFire1622SignedDividePltBytes =
        Convert.FromBase64String("O8aP4mLKjOIM8Lzl");

    // The preload iterator uses the ARM EABI signed 64-bit divmod helper.
    // Its 68-byte wrapper is XOR-0x1F encoded in the original text segment;
    // the exact raw bytes, PLT stub, GOT relocation and two call sites are pinned.
    private const ulong FreeFire1622PreloadDivModPltAddress = 0x0057F0DC;
    private const ulong FreeFire1622PreloadDivModGotSlot = 0x040E10C8;
    private const uint FreeFire1622PreloadDivModTarget = 0x007EF3D8;
    private const int FreeFire1622PreloadDivModBodyLength = 68;
    private const string FreeFire1622PreloadDivModBodySha256 =
        "D9EE4A974380BABA972F6CF1653D533CB51FA82CF5F5B0FD4A68FC994DA7D0E1";
    private static readonly byte[] FreeFire1622PreloadDivModPltBytes =
        Convert.FromBase64String("O8aP4mHKjOLk/7zl");

    internal static bool MatchesFreeFire1622SignedDividePltFingerprint(
        ulong callerMethodPointer, ulong callSiteAddress, ulong callAddress,
        float metadataVersion, ReadOnlySpan<byte> pltBytes,
        uint gotTarget, ReadOnlySpan<byte> helperBody)
    {
        // Limit this native helper to the three directly disassembled call sites
        // inside the pinned Free Fire 1.62.2 method; no address-wide aliasing.
        if (callerMethodPointer != 0x01E24964
            || callSiteAddress is not (0x01E24BB0 or 0x01E24D80 or 0x01E24F28)
            || callAddress != FreeFire1622SignedDividePltAddress
            || metadataVersion != 24.1f
            || gotTarget != FreeFire1622SignedDivideTarget
            || pltBytes.Length != FreeFire1622SignedDividePltBytes.Length
            || helperBody.Length != FreeFire1622SignedDivideBodyLength
            || !pltBytes.SequenceEqual(FreeFire1622SignedDividePltBytes))
            return false;

        using var sha256 = SHA256.Create();
        var digest = BitConverter.ToString(sha256.ComputeHash(helperBody.ToArray()))
            .Replace("-", string.Empty);
        return string.Equals(digest, FreeFire1622SignedDivideBodySha256, StringComparison.Ordinal);
    }

    public override BinarySlice GetRawBytesForMethod(
    MethodAnalysisContext context,
    bool isAttributeGenerator)
{
    var traceAck =
        context.DeclaringType?.FullName == "GCommon.UDPReliableTracking"
        && (context.Name == "checkAckBits"
            || context.Name == "addAckBits");

    var pointer = context.UnderlyingPointer;
    var next = context.AppContext.GetAddressOfNextFunctionStart(pointer);

    var binary = context.AppContext.Binary;
    var start = pointer & ~1UL;
    var end = next & ~1UL;

    long rawStart = -1;
    var rawEndText = "not checked";

    var startMapped =
        binary.TryMapVirtualAddressToRaw(start, out rawStart);

    var endMapped = false;

    if (end != 0)
    {
        endMapped =
            binary.TryMapVirtualAddressToRaw(end, out var rawEnd);

        rawEndText = rawEnd.ToString();
    }

    var slice = ArmV7Utils.TryGetMethodBodyBytesFast(
        context.AppContext,
        pointer,
        isAttributeGenerator);

    if (traceAck)
    {
        Console.WriteLine(
            $"ACK_DIAG METHOD={context.Name} " +
            $"PTR=0x{pointer:X} NEXT=0x{next:X} " +
            $"START=0x{start:X} END=0x{end:X} " +
            $"START_MAPPED={startMapped} " +
            $"END_MAPPED={endMapped} " +
            $"RAW_START={rawStart} RAW_END={rawEndText} " +
            $"FAST_LENGTH={slice.Length}");
    }

    if (slice.Length > 0)
    {
        if (traceAck)
        {
            var decoded = ArmV7Utils.Decode(
                context.AppContext,
                pointer,
                slice);

            Console.WriteLine(
                "ACK_DIAG FAST_DISASSEMBLY\n" +
                string.Join("\n", decoded.Select(i =>
                    $"0x{i.Address:X}: {i.Mnemonic} {i.Operand}")));
        }

        return slice;
    }

    var instructions =
        ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(
            context.AppContext,
            pointer,
            managed: false);

    if (traceAck)
    {
        Console.WriteLine(
            $"ACK_DIAG FALLBACK METHOD={context.Name} " +
            $"INSTRUCTION_COUNT={instructions.Count}\n" +
            string.Join("\n", instructions.Select(i =>
                $"0x{i.Address:X}: {i.Mnemonic} {i.Operand}")));
    }

    return new BinarySlice(
        instructions.SelectMany(i => i.Bytes).ToArray());
}

    public override List<Instruction> GetIsilFromMethod(MethodAnalysisContext context)
    {
        var instructions = new Lifter(
            context,
            ArmV7Utils.Decode(context.AppContext, context.UnderlyingPointer, context.RawBytes)).Lift();
        BindIncomingAggregateLanes(context, instructions);
        return instructions;
    }

    public override List<IOperand> GetParameterOperandsFromMethod(MethodAnalysisContext context)
        => Convention.ResolveForManagedEntry(context).ToList();

    private static void BindIncomingAggregateLanes(MethodAnalysisContext context, List<Instruction> instructions)
    {
        List<Instruction>? entry = null;
        var aggregatePacks = new List<Instruction>();
        var parameterWordUnpacks = new List<Instruction>();
        var parameterOperands = Convention.ResolveForManagedEntry(context,
            (argument, type, fields, lanes) =>
            {
                // VFP homogeneous aggregates are still lifted separately until their
                // field-wise parameter extraction is covered.
                var pack = new Instruction(-1, OpCode.PackFloatAggregate, argument, type);
                pack.AddOperands(lanes);
                aggregatePacks.Add(pack);
            },
            (argument, type, low, high) =>
            {
                // A managed CIL method has a typed Int64/UInt64/Double parameter.
                // Populate the native rN/rN+1 lanes from that real argument instead
                // of packing uninitialized synthetic lane locals into a new value.
                parameterWordUnpacks.Add(new Instruction(-1, OpCode.UnpackParameterWord,
                    low, argument, new Immediate(0)) { OperandWidth = 32 });
                parameterWordUnpacks.Add(new Instruction(-1, OpCode.UnpackParameterWord,
                    high, argument, new Immediate(4)) { OperandWidth = 32 });
            },
            bindRawAggregateLanes: (argument, type, lanes) =>
            {
                var expectedWords = ArmV7CallingConventionResolver.GetRawAggregateWordCount(
                    type, context.AppContext.Binary.PointerSizeBytes);
                if (expectedWords <= 0 || lanes.Length != expectedWords)
                {
                    context.AddWarning(
                        $"Cannot map incoming ARMv7 aggregate {type.FullName} to its typed managed parameter: "
                        + $"expected {expectedWords} words, received {lanes.Length}.");
                    return;
                }

                // Populate each architectural register/stack lane from the corresponding
                // word in the original typed CIL parameter. This preserves the method's
                // formal signature and the body-visible native register values.
                for (var lane = 0; lane < lanes.Length; lane++)
                {
                    if (lanes[lane] is not Register destination)
                    {
                        context.AddWarning(
                            $"Incoming ARMv7 aggregate {type.FullName} has non-register lane {lane}: {lanes[lane]}.");
                        return;
                    }

                    parameterWordUnpacks.Add(new Instruction(-1, OpCode.UnpackParameterWord,
                        destination, argument, new Immediate(lane * 4)) { OperandWidth = 32 });
                }
            });

        // ResolveParameters uses stable synthetic Register names (stack_<hex-offset>)
        // for incoming AAPCS arguments that live on the stack. Without an entry transfer,
        // those arguments never become locals: the body only sees an untyped StackOffset
        // load after its prologue has moved SP. Materialize each stack-passed managed
        // argument and the trailing MethodInfo* into a synthetic entry local before the
        // original prologue. This also keeps the correct incoming-SP-relative offset.
        foreach (var operand in parameterOperands)
        {
            if (operand is not Register register
                || !register.Name.StartsWith("stack_", StringComparison.Ordinal))
                continue;

            if (!int.TryParse(register.Name.Substring("stack_".Length),
                System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out var offset))
            {
                context.AddWarning($"Invalid ARMv7 incoming stack argument slot '{register.Name}'.");
                continue;
            }

            entry ??= [];
            entry.Add(new Instruction(entry.Count, OpCode.Move, register, new StackOffset(offset)));
        }

        // Reconstruct HFA values (field-wise extraction is a separate follow-up) and
        // seed split integer/composite argument lanes from their typed CIL parameters.
        foreach (var pack in aggregatePacks.Concat(parameterWordUnpacks))
        {
            entry ??= [];
            pack.Index = entry.Count;
            entry.Add(pack);
        }

        if (entry == null)
            return;

        // Existing branch targets remain attached to the original machine instructions.
        foreach (var instruction in instructions)
            instruction.Index += entry.Count;
        instructions.InsertRange(0, entry);
    }

    public override BaseKeyFunctionAddresses CreateKeyFunctionAddressesInstance() => new ArmV7KeyFunctionAddresses();

    public override (IReadOnlyList<ulong> DataReferences, IReadOnlyList<ulong> CallTargets)
        InspectPotentialThrowHelper(ApplicationAnalysisContext context, ulong address)
        => InspectThrowHelper(context, address, straightLine: false);

    internal static IReadOnlyList<ulong> GetStraightLineCallTargets(ApplicationAnalysisContext context, ulong address)
        => InspectThrowHelper(context, address, straightLine: true).CallTargets;

    private static (IReadOnlyList<ulong> DataReferences, IReadOnlyList<ulong> CallTargets)
        InspectThrowHelper(ApplicationAnalysisContext context, ulong address, bool straightLine)
    {
        var data = new List<ulong>();
        var calls = new List<ulong>();
        var constants = new Dictionary<string, uint>(StringComparer.Ordinal);
        var thumb = (address & 1) != 0;
        foreach (var instruction in ArmV7Utils.GetArmV7MethodBodyAtVirtualAddress(context, address, managed: false, count: 24))
        {
            if (instruction.Id == ArmInstructionId.Invalid)
                break;
            var operands = instruction.Details.Operands;
            // A helper that can bypass a throw cannot be replaced with a terminator.
            if (straightLine && (instruction.Details.ConditionCode is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid)
                || instruction.Id is ArmInstructionId.ARM_INS_CBZ or ArmInstructionId.ARM_INS_CBNZ
                    or ArmInstructionId.ARM_INS_BX or ArmInstructionId.ARM_INS_TBB or ArmInstructionId.ARM_INS_TBH
                || operands.FirstOrDefault() is { Type: ArmOperandType.Register, Register.Name: "pc" }
                || instruction.Mnemonic.StartsWith("ldm", StringComparison.Ordinal)
                    && operands.Any(o => o is { Type: ArmOperandType.Register, Register.Name: "pc" })))
                break;

            if (instruction.Id is ArmInstructionId.ARM_INS_BL or ArmInstructionId.ARM_INS_BLX or ArmInstructionId.ARM_INS_B
                && operands.FirstOrDefault() is { Type: ArmOperandType.Immediate } target)
            {
                var targetThumb = instruction.Id == ArmInstructionId.ARM_INS_BLX ? !thumb : thumb;
                calls.Add((unchecked((uint)target.Immediate) & ~1U) | (targetThumb ? 1UL : 0));
            }
            if (straightLine)
                continue;

            var pc = unchecked((uint)((instruction.Address + (thumb ? 4 : 8)) & (thumb ? ~3L : ~0L)));
            if (operands.Length < 2 || operands[0].Type != ArmOperandType.Register)
                continue;
            var register = operands[0].Register.Name;
            var previous = constants.TryGetValue(register, out var old);
            constants.Remove(register);
            if (instruction.Id == ArmInstructionId.ARM_INS_LDR
                && operands[1] is { Type: ArmOperandType.Memory, Memory: { Base.Name: "pc" } memory })
            {
                var index = memory.Index?.Name;
                if (index is null or "" or "invalid")
                {
                    var literal = unchecked(pc + (uint)memory.Displacement);
                    if (context.Binary.TryMapVirtualAddressToRaw(literal, out var raw) && raw >= 0 && raw <= context.Binary.RawLength - 4)
                        constants[register] = unchecked((uint)context.Binary.ReadPointerAtVirtualAddress(literal));
                }
                else if (index == register && previous && memory.Scale >= 0)
                    data.Add(unchecked(pc + old + (uint)memory.Displacement));
            }
            else if (instruction.Id == ArmInstructionId.ARM_INS_ADD && operands.Length == 3
                && operands[1] is { Type: ArmOperandType.Register, Register.Name: "pc" }
                && operands[2] is { Type: ArmOperandType.Register } offset
                && (offset.Register.Name == register && previous || constants.TryGetValue(offset.Register.Name, out old)))
                data.Add(unchecked(pc + old));
        }
        return (data, calls);
    }

    public override string PrintAssembly(MethodAnalysisContext context) =>
        string.Join("\n", ArmV7Utils.Decode(context.AppContext, context.UnderlyingPointer, context.RawBytes)
            .Select(i => $"0x{i.Address:X} {i.Mnemonic} {i.Operand}"));

    internal sealed class Lifter(MethodAnalysisContext method, List<ArmInstruction> native)
    {
        private readonly List<Instruction> _result = [];
        private readonly Dictionary<long, Instruction> _labels = new();
        private readonly List<(Instruction Branch, long Address)> _branches = [];
        private readonly Dictionary<string, uint> _constants = new(StringComparer.Ordinal);
        private ulong _currentNativeInstructionAddress;
        private readonly bool _thumb = (method.UnderlyingPointer & 1) != 0;
        private static Register Reg(string name) => new(null, name);
        private static readonly Register Zero = Reg("Z"), Negative = Reg("N"), Overflow = Reg("V"), Carry = Reg("C");

        public List<Instruction> Lift()
        {
            var wordJumpTables = method.AppContext?.Binary is { } appBinary
                ? ArmV7WordJumpTable.Find(
                    native, appBinary, _thumb, method.UnderlyingPointer & ~1UL)
                : Array.Empty<ArmV7WordJumpTable>();
            var jumpTablesBySetup = wordJumpTables.ToDictionary(table => unchecked((long)table.SetupAddress));
            var jumpTablesByScale = wordJumpTables.ToDictionary(table => unchecked((long)table.ScaleAddress));
            var jumpTablesByLoad = wordJumpTables.ToDictionary(table => unchecked((long)table.LoadAddress));
            var jumpTablesByDispatch = wordJumpTables.ToDictionary(table => unchecked((long)table.DispatchAddress));
            var jumpTableDataAddresses = new HashSet<long>(wordJumpTables
                .SelectMany(table => table.TableWordAddresses)
                .Select(address => unchecked((long)address)));

            var resetAt = new HashSet<long>();
            foreach (var instruction in native)
                if (instruction.Id is ArmInstructionId.ARM_INS_B or ArmInstructionId.ARM_INS_CBZ or ArmInstructionId.ARM_INS_CBNZ
                    && instruction.Details.Operands.LastOrDefault() is { Type: ArmOperandType.Immediate } target)
                    resetAt.Add(unchecked((uint)target.Immediate) & ~1U);

            // Collapse adjacent instructions guarded by the same ARM condition when the
            // condition flags remain stable. This avoids synthetic PHIs for register values
            // that are only live on the matching predicate path.
            //
            // Walk reachable blocks rather than assuming every skipped byte range is dead.
            // A forward unconditional branch can skip over a loop body whose back-edge is
            // only discovered later (for example Recycle's B -> loop condition -> BLT body).
            // Keep a visited-address set so a back-edge can cause an earlier block to be
            // emitted once without duplicating already-lifted blocks or entering literal pools.
            var guardedUntilIndex = 0;
            var visitedAddresses = new HashSet<long>();
            var instructionIndex = 0;
            while (instructionIndex < native.Count)
            {
                var instruction = native[instructionIndex];

                if (!visitedAddresses.Add(instruction.Address))
                {
                    // Linear fallthrough has reached a block that was emitted earlier.
                    // Preserve this CFG edge explicitly; otherwise a loop body emitted
                    // after its condition/exit block would fall through past the method
                    // instead of returning to the already-emitted condition block.
                    _constants.Clear();
                    Branch(instruction.Address, null);

                    if (!TryResumePendingBranch(ref instructionIndex))
                        break;

                    guardedUntilIndex = 0;
                    continue;
                }

                if (resetAt.Contains(instruction.Address)) _constants.Clear();
                var start = _result.Count;
                var isJumpTableDispatch = false;
                if (jumpTableDataAddresses.Contains(instruction.Address))
                {
                    // These words are the inline read-only offsets consumed by the
                    // validated ADD-PC jump table, not executable ARM instructions.
                    Add(OpCode.Nop);
                }
                else if (jumpTablesBySetup.ContainsKey(instruction.Address)
                    || jumpTablesByLoad.ContainsKey(instruction.Address))
                {
                    // The address calculation and indexed load are replaced by direct
                    // managed control-flow edges emitted at the dispatch instruction.
                    Add(OpCode.Nop);
                }
                else if (jumpTablesByScale.TryGetValue(instruction.Address, out var scaleTable))
                {
                    // Preserve the original switch selector before LSL overwrites rN
                    // with a byte offset into the native word table.
                    Move(Reg(scaleTable.SelectorRegister),
                        new Register(null, scaleTable.IndexRegister));
                }
                else if (jumpTablesByDispatch.TryGetValue(instruction.Address, out var dispatchTable))
                {
                    _constants.Clear();
                    var selector = Reg(dispatchTable.SelectorRegister);
                    var conditionRegister = Reg($"armJumpTableCondition_{dispatchTable.DispatchAddress:X}");
                    for (var caseIndex = 0; caseIndex < dispatchTable.Targets.Length - 1; caseIndex++)
                    {
                        Add(OpCode.CheckEqual, conditionRegister, selector, new Immediate(caseIndex)).OperandWidth = 32;
                        Branch(unchecked((long)dispatchTable.Targets[caseIndex]), conditionRegister);
                    }
                    Branch(unchecked((long)dispatchTable.Targets[^1]), null);
                    _constants.Clear();
                    isJumpTableDispatch = true;
                }
                else if (instruction.Id == ArmInstructionId.Invalid)
                    Unsupported(instruction);
                else
                {
                    var condition = instruction.Details.ConditionCode;
                    var predicated = condition is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid)
                        && instruction.Id != ArmInstructionId.ARM_INS_B;
                    if (predicated && instructionIndex >= guardedUntilIndex)
                    {
                        var groupEnd = GetPredicatedGroupEndExclusive(instructionIndex, resetAt);
                        if (groupEnd >= native.Count)
                        {
                            // There is no decoded in-method instruction to receive the
                            // false-predicate branch. Do not index past the body or silently
                            // emit this final predicated group as unconditional code.
                            var unsupported = Add(OpCode.NotImplemented, new StringLiteral(
                                $"ARMv7: terminal predicated group at 0x{instruction.Address:X} has no in-method fallthrough target"));
                            _constants.Clear();
                            for (var groupIndex = instructionIndex; groupIndex < groupEnd; groupIndex++)
                            {
                                if (!_labels.ContainsKey(native[groupIndex].Address))
                                    _labels.Add(native[groupIndex].Address, unsupported);
                            }
                            break;
                        }

                        guardedUntilIndex = groupEnd;
                        Branch(native[groupEnd].Address, Not(Condition(condition)));
                    }
                    var traceCleanAssetsState =
                        method.DeclaringType?.FullName == "GCommon.GameEngine+<CleanAssets>c__Iterator0"
                        && method.UnderlyingPointer == 0x01F64534
                        && instruction.Address is >= 0x1F6457C and <= 0x1F645A4;
                    var traceMoveNextCctorFlags =
                        method.DeclaringType?.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3"
                        && method.UnderlyingPointer == 0x01F64B20
                        && instruction.Address is >= 0x1F65358 and <= 0x1F65394;
                    var emittedStart = _result.Count;
                    var branchesBeforeLift = _branches.Count;
                    var r0Before = _constants.TryGetValue("r0", out var r0BeforeBits)
                        ? $"0x{r0BeforeBits:X8}"
                        : "<unknown>";
                    LiftInstruction(instruction);
                    var emittedThisInstruction = traceCleanAssetsState
                        ? string.Join(" | ", _result.Skip(emittedStart).Select(item => item.ToString()))
                        : string.Empty;
                    var r0AfterLift = _constants.TryGetValue("r0", out var r0AfterBits)
                        ? $"0x{r0AfterBits:X8}"
                        : "<unknown>";
                    if (traceMoveNextCctorFlags)
                    {
                        var operandDetails = string.Join(", ", instruction.Details.Operands.Select(operand =>
                            $"{operand.Type}:{operand}"));
                        var emitted = string.Join(" | ", _result.Skip(emittedStart).Select(item => item.ToString()));
                        Console.Error.WriteLine(
                            $"[FFNOVA_MOVE_NEXT_CCTOR_LIFTER_TRACE] address=0x{instruction.Address:X}; "
                            + $"id={instruction.Id}; mnemonic={instruction.Mnemonic}; "
                            + $"condition={instruction.Details.ConditionCode}; updateFlags={instruction.Details.UpdateFlags}; "
                            + $"predicated={predicated}; guardedUntil={guardedUntilIndex}; "
                            + $"branchCountBefore={branchesBeforeLift}; branchCountAfter={_branches.Count}; "
                            + $"operands=[{operandDetails}]; emitted=[{emitted}]");
                    }
                    if (predicated) _constants.Clear();
                    if (traceCleanAssetsState)
                    {
                        var operandDetails = string.Join(", ", instruction.Details.Operands.Select(operand =>
                            $"{operand.Type}:{operand}"));
                        var r0AfterGroup = _constants.TryGetValue("r0", out var r0AfterGroupBits)
                            ? $"0x{r0AfterGroupBits:X8}"
                            : "<unknown>";
                        Console.Error.WriteLine(
                            $"[FFNOVA_CLEANASSETS_LIFTER_TRACE] method={method.FullName}; "
                            + $"address=0x{instruction.Address:X}; id={instruction.Id}; mnemonic={instruction.Mnemonic}; "
                            + $"condition={instruction.Details.ConditionCode}; updateFlags={instruction.Details.UpdateFlags}; "
                            + $"predicated={predicated}; guardedUntil={guardedUntilIndex}; operands=[{operandDetails}]; "
                            + $"emitted=[{emittedThisInstruction}]; r0Before={r0Before}; "
                            + $"r0AfterLift={r0AfterLift}; r0AfterGroup={r0AfterGroup}");
                    }
                }
                if (_result.Count == start) Add(OpCode.Nop);
                if (!_labels.ContainsKey(instruction.Address)) _labels.Add(instruction.Address, _result[start]);

                if (isJumpTableDispatch || IsUnconditionalLinearTerminator(instruction))
                {
                    if (!TryResumePendingBranch(ref instructionIndex))
                        break;

                    guardedUntilIndex = 0;
                    continue;
                }

                instructionIndex++;
            }

            foreach (var (branch, address) in _branches)
            {
                if (_labels.TryGetValue(address, out var target))
                    branch.SetOperand(0, target);
                else
                {
                    branch.OpCode = OpCode.NotImplemented;
                    branch.SetOperands(new StringLiteral($"Unresolved ARMv7 branch at 0x{address:X}"));
                }
            }
            return _result;
        }

        internal int GetPredicatedGroupEndExclusive(int start, HashSet<long> branchTargets)
        {
            var first = native[start];
            var condition = first.Details.ConditionCode;

            // A flag-writing first instruction changes the condition observed by the next
            // instruction, so it must retain its own one-instruction guard.
            if (first.Details.UpdateFlags || IsControlFlowInstruction(first))
                return start + 1;

            var end = start + 1;
            while (end < native.Count)
            {
                var candidate = native[end];
                if (branchTargets.Contains(candidate.Address)
                    || candidate.Id == ArmInstructionId.Invalid
                    || candidate.Details.ConditionCode != condition
                    || candidate.Details.ConditionCode is ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid
                    || candidate.Id == ArmInstructionId.ARM_INS_B)
                    break;

                if (IsControlFlowInstruction(candidate))
                {
                    // A predicated return/tail transfer can safely close the same predicate
                    // group as the immediately preceding predicated data instructions.
                    // Example from Free Fire 1.62.2:
                    //   ldreq r0, [r5, #0x34]
                    //   popeq {r4,r5,fp,pc}
                    // If these are guarded separately, the intermediate CFG merges r0 from
                    // the "return a List<T>" path with the "keep Il2CppClass*" path. The
                    // second guard then sees a false List<T>/Il2CppClass phi and emits raw
                    // pointer reads. One guard around both instructions preserves the fact
                    // that the load's value is only consumed on the return path.
                    if (candidate.Details.ConditionCode == condition
                        && IsConditionalReturnOrTailTransfer(candidate))
                        end++;
                    break;
                }

                end++;

                // Include the flag writer, but do not group any instruction after it:
                // subsequent predicates observe the newly written flags.
                if (candidate.Details.UpdateFlags)
                    break;
            }

            // The synthetic guard must target an instruction with a label in this method.
            // If the run reaches the end of the decoded body, preserve the original one-instruction
            // lowering rather than creating an unresolved grouped branch target.
            return end < native.Count ? end : start + 1;
        }

        private static bool IsConditionalReturnOrTailTransfer(ArmInstruction instruction)
        {
            var operands = instruction.Details.Operands;
            if (instruction.Id == ArmInstructionId.ARM_INS_BX)
                return operands.FirstOrDefault() is { Type: ArmOperandType.Register };

            if (instruction.Id is ArmInstructionId.ARM_INS_POP
                or ArmInstructionId.ARM_INS_LDM
                or ArmInstructionId.ARM_INS_LDMIB
                or ArmInstructionId.ARM_INS_LDMDA
                or ArmInstructionId.ARM_INS_LDMDB)
                return operands.Any(operand =>
                    operand is { Type: ArmOperandType.Register, Register.Name: "pc" });

            return operands.FirstOrDefault() is
                { Type: ArmOperandType.Register, Register.Name: "pc" };
        }

        private static bool IsControlFlowInstruction(ArmInstruction instruction)
        {
            if (instruction.Id == ArmInstructionId.Invalid)
                return false;

            if (instruction.Id is ArmInstructionId.ARM_INS_B
                or ArmInstructionId.ARM_INS_BL
                or ArmInstructionId.ARM_INS_BLX
                or ArmInstructionId.ARM_INS_BX
                or ArmInstructionId.ARM_INS_CBZ
                or ArmInstructionId.ARM_INS_CBNZ
                or ArmInstructionId.ARM_INS_TBB
                or ArmInstructionId.ARM_INS_TBH)
                return true;

            var operands = instruction.Details.Operands;
            if (operands.FirstOrDefault() is { Type: ArmOperandType.Register, Register.Name: "pc" })
                return true;

            return (instruction.Mnemonic.StartsWith("ldm", StringComparison.Ordinal)
                    || instruction.Mnemonic.StartsWith("pop", StringComparison.Ordinal))
                && operands.Any(operand => operand is { Type: ArmOperandType.Register, Register.Name: "pc" });
        }

        private bool TryResumePendingBranch(ref int instructionIndex)
        {
            var pendingTargets = _branches
                .Select(branch => branch.Address)
                .Where(target => !_labels.ContainsKey(target))
                .Distinct()
                .OrderBy(target => target);

            foreach (var target in pendingTargets)
            {
                var targetIndex = native.FindIndex(candidate => candidate.Address == target);
                if (targetIndex < 0)
                {
                    method.AnalysisWarnings.Add(
                        $"ARMv7: branch target 0x{target:X} was not present in the decoded method body.");
                    continue;
                }

                instructionIndex = targetIndex;
                return true;
            }

            return false;
        }

        private static bool IsUnconditionalLinearTerminator(ArmInstruction instruction)
        {
            // Capstone Skip Data records deliberately have no instruction details.
            // They are represented by ARM_INS_INVALID and have already been emitted
            // as NotImplemented by Lift(); never query their detail union here.
            if (instruction.Id == ArmInstructionId.Invalid)
                return false;

            if (instruction.Details.ConditionCode is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid))
                return false;

            var operands = instruction.Details.Operands;

            // A direct unconditional branch either names an in-body target (handled by
            // the pending-target logic above) or is lifted as a tail call and return.
            if (instruction.Id == ArmInstructionId.ARM_INS_B)
                return true;

            // Every unconditional BX ends linear execution, not only BX lr.
            // The instruction lifter already maps BX lr to Return and BX of another
            // register to IndirectTailBranch. Continuing past BX rN/ip causes literal-pool
            // words after real tail calls to be decoded as instructions, producing false
            // terminal-predicated NotImplemented markers.
            if (instruction.Id == ArmInstructionId.ARM_INS_BX)
                return operands.FirstOrDefault() is { Type: ArmOperandType.Register };

            if (instruction.Id == ArmInstructionId.ARM_INS_POP)
                return operands.Any(operand => operand is { Type: ArmOperandType.Register, Register.Name: "pc" });

            if (instruction.Id is ArmInstructionId.ARM_INS_LDM or ArmInstructionId.ARM_INS_LDMIB
                or ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_LDMDB)
            {
                return instruction.Details.WriteBack
                    && operands.FirstOrDefault() is { Type: ArmOperandType.Register, Register.Name: "sp" }
                    && operands.Any(operand => operand is { Type: ArmOperandType.Register, Register.Name: "pc" });
            }

            return instruction.Id == ArmInstructionId.ARM_INS_MOV
                && operands.Length == 2
                && operands[0] is { Type: ArmOperandType.Register, Register.Name: "pc" }
                && operands[1] is { Type: ArmOperandType.Register, Register.Name: "lr" };
        }

        private void LiftInstruction(ArmInstruction instruction)
        {
            _currentNativeInstructionAddress = unchecked((ulong)instruction.Address);
            var ops = instruction.Details.Operands;
            var pc = unchecked((uint)((instruction.Address + (_thumb ? 4 : 8)) & (_thumb ? ~3L : ~0L)));
            var id = instruction.Id;
            IOperand? Read(int i) => i < ops.Length
                ? ReadOperand(ops[i], pc, instruction.Details.UpdateFlags)
                : null;
            Register? Dest(int i = 0) => i < ops.Length && ops[i].Type == ArmOperandType.Register ? Reg(ops[i].Register.Name) : null;

            // Handle the common NEON immediate/vector-memory forms before the scalar
            // instruction switch. These cover Q-register zero/constant initialization and
            // contiguous VLD1/VST1 transfers of D registers (including the VST1.64 pattern
            // used by Player.TakeDamage).
            if (TryLiftNeonImmediate(instruction) || TryLiftNeonStructureTransfer(instruction, Read))
                return;

            // Common ARMv7 data-processing instructions that are missing from the
            // original scalar switch. Lower them to ordinary 32-bit ISIL so later
            // stack/SSA/CIL passes can process them without architecture-specific hacks.
            if (TryLiftBitManipulation(instruction, Read, Dest))
                return;

            switch (id)
            {
                case ArmInstructionId.ARM_INS_NOP:
                case ArmInstructionId.ARM_INS_IT: // Capstone attaches the condition to each covered instruction.
                    return;
                case ArmInstructionId.ARM_INS_VPUSH:
                case ArmInstructionId.ARM_INS_VPOP:
                    if (TryLiftVfpStackTransfer(instruction))
                        return;
                    break;
                case ArmInstructionId.ARM_INS_PUSH:
                case ArmInstructionId.ARM_INS_POP:
                {
                    var pop = id == ArmInstructionId.ARM_INS_POP;
                    if (!pop) Add(OpCode.ShiftStack, new Immediate(-4 * ops.Length));
                    for (var i = 0; i < ops.Length; i++)
                        if (Dest(i) is { } register && register.Name != "pc")
                        {
                            if (pop) Move(register, new StackOffset(i * 4));
                            else Add(OpCode.Move, new StackOffset(i * 4), register);
                        }
                    if (pop)
                    {
                        Add(OpCode.ShiftStack, new Immediate(4 * ops.Length));
                        if (ops.Any(op => op.Type == ArmOperandType.Register && op.Register.Name == "pc")) Return();
                    }
                    return;
                }
                case ArmInstructionId.ARM_INS_MOV:
                case ArmInstructionId.ARM_INS_MOVW:
                case ArmInstructionId.ARM_INS_MOVT:
                case ArmInstructionId.ARM_INS_MVN:
                case ArmInstructionId.ARM_INS_VMOV:
                case ArmInstructionId.ARM_INS_ADR:
                    if (id == ArmInstructionId.ARM_INS_VMOV && LiftVmovCoreRegisterPair(instruction))
                        return;
                    if (ops.Length == 2 && Dest() is { } dst && Read(1) is { } src)
                    {
                        if (dst.Name == "pc")
                        {
                            if (src is Register { Name: "lr" }) Return();
                            else IndirectTailBranch(src);
                            return;
                        }
                        if (id == ArmInstructionId.ARM_INS_MOVT && src is Immediate upper)
                        {
                            var low = Reg("armMovtLow");
                            Integer(OpCode.And, low, dst, new Immediate(0xFFFF));
                            Integer(OpCode.Or, dst, low, new Immediate(unchecked((uint)upper.Value << 16)));
                        }
                        else if (id == ArmInstructionId.ARM_INS_MVN)
                            Integer(OpCode.Xor, dst, src, new Immediate(-1));
                        else if (src is Register { Name: "sp" })
                            Move(dst, new AddressOf(new StackOffset(0)));
                        else
                            Move(dst, src);
                        if (instruction.Details.UpdateFlags) LogicalFlags(dst);
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_LDRD:
                case ArmInstructionId.ARM_INS_STRD:
                    if (LiftDoublewordTransfer(instruction))
                        return;
                    break;
                case ArmInstructionId.ARM_INS_LDR:
                case ArmInstructionId.ARM_INS_LDRB:
                case ArmInstructionId.ARM_INS_LDRH:
                case ArmInstructionId.ARM_INS_LDRSB:
                case ArmInstructionId.ARM_INS_LDRSH:
                case ArmInstructionId.ARM_INS_STR:
                case ArmInstructionId.ARM_INS_STRB:
                case ArmInstructionId.ARM_INS_STRH:
                case ArmInstructionId.ARM_INS_VLDR:
                case ArmInstructionId.ARM_INS_VSTR:
                    if (Dest() is { } data && ops.Length >= 2 && ops[1].Type == ArmOperandType.Memory
                        && LiftMemory(instruction, data, Read(1), Read))
                        return;
                    break;
                case ArmInstructionId.ARM_INS_LDM:
                case ArmInstructionId.ARM_INS_LDMIB:
                case ArmInstructionId.ARM_INS_LDMDA:
                case ArmInstructionId.ARM_INS_LDMDB:
                case ArmInstructionId.ARM_INS_STM:
                case ArmInstructionId.ARM_INS_STMIB:
                case ArmInstructionId.ARM_INS_STMDA:
                case ArmInstructionId.ARM_INS_STMDB:
                    if (LiftBlockTransfer(instruction))
                        return;
                    break;
                case ArmInstructionId.ARM_INS_CMP:
                case ArmInstructionId.ARM_INS_CMN:
                case ArmInstructionId.ARM_INS_TST:
                case ArmInstructionId.ARM_INS_TEQ:
                    if (Read(0) is { } a && Read(1) is { } b)
                    {
                        if (id is ArmInstructionId.ARM_INS_CMP or ArmInstructionId.ARM_INS_CMN)
                            ArithmeticFlags(a, b, id == ArmInstructionId.ARM_INS_CMP);
                        else
                        {
                            var bits = Reg("armTest");
                            Integer(id == ArmInstructionId.ARM_INS_TST ? OpCode.And : OpCode.Xor, bits, a, b);
                            LogicalFlags(bits);
                        }
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_CBZ:
                case ArmInstructionId.ARM_INS_CBNZ:
                    if (Read(0) is { } tested && Read(1) is Immediate cbz)
                    {
                        Branch((long)(cbz.UnsignedValue & ~1UL),
                            Combine(id == ArmInstructionId.ARM_INS_CBZ ? OpCode.CheckEqual : OpCode.CheckNotEqual, tested, new Immediate(0)));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_B:
                    if (Read(0) is Immediate target)
                    {
                        var destination = (long)(unchecked((uint)target.Value) & ~1U);
                        var conditional = instruction.Details.ConditionCode is not (ArmConditionCode.ARM_CC_AL or ArmConditionCode.Invalid);
                        var start = (long)(method.UnderlyingPointer & ~1UL);
                        if (destination >= start && destination - start < method.RawBytes.Length)
                            Branch(destination, conditional ? Condition(instruction.Details.ConditionCode) : null);
                        else
                        {
                            if (conditional) Branch(instruction.Address + instruction.Bytes.Length, Not(Condition(instruction.Details.ConditionCode)));
                            Call((ulong)destination | (_thumb ? 1UL : 0));
                            Return();
                        }
                        // Only a taken branch changes the instruction stream. Preserve values
                        // on the straight-line fallthrough and reset them at branch targets.
                        if (!conditional) _constants.Clear();
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_BL:
                case ArmInstructionId.ARM_INS_BLX:
                    if (Read(0) is Immediate direct)
                    {
                        var thumbTarget = id == ArmInstructionId.ARM_INS_BL ? _thumb : !_thumb;
                        Call((unchecked((uint)direct.Value) & ~1U) | (thumbTarget ? 1UL : 0));
                        return;
                    }
                    if (Read(0) is Register indirect)
                    {
                        Add(OpCode.IndirectCall, indirect, Reg("r0")).AddOperands(Convention.ResolveForUnmanaged(method.AppContext, 0));
                        InvalidateCall();
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_BX:
                    if (Read(0) is Register branch)
                    {
                        if (branch.Name == "lr") Return();
                        else IndirectTailBranch(branch);
                        _constants.Clear();
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_SXTB:
                case ArmInstructionId.ARM_INS_SXTH:
                case ArmInstructionId.ARM_INS_UXTB:
                case ArmInstructionId.ARM_INS_UXTH:
                    if (ops.Length == 2 && Dest() is { } narrow && Read(1) is { } value)
                    {
                        if (id is ArmInstructionId.ARM_INS_UXTB or ArmInstructionId.ARM_INS_UXTH)
                            Integer(OpCode.And, narrow, value, new Immediate(id == ArmInstructionId.ARM_INS_UXTB ? 255 : 65535));
                        else
                            Add(OpCode.Convert, narrow, value, new NumericConversion(id == ArmInstructionId.ARM_INS_SXTB
                                ? NumericConversionKind.I32Extend8Signed : NumericConversionKind.I32Extend16Signed));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_MLA:
                case ArmInstructionId.ARM_INS_MLS:
                    if (ops.Length == 4
                        && Dest() is { } multiplyAccumulateResult
                        && Read(1) is { } multiplyLeft
                        && Read(2) is { } multiplyRight
                        && Read(3) is { } accumulator)
                    {
                        // MLA: Rd = (Rn * Rm) + Ra.
                        // MLS: Rd = Ra - (Rn * Rm).
                        // ARM performs both operations at 32-bit register width.
                        var product = Reg("armMultiplyAccumulateProduct" + _result.Count);
                        Integer(OpCode.Multiply, product, multiplyLeft, multiplyRight);
                        Integer(
                            id == ArmInstructionId.ARM_INS_MLA ? OpCode.Add : OpCode.Subtract,
                            multiplyAccumulateResult,
                            id == ArmInstructionId.ARM_INS_MLA ? product : accumulator,
                            id == ArmInstructionId.ARM_INS_MLA ? accumulator : product);
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_UMULL:
                    if (ops.Length == 4
                        && Dest(0) is { } lowResult
                        && Dest(1) is { } highResult
                        && !string.Equals(lowResult.Name, highResult.Name, StringComparison.Ordinal)
                        && Read(2) is { } unsignedLeft
                        && Read(3) is { } unsignedRight)
                    {
                        // UMULL RdLo, RdHi, Rn, Rm returns the complete unsigned
                        // 32x32 -> 64-bit product. Snapshot both source values before either
                        // destination is written because RdLo/RdHi may alias Rn/Rm.
                        var left64 = ExtendUnsigned32To64(unsignedLeft);
                        var right64 = ExtendUnsigned32To64(unsignedRight);
                        var product64 = Reg("armUnsignedMultiplyLongProduct" + _result.Count);
                        Add(OpCode.Multiply, product64, left64, right64).OperandWidth = 64;

                        Wrap64To32(lowResult, product64);

                        var high64 = Reg("armUnsignedMultiplyLongHigh" + _result.Count);
                        Add(OpCode.ShiftRightUnsigned, high64, product64, new Immediate(32)).OperandWidth = 64;
                        Wrap64To32(highResult, high64);
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_UBFX:
                    if (Dest() is { } extract && Read(1) is { } word && Read(2) is Immediate { Value: >= 0 and < 32 } shift
                        && Read(3) is Immediate { Value: > 0 and <= 32 } count && shift.Value + count.Value <= 32)
                    {
                        var shifted = Reg("armExtract");
                        Integer(OpCode.ShiftRightUnsigned, shifted, word, shift);
                        Integer(OpCode.And, extract, shifted, new Immediate((1L << (int)count.Value) - 1));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_VMRS:
                    if (instruction.Operand.StartsWith("apsr_nzcv", StringComparison.Ordinal)) return;
                    break;
                case ArmInstructionId.ARM_INS_VCMP:
                case ArmInstructionId.ARM_INS_VCMPE:
                    if (Read(0) is { } fl && Read(1) is { } fr)
                    {
                        FloatFlags(fl, fr, instruction.Mnemonic.EndsWith(".f64", StringComparison.Ordinal));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_VCVT:
                    if (Dest() is { } converted && Read(1) is { } input && Conversion(instruction.Mnemonic) is { } kind)
                    {
                        Add(OpCode.Convert, converted, input, new NumericConversion(kind));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_ADC:
                case ArmInstructionId.ARM_INS_SBC:
                case ArmInstructionId.ARM_INS_RSC:
                    if (Dest() is { } carryResult)
                    {
                        IOperand? carryLeft;
                        IOperand? carryRight;
                        if (ops.Length == 2 && id != ArmInstructionId.ARM_INS_RSC)
                        {
                            // Thumb-1 ADC/SBC have an implicit first source equal to Rd.
                            carryLeft = Read(0);
                            carryRight = Read(1);
                        }
                        else
                        {
                            carryLeft = Read(1);
                            carryRight = Read(2);
                        }

                        if (carryLeft != null && carryRight != null)
                        {
                            var subtract = id is ArmInstructionId.ARM_INS_SBC or ArmInstructionId.ARM_INS_RSC;
                            var reverse = id == ArmInstructionId.ARM_INS_RSC;
                            if (reverse)
                                (carryLeft, carryRight) = (carryRight, carryLeft);
                            LiftAddWithCarry(carryResult, carryLeft, carryRight, subtract, instruction.Details.UpdateFlags);
                            return;
                        }
                    }
                    break;
                case ArmInstructionId.ARM_INS_SMMUL:
                    if (ops.Length == 3
                        && Dest() is { } highWord
                        && Read(1) is { } signedLeft
                        && Read(2) is { } signedRight)
                    {
                        // SMMUL Rd,Rm,Rs = signed((int32)Rm * (int32)Rs)[63:32].
                        // Widen both operands with sign extension, multiply in 64 bits,
                        // arithmetic-shift the product, then retain its low 32 result bits.
                        var temp = _result.Count;
                        var left64 = Reg("armSmmulLeft64" + temp);
                        var right64 = Reg("armSmmulRight64" + temp);
                        var product64 = Reg("armSmmulProduct64" + temp);
                        var high64 = Reg("armSmmulHigh64" + temp);

                        Add(OpCode.Convert, left64, signedLeft,
                            new NumericConversion(NumericConversionKind.I64ExtendI32Signed));
                        Add(OpCode.Convert, right64, signedRight,
                            new NumericConversion(NumericConversionKind.I64ExtendI32Signed));
                        Add(OpCode.Multiply, product64, left64, right64).OperandWidth = 64;
                        Add(OpCode.ShiftRight, high64, product64, new Immediate(32)).OperandWidth = 64;
                        Add(OpCode.Convert, highWord, high64,
                            new NumericConversion(NumericConversionKind.I32WrapI64));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_VABS:
                    if (Dest() is { } absolute && Read(1) is { } absoluteInput)
                    {
                        // VABS clears only the IEEE-754 sign bit. Reinterpret the
                        // scalar as an integer, mask the sign bit, then reinterpret
                        // it back. This preserves NaN payloads and signed-zero behavior.
                        var wide = absolute.Name.StartsWith("d", StringComparison.Ordinal);
                        var temporaryIndex = _result.Count;
                        var bits = Reg("armVAbsBits" + temporaryIndex);
                        var masked = Reg("armVAbsMasked" + temporaryIndex);
                        Add(OpCode.Convert, bits, absoluteInput, new NumericConversion(
                            wide ? NumericConversionKind.Float64ReinterpretI64 : NumericConversionKind.Float32ReinterpretI32));
                        var mask = wide ? long.MaxValue : 0x7FFFFFFF;
                        var maskInstruction = Add(OpCode.And, masked, bits, new Immediate(mask));
                        maskInstruction.OperandWidth = wide ? 64 : 32;
                        Add(OpCode.Convert, absolute, masked, new NumericConversion(
                            wide ? NumericConversionKind.I64ReinterpretFloat64 : NumericConversionKind.I32ReinterpretFloat32));
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_VNMUL:
                    if (Dest() is { } negativeProduct
                        && Read(1) is { } negativeLeft
                        && Read(2) is { } negativeRight)
                    {
                        // VNMUL performs a floating-point multiply and negates the
                        // result. Preserve single/double precision through both ISIL ops.
                        var product = Reg("armVnMulProduct" + _result.Count);
                        var precision = new FloatingPointPrecision(
                            negativeProduct.Name.StartsWith("d", StringComparison.Ordinal));
                        Add(OpCode.Multiply, product, negativeLeft, negativeRight, precision);
                        Add(OpCode.Negate, negativeProduct, product, precision);
                        return;
                    }
                    break;
                case ArmInstructionId.ARM_INS_VNEG:
                    if (Dest() is { } negated && Read(1) is { } fp)
                    {
                        var wide = negated.Name.StartsWith("d", StringComparison.Ordinal);
                        Add(OpCode.Negate, negated, fp, new FloatingPointPrecision(wide));
                        return;
                    }
                    break;
            }

            var operation = id switch
            {
                ArmInstructionId.ARM_INS_ADD or ArmInstructionId.ARM_INS_VADD => OpCode.Add,
                ArmInstructionId.ARM_INS_SUB or ArmInstructionId.ARM_INS_RSB or ArmInstructionId.ARM_INS_VSUB => OpCode.Subtract,
                ArmInstructionId.ARM_INS_MUL or ArmInstructionId.ARM_INS_VMUL => OpCode.Multiply,
                ArmInstructionId.ARM_INS_SDIV or ArmInstructionId.ARM_INS_VDIV => OpCode.Divide,
                ArmInstructionId.ARM_INS_UDIV => OpCode.DivideUnsigned,
                ArmInstructionId.ARM_INS_AND or ArmInstructionId.ARM_INS_BIC => OpCode.And,
                ArmInstructionId.ARM_INS_ORR => OpCode.Or,
                ArmInstructionId.ARM_INS_EOR => OpCode.Xor,
                ArmInstructionId.ARM_INS_LSL => OpCode.ShiftLeft,
                ArmInstructionId.ARM_INS_LSR => OpCode.ShiftRightUnsigned,
                ArmInstructionId.ARM_INS_ASR => OpCode.ShiftRight,
                _ => (OpCode?)null,
            };

            if (operation is { } op && Dest() is { } result)
            {
                // Capstone may expose LSR/LSL/ASR as a MOV alias with the shift on its source.
                if (op is OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned
                    && ops.Length == 2 && ops[1].ShiftOperation != ArmShiftOperation.Invalid && Read(1) is { } shifted)
                {
                    Move(result, shifted);
                    if (instruction.Details.UpdateFlags) LogicalFlags(result);
                    return;
                }
                var left = ops.Length == 2 ? result : Read(1);
                var right = Read(ops.Length == 2 ? 1 : 2);
                if (left != null && right != null)
                {
                    if (id is ArmInstructionId.ARM_INS_VADD or ArmInstructionId.ARM_INS_VSUB or ArmInstructionId.ARM_INS_VMUL or ArmInstructionId.ARM_INS_VDIV)
                        Add(op, result, left, right, new FloatingPointPrecision(result.Name.StartsWith("d", StringComparison.Ordinal)));
                    else if (left is Register { Name: "sp" } && right is Immediate immediate && op is OpCode.Add or OpCode.Subtract)
                    {
                        var delta = unchecked((int)(op == OpCode.Add ? immediate.Value : -immediate.Value));
                        if (result.Name == "sp") Add(OpCode.ShiftStack, new Immediate(delta));
                        else Move(result, new AddressOf(new StackOffset(delta)));
                    }
                    else
                    {
                        if (id == ArmInstructionId.ARM_INS_RSB) (left, right) = (right, left);
                        if (id == ArmInstructionId.ARM_INS_BIC)
                        {
                            var mask = Reg("armBicMask");
                            Integer(OpCode.Xor, mask, right, new Immediate(-1));
                            right = mask;
                        }
                        if (instruction.Details.UpdateFlags && op is OpCode.Add or OpCode.Subtract)
                            ArithmeticFlags(left, right, op == OpCode.Subtract);
                        Integer(op, result, left, right);
                        if (instruction.Details.UpdateFlags && op is not (OpCode.Add or OpCode.Subtract)) LogicalFlags(result);
                    }
                    return;
                }
            }

            if (id is ArmInstructionId.ARM_INS_VMLA or ArmInstructionId.ARM_INS_VMLS
                && Dest() is { } accum && Read(1) is { } factor && Read(2) is { } other)
            {
                var product = Reg("armVfpProduct");
                var precision = new FloatingPointPrecision(accum.Name.StartsWith("d", StringComparison.Ordinal));
                Add(OpCode.Multiply, product, factor, other, precision);
                Add(id == ArmInstructionId.ARM_INS_VMLA ? OpCode.Add : OpCode.Subtract, accum, accum, product, precision);
                return;
            }
            Unsupported(instruction);
        }

        private bool TryLiftBitManipulation(
            ArmInstruction instruction,
            Func<int, IOperand?> readOperand,
            Func<int, Register?> destination)
        {
            var id = instruction.Id;
            if (destination(0) is not { } dst)
                return false;

            var source = readOperand(1);
            if (source == null)
                return false;

            switch (id)
            {
                case ArmInstructionId.ARM_INS_CLZ:
                {
                    // Spread the highest set bit down, count the resulting ones with a
                    // SWAR population count, then subtract from 32. CLZ(0) is exactly 32.
                    var value = Reg("armClzSpread" + _result.Count);
                    Move(value, source);
                    foreach (var shift in new[] { 1, 2, 4, 8, 16 })
                    {
                        var shifted = Reg("armClzShift" + _result.Count);
                        Integer(OpCode.ShiftRightUnsigned, shifted, value, new Immediate(shift));
                        Integer(OpCode.Or, value, value, shifted);
                    }

                    var shiftedOne = Reg("armClzShiftOne" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, shiftedOne, value, new Immediate(1));
                    Integer(OpCode.And, shiftedOne, shiftedOne, new Immediate(0x55555555));
                    Integer(OpCode.Subtract, value, value, shiftedOne);

                    var lowPairs = Reg("armClzLowPairs" + _result.Count);
                    var highPairs = Reg("armClzHighPairs" + _result.Count);
                    Integer(OpCode.And, lowPairs, value, new Immediate(0x33333333));
                    Integer(OpCode.ShiftRightUnsigned, highPairs, value, new Immediate(2));
                    Integer(OpCode.And, highPairs, highPairs, new Immediate(0x33333333));
                    Integer(OpCode.Add, value, lowPairs, highPairs);

                    var shiftFour = Reg("armClzShiftFour" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, shiftFour, value, new Immediate(4));
                    Integer(OpCode.Add, value, value, shiftFour);
                    Integer(OpCode.And, value, value, new Immediate(0x0F0F0F0F));

                    var shiftEight = Reg("armClzShiftEight" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, shiftEight, value, new Immediate(8));
                    Integer(OpCode.Add, value, value, shiftEight);

                    var shiftSixteen = Reg("armClzShiftSixteen" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, shiftSixteen, value, new Immediate(16));
                    Integer(OpCode.Add, value, value, shiftSixteen);
                    Integer(OpCode.And, value, value, new Immediate(0x3F));
                    Integer(OpCode.Subtract, dst, new Immediate(32), value);
                    return true;
                }

                case ArmInstructionId.ARM_INS_REV:
                {
                    var byte0 = Reg("armRevByte0" + _result.Count);
                    var byte1 = Reg("armRevByte1" + _result.Count);
                    var byte2 = Reg("armRevByte2" + _result.Count);
                    var byte3 = Reg("armRevByte3" + _result.Count);
                    Integer(OpCode.And, byte0, source, new Immediate(0x000000FF));
                    Integer(OpCode.And, byte1, source, new Immediate(0x0000FF00));
                    Integer(OpCode.And, byte2, source, new Immediate(0x00FF0000));
                    Integer(OpCode.And, byte3, source, new Immediate(unchecked((int)0xFF000000)));
                    Integer(OpCode.ShiftLeft, byte0, byte0, new Immediate(24));
                    Integer(OpCode.ShiftLeft, byte1, byte1, new Immediate(8));
                    Integer(OpCode.ShiftRightUnsigned, byte2, byte2, new Immediate(8));
                    Integer(OpCode.ShiftRightUnsigned, byte3, byte3, new Immediate(24));
                    var low = Reg("armRevLow" + _result.Count);
                    Integer(OpCode.Or, low, byte0, byte1);
                    var high = Reg("armRevHigh" + _result.Count);
                    Integer(OpCode.Or, high, byte2, byte3);
                    Integer(OpCode.Or, dst, low, high);
                    return true;
                }

                case ArmInstructionId.ARM_INS_REV16:
                {
                    var lowBytes = Reg("armRev16Low" + _result.Count);
                    var highBytes = Reg("armRev16High" + _result.Count);
                    Integer(OpCode.And, lowBytes, source, new Immediate(0x00FF00FF));
                    Integer(OpCode.And, highBytes, source, new Immediate(unchecked((int)0xFF00FF00)));
                    Integer(OpCode.ShiftLeft, lowBytes, lowBytes, new Immediate(8));
                    Integer(OpCode.ShiftRightUnsigned, highBytes, highBytes, new Immediate(8));
                    Integer(OpCode.Or, dst, lowBytes, highBytes);
                    return true;
                }

                case ArmInstructionId.ARM_INS_REVSH:
                {
                    var lowByte = Reg("armRevshLow" + _result.Count);
                    var highByte = Reg("armRevshHigh" + _result.Count);
                    var swapped = Reg("armRevshSwap" + _result.Count);
                    var signExtended = Reg("armRevshSign" + _result.Count);
                    Integer(OpCode.And, lowByte, source, new Immediate(0xFF));
                    Integer(OpCode.ShiftRightUnsigned, highByte, source, new Immediate(8));
                    Integer(OpCode.And, highByte, highByte, new Immediate(0xFF));
                    Integer(OpCode.ShiftLeft, lowByte, lowByte, new Immediate(8));
                    Integer(OpCode.Or, swapped, lowByte, highByte);
                    Integer(OpCode.ShiftLeft, signExtended, swapped, new Immediate(16));
                    Integer(OpCode.ShiftRight, dst, signExtended, new Immediate(16));
                    return true;
                }

                case ArmInstructionId.ARM_INS_RBIT:
                {
                    IOperand current = source;
                    var stages = new[]
                    {
                        (Shift: 1, Mask: 0x55555555),
                        (Shift: 2, Mask: 0x33333333),
                        (Shift: 4, Mask: 0x0F0F0F0F),
                        (Shift: 8, Mask: 0x00FF00FF),
                    };

                    foreach (var stage in stages)
                    {
                        var right = Reg("armRbitRight" + _result.Count);
                        var left = Reg("armRbitLeft" + _result.Count);
                        Integer(OpCode.ShiftRightUnsigned, right, current, new Immediate(stage.Shift));
                        Integer(OpCode.And, right, right, new Immediate(stage.Mask));
                        Integer(OpCode.And, left, current, new Immediate(stage.Mask));
                        Integer(OpCode.ShiftLeft, left, left, new Immediate(stage.Shift));
                        var combined = Reg("armRbitStage" + _result.Count);
                        Integer(OpCode.Or, combined, right, left);
                        current = combined;
                    }

                    var upper = Reg("armRbitUpper" + _result.Count);
                    var lower = Reg("armRbitLower" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, upper, current, new Immediate(16));
                    Integer(OpCode.ShiftLeft, lower, current, new Immediate(16));
                    Integer(OpCode.Or, dst, upper, lower);
                    return true;
                }

                case ArmInstructionId.ARM_INS_SBFX:
                {
                    if (readOperand(2) is not Immediate leastSignificantBit
                        || readOperand(3) is not Immediate width
                        || !TryGetBitFieldMask(leastSignificantBit.Value, width.Value, out _))
                        return false;

                    var leftShift = 32 - (int)(leastSignificantBit.Value + width.Value);
                    var rightShift = 32 - (int)width.Value;
                    IOperand shifted = source;
                    if (leftShift != 0)
                    {
                        var left = Reg("armSbfxLeft" + _result.Count);
                        Integer(OpCode.ShiftLeft, left, source, new Immediate(leftShift));
                        shifted = left;
                    }

                    if (rightShift == 0)
                        Move(dst, shifted);
                    else
                        Integer(OpCode.ShiftRight, dst, shifted, new Immediate(rightShift));
                    return true;
                }

                case ArmInstructionId.ARM_INS_BFI:
                case ArmInstructionId.ARM_INS_BFC:
                {
                    var bitOffsetOperand = id == ArmInstructionId.ARM_INS_BFI ? readOperand(2) : source;
                    var widthOperand = id == ArmInstructionId.ARM_INS_BFI ? readOperand(3) : readOperand(2);
                    var inserted = id == ArmInstructionId.ARM_INS_BFI ? readOperand(1) : null;
                    if (bitOffsetOperand is not Immediate bitOffset || widthOperand is not Immediate width
                        || !TryGetBitFieldMask(bitOffset.Value, width.Value, out var mask)
                        || id == ArmInstructionId.ARM_INS_BFI && inserted == null)
                        return false;

                    var preserved = Reg("armBitfieldPreserved" + _result.Count);
                    Integer(OpCode.And, preserved, dst, new Immediate(unchecked((int)~mask)));
                    if (inserted is { } insertion)
                    {
                        var shiftedInsertion = Reg("armBitfieldShifted" + _result.Count);
                        var selectedBits = Reg("armBitfieldSelected" + _result.Count);
                        if (bitOffset.Value == 0)
                            Move(shiftedInsertion, insertion);
                        else
                            Integer(OpCode.ShiftLeft, shiftedInsertion, insertion, new Immediate(bitOffset.Value));
                        Integer(OpCode.And, selectedBits, shiftedInsertion, new Immediate(unchecked((int)mask)));
                        Integer(OpCode.Or, dst, preserved, selectedBits);
                    }
                    else
                    {
                        Move(dst, preserved);
                    }
                    return true;
                }
            }

            return false;
        }

        private static bool TryGetBitFieldMask(long lsb, long width, out uint mask)
        {
            mask = 0;
            if (lsb < 0 || lsb >= 32 || width <= 0 || width > 32 || lsb + width > 32)
                return false;

            var lowMask = width == 32 ? uint.MaxValue : (1u << (int)width) - 1u;
            mask = lowMask << (int)lsb;
            return true;
        }

        private bool TryLiftNeonImmediate(ArmInstruction instruction)
        {
            if (instruction.Id != ArmInstructionId.ARM_INS_VMOV)
                return false;

            var operands = instruction.Details.Operands;
            if (operands.Length != 2 || operands[0].Type != ArmOperandType.Register)
                return false;

            var destinationName = operands[0].Register.Name;
            var source = operands[1];
            if (source.Type == ArmOperandType.Immediate
                && instruction.Mnemonic.StartsWith("vmov.i", StringComparison.Ordinal))
            {
                // VMOV.I{8,16,32,64} broadcasts one scalar lane into the whole D/Q
                // register. Represent the 128-bit Q value as its two 64-bit D halves.
                var marker = instruction.Mnemonic.IndexOf(".i", StringComparison.Ordinal);
                var widthText = marker >= 0 ? instruction.Mnemonic[(marker + 2)..] : string.Empty;
                if (!int.TryParse(widthText, out var laneWidth)
                    || laneWidth is not (8 or 16 or 32 or 64))
                    return false;

                var laneMask = laneWidth == 64 ? ulong.MaxValue : (1UL << laneWidth) - 1;
                var lane = unchecked((ulong)source.Immediate) & laneMask;
                ulong packed = lane;
                for (var bit = laneWidth; bit < 64; bit += laneWidth)
                    packed |= lane << bit;

                var halves = GetNeonDRegisterIndices(destinationName);
                if (halves == null)
                    return false;

                var value = new Immediate(unchecked((long)packed));
                foreach (var index in halves)
                    Move(Reg("d" + index), value).OperandWidth = 64;
                return true;
            }

            // A Q-to-Q register copy is two independent 64-bit moves. Other VMOV
            // forms remain on the existing scalar path until their lane semantics are known.
            if (source.Type == ArmOperandType.Register
                && source.Register.Name.StartsWith("q", StringComparison.Ordinal))
            {
                var destinationHalves = GetNeonDRegisterIndices(destinationName);
                var sourceHalves = GetNeonDRegisterIndices(source.Register.Name);
                if (destinationHalves == null || sourceHalves == null)
                    return false;

                for (var i = 0; i < 2; i++)
                    Move(Reg("d" + destinationHalves[i]), Reg("d" + sourceHalves[i])).OperandWidth = 64;
                return true;
            }

            return false;
        }

        private static int[]? GetNeonDRegisterIndices(string name)
        {
            if (name.Length < 2 || !int.TryParse(name.Substring(1), out var number))
                return null;

            if (name[0] == 'd' && number is >= 0 and <= 31)
                return [number];

            if (name[0] == 'q' && number is >= 0 and <= 15)
                return [number * 2, number * 2 + 1];

            return null;
        }

        private bool TryLiftNeonStructureTransfer(ArmInstruction instruction, Func<int, IOperand?> readOperand)
        {
            var load = instruction.Id == ArmInstructionId.ARM_INS_VLD1;
            if (!load && instruction.Id != ArmInstructionId.ARM_INS_VST1)
                return false;

            var operands = instruction.Details.Operands;
            if (operands.Length < 2 || operands[^1].Type != ArmOperandType.Memory)
                return false;

            // Only the contiguous whole-D-register VLD1/VST1 form is lowered here.
            // Lane transfers and VLD2/3/4 have interleaving semantics and must not be
            // mistaken for a simple sequence of 8-byte loads/stores.
            var registers = new List<Register>(operands.Length - 1);
            for (var i = 0; i < operands.Length - 1; i++)
            {
                if (operands[i].Type != ArmOperandType.Register || operands[i].NeonLane >= 0)
                    return false;

                var name = operands[i].Register.Name;
                if (name.Length < 2 || name[0] != 'd'
                    || !int.TryParse(name.Substring(1), out var number) || number is < 0 or > 31)
                    return false;

                registers.Add(Reg(name));
            }

            var memoryOperand = operands[^1].Memory;
            var baseName = memoryOperand.Base?.Name;
            if (baseName is null or "" or "invalid" || memoryOperand.Index != null
                || instruction.Details.WriteBack && memoryOperand.Displacement != 0)
                return false;

            var address = readOperand(operands.Length - 1);
            if (address == null)
                return false;

            for (var i = 0; i < registers.Count; i++)
            {
                var target = AddMemoryDisplacement(address, i * 8);
                if (load)
                {
                    var transfer = Move(registers[i], target);
                    transfer.MemoryAccessSize = 8;
                    transfer.OperandWidth = 64;
                }
                else
                {
                    var transfer = Add(OpCode.Move, target, registers[i]);
                    transfer.MemoryAccessSize = 8;
                    transfer.OperandWidth = 64;
                }
            }

            if (instruction.Details.WriteBack)
            {
                var byteCount = registers.Count * 8;
                if (baseName == "sp")
                    Add(OpCode.ShiftStack, new Immediate(byteCount));
                else
                    Integer(OpCode.Add, Reg(baseName), Reg(baseName), new Immediate(byteCount));
            }

            return true;
        }

        private static IOperand AddMemoryDisplacement(IOperand address, int displacement) => address switch
        {
            StackOffset stack => new StackOffset(stack.Offset + displacement),
            MemoryOperand memory => new MemoryOperand(memory.Base, memory.Index,
                memory.Addend + displacement, memory.Scale),
            _ => new MemoryOperand(address, addend: displacement)
        };

        private bool LiftBlockTransfer(ArmInstruction instruction)
        {
            var details = instruction.Details;
            var operands = details.Operands;
            if (details.IsUserMode || operands.Length < 2
                || operands[0] is not { Type: ArmOperandType.Register, Register.Name: { } baseName }
                || baseName is "pc" or "invalid" or "")
                return false;

            var id = instruction.Id;
            var load = id is ArmInstructionId.ARM_INS_LDM or ArmInstructionId.ARM_INS_LDMIB
                or ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_LDMDB;
            if (baseName != "sp")
                return LiftRegisterBlockTransfer(instruction, baseName, load);

            // LDM sp!, {..., pc} is the common ARM return epilogue. The PC register is
            // the highest register in the ascending transfer list, so it occupies the
            // final stack slot. Model the ordinary register restores, full stack writeback,
            // and managed return rather than degrading the entire instruction to NI.
            var hasPc = operands.Skip(1).Any(operand =>
                operand is { Type: ArmOperandType.Register, Register.Name: "pc" });
            var returns = hasPc && load && details.WriteBack
                && operands[^1] is { Type: ArmOperandType.Register, Register.Name: "pc" };
            if (hasPc && !returns)
                return false;

            var registers = new Register?[operands.Length - 1];
            for (var i = 0; i < registers.Length; i++)
            {
                if (operands[i + 1] is not { Type: ArmOperandType.Register, Register.Name: { } name }
                    || name is "sp" or "invalid" or "")
                    return false;

                if (name == "pc")
                {
                    if (!returns || i != registers.Length - 1)
                        return false;
                    continue;
                }

                registers[i] = Reg(name);
            }

            const int wordSize = 4;
            // Count PC as a transferred word even though it becomes a CIL Return.
            var byteCount = (operands.Length - 1) * wordSize;
            // The lowest-numbered register always transfers at the lowest address, even for DA and DB.
            var firstOffset = id switch
            {
                ArmInstructionId.ARM_INS_LDMIB or ArmInstructionId.ARM_INS_STMIB => wordSize,
                ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_STMDA => wordSize - byteCount,
                ArmInstructionId.ARM_INS_LDMDB or ArmInstructionId.ARM_INS_STMDB => -byteCount,
                _ => 0
            };

            for (var i = 0; i < registers.Length; i++)
            {
                if (registers[i] is not { } register)
                    continue;

                var offset = firstOffset + i * wordSize;
                IOperand address = new StackOffset(offset);
                var transfer = load ? Move(register, address) : Add(OpCode.Move, address, register);
                transfer.MemoryAccessSize = wordSize;
            }

            if (details.WriteBack)
            {
                var decrement = id is ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_STMDA
                    or ArmInstructionId.ARM_INS_LDMDB or ArmInstructionId.ARM_INS_STMDB;
                var delta = decrement ? -byteCount : byteCount;
                Add(OpCode.ShiftStack, new Immediate(delta));
            }

            if (returns)
                Return();

            return true;
        }

        private static int? GetArmRegisterIndex(string name)
        {
            return name switch
            {
                "ip" => 12,
                "sb" => 9,
                "sl" => 10,
                "fp" => 11,
                "sp" => 13,
                "lr" => 14,
                "pc" => 15,
                _ when name.Length > 1 && name[0] == 'r'
                    && int.TryParse(name.Substring(1), out var index) && index is >= 0 and <= 15 => index,
                _ => null
            };
        }

        private bool LiftRegisterBlockTransfer(ArmInstruction instruction, string baseName, bool load)
        {
            var details = instruction.Details;
            var operands = details.Operands;
            var baseIndex = GetArmRegisterIndex(baseName);
            if (baseIndex is null or >= 15 || operands.Length < 2 || details.IsUserMode)
                return false;

            var registerNames = new List<(string Name, int Index)>(operands.Length - 1);
            var previousIndex = -1;
            for (var i = 1; i < operands.Length; i++)
            {
                if (operands[i] is not { Type: ArmOperandType.Register, Register.Name: { } name }
                    || GetArmRegisterIndex(name) is not { } registerIndex
                    || registerIndex is 13 or 15
                    || registerIndex <= previousIndex)
                    return false;

                registerNames.Add((name, registerIndex));
                previousIndex = registerIndex;
            }

            if (registerNames.Count == 0)
                return false;

            var baseIsTransferred = registerNames.Any(entry => entry.Index == baseIndex.Value);
            // AAPCS code observed in the Free Fire 1.62.2 recovery uses non-writeback
            // LDM/STM with the base register also present in the list. Snapshotting the
            // original base makes those forms well-defined. Writeback plus a transferred
            // base is architecturally constrained/unpredictable, so leave it explicit.
            if (details.WriteBack && baseIsTransferred)
                return false;

            var byteCount = checked(registerNames.Count * 4);
            var firstOffset = instruction.Id switch
            {
                ArmInstructionId.ARM_INS_LDMIB or ArmInstructionId.ARM_INS_STMIB => 4,
                ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_STMDA => 4 - byteCount,
                ArmInstructionId.ARM_INS_LDMDB or ArmInstructionId.ARM_INS_STMDB => -byteCount,
                _ => 0
            };

            var baseRegister = Reg(baseName);
            var baseSnapshot = Reg("armBlockTransferBase" + _result.Count);
            Move(baseSnapshot, baseRegister);

            for (var i = 0; i < registerNames.Count; i++)
            {
                var transferRegister = Reg(registerNames[i].Name);
                var address = new MemoryOperand(baseSnapshot, addend: firstOffset + i * 4);
                var transfer = load
                    ? Move(transferRegister, address)
                    : Add(OpCode.Move, address, transferRegister);
                transfer.MemoryAccessSize = 4;
                transfer.OperandWidth = 32;
            }

            if (details.WriteBack)
            {
                var decrement = instruction.Id is ArmInstructionId.ARM_INS_LDMDA or ArmInstructionId.ARM_INS_STMDA
                    or ArmInstructionId.ARM_INS_LDMDB or ArmInstructionId.ARM_INS_STMDB;
                Integer(decrement ? OpCode.Subtract : OpCode.Add,
                    baseRegister, baseSnapshot, new Immediate(byteCount));
            }

            return true;
        }

        private bool LiftVmovCoreRegisterPair(ArmInstruction instruction)
        {
            var operands = instruction.Details.Operands;
            if (operands.Length != 3
                || operands.Any(operand => operand.Type != ArmOperandType.Register))
                return false;

            var firstName = operands[0].Register.Name;
            var secondName = operands[1].Register.Name;
            var thirdName = operands[2].Register.Name;
            var uint64Type = method.AppContext.SystemTypes.SystemUInt64Type;

            // VMOV Dd, Rt, Rt2 transfers the exact 64 register bits from an
            // even/odd ARM core-register pair into one VFP D register.
            if (firstName.StartsWith("d", StringComparison.Ordinal)
                && IsAdjacentCoreRegisterPair(secondName, thirdName))
            {
                Add(OpCode.PackInt64, Reg(firstName), uint64Type,
                    Reg(secondName), Reg(thirdName)).OperandWidth = 64;
                return true;
            }

            // Reverse transfer: VMOV Rt, Rt2, Dd extracts the low and high
            // words without converting the 64-bit payload numerically.
            if (thirdName.StartsWith("d", StringComparison.Ordinal)
                && IsAdjacentCoreRegisterPair(firstName, secondName))
            {
                Add(OpCode.UnpackParameterWord, Reg(firstName), Reg(thirdName), new Immediate(0)).OperandWidth = 32;
                Add(OpCode.UnpackParameterWord, Reg(secondName), Reg(thirdName), new Immediate(4)).OperandWidth = 32;
                return true;
            }

            return false;
        }

        private static bool IsAdjacentCoreRegisterPair(string low, string high)
        {
            var lowIndex = GetArmRegisterIndex(low);
            var highIndex = GetArmRegisterIndex(high);
            return lowIndex is >= 0 and <= 10
                && lowIndex.Value % 2 == 0
                && highIndex == lowIndex + 1;
        }

        private bool LiftDoublewordTransfer(ArmInstruction instruction)
        {
            var operands = instruction.Details.Operands;
            var load = instruction.Id == ArmInstructionId.ARM_INS_LDRD;
            if (operands.Length < 3
                || operands[0] is not { Type: ArmOperandType.Register, Register.Name: { } firstName }
                || operands[1] is not { Type: ArmOperandType.Register, Register.Name: { } secondName }
                || operands[2].Type != ArmOperandType.Memory)
                return false;

            var firstRegisterIndex = GetArmRegisterIndex(firstName);
            var secondRegisterIndex = GetArmRegisterIndex(secondName);
            if (firstRegisterIndex is null or < 0 or > 10
                || secondRegisterIndex != firstRegisterIndex + 1
                || firstRegisterIndex.Value % 2 != 0)
                return false;

            var memory = operands[2].Memory;
            var baseName = memory.Base?.Name;
            var indexName = memory.Index?.Name;
            if (baseName is null or "" or "invalid"
                || indexName is not (null or "" or "invalid"))
                return false;
            // Capstone reports a neutral scale of 1 on some literal ARMv7
            // memory operands even when there is no index register. With no
            // index, the scale field has no address-generation effect.

            var writeBack = instruction.Details.WriteBack;
            var pcRelative = baseName == "pc";
            // A32/Thumb LDRD literal forms read two adjacent words from the
            // architectural PC-relative address. PC writes and register-indexed
            // forms are not literal loads and remain outside this transform.
            if (pcRelative && (!load || writeBack))
                return false;
            var postIndexed = writeBack && operands.Length > 3;
            var postIndexedRegister = postIndexed
                && operands.Length == 4
                && operands[3].Type == ArmOperandType.Register
                && operands[3].ShiftOperation == ArmShiftOperation.Invalid;
            if (writeBack && (postIndexed
                    ? operands.Length != 4
                        || operands[3].Type != ArmOperandType.Immediate && !postIndexedRegister
                    : operands.Length != 3)
                || !writeBack && operands.Length != 3)
                return false;

            var displacement = (long)memory.Displacement;
            var writeBackDelta = postIndexed && !postIndexedRegister
                ? (long)operands[3].Immediate * (operands[3].IsSubtracted ? -1 : 1)
                : displacement;
            var accessOffset = postIndexed ? 0L : displacement;
            var baseIndex = GetArmRegisterIndex(baseName);
            // A32 LDRD permits Rn == Rt for pre/post-indexed forms, but Rn
            // must not equal Rt2 and Rm must differ from both destination registers.
            // The base snapshot below preserves the original address; writeback is
            // emitted after both loads, matching the architectural operation.
            // Free Fire 1.62.2 Player::UpdateBuffBehaivor contains:
            //   LDRD r0,r1,[r0],-r8
            //   LDRD r0,r1,[r0],-ip
            if (writeBack && load && baseName != "sp"
                && baseIndex == secondRegisterIndex)
                return false;
            if (load && postIndexedRegister)
            {
                var offsetRegisterIndex = GetArmRegisterIndex(operands[3].Register.Name);
                if (offsetRegisterIndex == firstRegisterIndex
                    || offsetRegisterIndex == secondRegisterIndex)
                    return false;
            }
            if (postIndexedRegister && baseName == "sp")
                return false;

            Register? postIndexOffset = null;
            if (postIndexedRegister)
            {
                var offsetSnapshot = Reg("armDoublewordWritebackOffset" + _result.Count);
                Move(offsetSnapshot, Reg(operands[3].Register.Name));
                postIndexOffset = offsetSnapshot;
            }

            Register? baseRegister = null;
            IOperand baseAddress;
            if (pcRelative)
            {
                // ARM state reads PC as instruction+8; Thumb state reads Align(instruction+4, 4).
                // Converting the literal to a constant address lets metadata/constant resolution
                // handle the two 32-bit words without fabricating a live PC register.
                var pc = _thumb
                    ? (instruction.Address + 4UL) & ~3UL
                    : instruction.Address + 8UL;
                baseAddress = new MemoryOperand(addend: checked((long)pc + accessOffset));
            }
            else if (baseName == "sp")
            {
                if (writeBack && !postIndexed)
                {
                    Add(OpCode.ShiftStack, new Immediate(writeBackDelta));
                    baseAddress = new StackOffset(0);
                }
                else
                {
                    baseAddress = new StackOffset(checked((int)accessOffset));
                }
            }
            else
            {
                baseRegister = Reg(baseName);
                var baseSnapshot = Reg("armDoublewordBase" + _result.Count);
                Move(baseSnapshot, baseRegister);
                baseAddress = new MemoryOperand(baseSnapshot, addend: accessOffset);
            }

            IOperand highAddress = baseAddress switch
            {
                StackOffset stack => new StackOffset(stack.Offset + 4),
                MemoryOperand memoryAddress => new MemoryOperand(memoryAddress.Base,
                    memoryAddress.Index, memoryAddress.Addend + 4, memoryAddress.Scale),
                _ => new MemoryOperand(baseAddress, addend: 4)
            };

            var firstRegister = Reg(firstName);
            var secondRegister = Reg(secondName);
            if (load)
            {
                var low = Move(firstRegister, baseAddress);
                low.MemoryAccessSize = 4;
                low.OperandWidth = 32;
                var high = Move(secondRegister, highAddress);
                high.MemoryAccessSize = 4;
                high.OperandWidth = 32;
            }
            else
            {
                var low = Add(OpCode.Move, baseAddress, firstRegister);
                low.MemoryAccessSize = 4;
                low.OperandWidth = 32;
                var high = Add(OpCode.Move, highAddress, secondRegister);
                high.MemoryAccessSize = 4;
                high.OperandWidth = 32;
            }

            if (writeBack)
            {
                if (baseName == "sp")
                {
                    if (postIndexed)
                        Add(OpCode.ShiftStack, new Immediate(writeBackDelta));
                }
                else
                {
                    var baseSnapshot = (Register)((MemoryOperand)baseAddress).Base!;
                    if (postIndexOffset != null)
                    {
                        Integer(operands[3].IsSubtracted ? OpCode.Subtract : OpCode.Add,
                            baseRegister.Value, baseSnapshot, postIndexOffset);
                    }
                    else
                    {
                        Integer(writeBackDelta < 0 ? OpCode.Subtract : OpCode.Add,
                            baseRegister.Value, baseSnapshot, new Immediate(checked((int)Math.Abs(writeBackDelta))));
                    }
                }
            }

            return true;
        }

        private bool TryLiftVfpStackTransfer(ArmInstruction instruction)
        {
            var push = instruction.Id == ArmInstructionId.ARM_INS_VPUSH;
            if (!push && instruction.Id != ArmInstructionId.ARM_INS_VPOP)
                return false;

            // VFP PUSH/POP is encoded as a contiguous S-register or D-register list.
            // Capstone exposes the list entries as individual register operands.
            // Do not reinterpret lanes, Q registers, or mixed-width lists as stack slots.
            var operands = instruction.Details.Operands;
            if (operands.Length == 0)
                return false;

            var registers = new List<Register>(operands.Length);
            var registerPrefix = '\0';
            var registerWidth = 0;
            var previousIndex = -2;

            foreach (var operand in operands)
            {
                if (operand.Type != ArmOperandType.Register || operand.NeonLane >= 0)
                    return false;

                var name = operand.Register.Name;
                if (name.Length < 2 || name[0] is not ('s' or 'd')
                    || !int.TryParse(name.Substring(1), out var index)
                    || index is < 0 or > 31)
                    return false;

                if (registerPrefix == '\0')
                {
                    registerPrefix = name[0];
                    registerWidth = registerPrefix == 'd' ? 8 : 4;
                }
                else if (name[0] != registerPrefix)
                {
                    return false;
                }

                if (index != previousIndex + 1 && previousIndex != -2)
                    return false;

                previousIndex = index;
                registers.Add(Reg(name));
            }

            var byteCount = checked(registers.Count * registerWidth);
            if (push)
                Add(OpCode.ShiftStack, new Immediate(-byteCount));

            for (var i = 0; i < registers.Count; i++)
            {
                Instruction transfer;
                var stackSlot = new StackOffset(i * registerWidth);
                if (push)
                    transfer = Add(OpCode.Move, stackSlot, registers[i]);
                else
                    transfer = Move(registers[i], stackSlot);

                transfer.MemoryAccessSize = registerWidth;
                transfer.OperandWidth = registerWidth * 8;
            }

            if (!push)
                Add(OpCode.ShiftStack, new Immediate(byteCount));

            return true;
        }

        private bool LiftMemory(ArmInstruction instruction, Register reg, IOperand? address, Func<int, IOperand?> readOperand)
        {
            if (address == null)
                return false;
            var id = instruction.Id;
            var ops = instruction.Details.Operands;
            var memory = ops[1].Memory;
            var baseName = memory.Base?.Name;
            var indexName = memory.Index?.Name;
            var writeback = instruction.Details.WriteBack;
            var indexedPreWriteback = writeback
                && id == ArmInstructionId.ARM_INS_LDRH
                && ops.Length == 2
                && baseName is not (null or "" or "invalid" or "sp")
                && indexName is not (null or "" or "invalid")
                && !ops[1].IsSubtracted
                && memory.LeftShit is >= 0 and <= 31
                && (GetArmRegisterIndex(baseName) != GetArmRegisterIndex(reg.Name));
            var postIndexedRegister = writeback
                && ops.Length == 3
                && ops[2].Type == ArmOperandType.Register
                && ops[2].ShiftOperation == ArmShiftOperation.Invalid;
            if (writeback && (baseName == null
                || indexName is not (null or "" or "invalid") && !indexedPreWriteback
                || ops.Length > 2 && ops[2].Type != ArmOperandType.Immediate && !postIndexedRegister))
                return false;
            var post = writeback && ops.Length > 2;
            var delta = post && !postIndexedRegister
                ? ops[2].Immediate * (ops[2].IsSubtracted ? -1 : 1)
                : memory.Displacement;
            if (postIndexedRegister && (baseName == "sp"
                || (id is ArmInstructionId.ARM_INS_LDR or ArmInstructionId.ARM_INS_LDRB
                    or ArmInstructionId.ARM_INS_LDRH or ArmInstructionId.ARM_INS_LDRSB
                    or ArmInstructionId.ARM_INS_LDRSH) && baseName == reg.Name))
                return false;

            Register? postIndexOffset = null;
            if (postIndexedRegister)
            {
                var offsetValue = readOperand(2);
                if (offsetValue == null) return false;
                var offsetSnapshot = Reg("armMemoryWritebackOffset" + _result.Count);
                Move(offsetSnapshot, offsetValue);
                postIndexOffset = offsetSnapshot;
            }
            if (writeback && baseName == "sp" && !post)
            {
                Add(OpCode.ShiftStack, new Immediate(delta));
                address = new StackOffset(0);
            }

            var load = id is ArmInstructionId.ARM_INS_LDR or ArmInstructionId.ARM_INS_LDRB or ArmInstructionId.ARM_INS_LDRH
                or ArmInstructionId.ARM_INS_LDRSB or ArmInstructionId.ARM_INS_LDRSH or ArmInstructionId.ARM_INS_VLDR;
            var width = id is ArmInstructionId.ARM_INS_LDRB or ArmInstructionId.ARM_INS_LDRSB or ArmInstructionId.ARM_INS_STRB ? 1
                : id is ArmInstructionId.ARM_INS_LDRH or ArmInstructionId.ARM_INS_LDRSH or ArmInstructionId.ARM_INS_STRH ? 2
                : reg.Name.StartsWith("d", StringComparison.Ordinal) ? 8 : 4;
            if (load && reg.Name == "pc")
            {
                if (baseName == "sp" && post && delta == 4)
                {
                    Add(OpCode.ShiftStack, new Immediate(delta));
                    Return();
                }
                else Add(OpCode.IndirectJump, address);
                return true;
            }

            if (!load)
            {
                var store = Add(OpCode.Move, address, reg);
                store.MemoryAccessSize = width;
                store.OperandWidth = width <= 2 ? 32 : width * 8;
            }
            else if (baseName == "pc" && indexName == null && address is MemoryOperand { IsConstant: true } literal
                && ReadConstant(literal.Addend, width, id == ArmInstructionId.ARM_INS_VLDR) is { } value)
            {
                Move(reg, value);
            }
            else if (id is ArmInstructionId.ARM_INS_LDRSB or ArmInstructionId.ARM_INS_LDRSH)
            {
                var narrow = Reg("armNarrowLoad");
                var narrowLoad = Move(narrow, address);
                narrowLoad.MemoryAccessSize = width;
                narrowLoad.OperandWidth = 32;
                Add(OpCode.Convert, reg, narrow, new NumericConversion(width == 1
                    ? NumericConversionKind.I32Extend8Signed : NumericConversionKind.I32Extend16Signed));
            }
            else
            {
                var nativeLoad = Move(reg, address);
                nativeLoad.MemoryAccessSize = width;
                nativeLoad.OperandWidth = width <= 2 ? 32 : width * 8;
                if (id == ArmInstructionId.ARM_INS_VLDR)
                    nativeLoad.AddOperands([new FloatingPointPrecision(width == 8)]);
            }

            if (writeback && baseName != null && (baseName != "sp" || post))
            {
                if (baseName == "sp")
                {
                    Add(OpCode.ShiftStack, new Immediate(delta));
                }
                else if (postIndexOffset != null)
                {
                    Integer(ops[2].IsSubtracted ? OpCode.Subtract : OpCode.Add,
                        Reg(baseName), Reg(baseName), postIndexOffset);
                }
                else if (indexedPreWriteback)
                {
                    // ARMv7 pre-indexed register writeback updates Rn by Rm<<shift
                    // after the memory access. The real 1.62.2 LDRH sample uses
                    // LDRH r2, [r5, r1]!, with distinct base/destination registers.
                    IOperand offset = Reg(indexName!);
                    var shift = memory.LeftShit;
                    if (shift != 0)
                    {
                        var scaledOffset = Reg("armLdrhWritebackOffset" + _result.Count);
                        Integer(OpCode.ShiftLeft, scaledOffset, offset, new Immediate(shift));
                        offset = scaledOffset;
                    }

                    if (delta != 0)
                    {
                        var combinedOffset = Reg("armLdrhWritebackCombined" + _result.Count);
                        Integer(OpCode.Add, combinedOffset, offset, new Immediate(delta));
                        offset = combinedOffset;
                    }

                    Integer(OpCode.Add, Reg(baseName), Reg(baseName), offset);
                }
                else
                {
                    Integer(OpCode.Add, Reg(baseName), Reg(baseName), new Immediate(delta));
                }
            }
            return true;
        }

        private IOperand? ReadOperand(ArmOperand operand, uint pc, bool updateCarryFlags = false)
        {
            if (operand.Type == ArmOperandType.Immediate) return new Immediate(operand.Immediate);
            if (operand.Type == ArmOperandType.FloatingPoint) return new FloatLiteral((float)operand.FloatingPoint);
            if (operand.Type == ArmOperandType.Register)
            {
                IOperand value = operand.Register.Name == "pc" ? new Immediate(pc) : Reg(operand.Register.Name);
                if (operand.ShiftOperation == ArmShiftOperation.Invalid) return value;

                var operation = operand.ShiftOperation;
                if (operation is ArmShiftOperation.ARM_SFT_RRX or ArmShiftOperation.ARM_SFT_RRX_REG)
                {
                    // RRX is (C : Rm[31:1]); the old carry must be read before
                    // the shifter carry-out overwrites it for an S-form instruction.
                    var low = Reg("armRrxLow" + _result.Count);
                    var high = Reg("armRrxHigh" + _result.Count);
                    var rrxResult = Reg("armRrxResult" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, low, value, new Immediate(1));
                    Integer(OpCode.ShiftLeft, high, Carry, new Immediate(31));
                    Integer(OpCode.Or, rrxResult, low, high);
                    if (updateCarryFlags)
                        Integer(OpCode.And, Carry, value, new Immediate(1));
                    return rrxResult;
                }

                if (operation is ArmShiftOperation.ARM_SFT_ROR or ArmShiftOperation.ARM_SFT_ROR_REG)
                {
                    IOperand rotateAmountOperand;
                    var registerShift = operation == ArmShiftOperation.ARM_SFT_ROR_REG;
                    Register? lowEightBits = null;
                    if (registerShift)
                    {
                        if (operand.ShiftRegister == null)
                            return null;
                        rotateAmountOperand = Reg(operand.ShiftRegister.Name);
                        var lowEightBitsRegister = Reg("armRorAmount8" + _result.Count);
                        lowEightBits = lowEightBitsRegister;
                        Integer(OpCode.And, lowEightBitsRegister, rotateAmountOperand, new Immediate(0xFF));
                    }
                    else
                    {
                        if (operand.ShiftValue < 0)
                            return null;
                        rotateAmountOperand = new Immediate(operand.ShiftValue);
                    }

                    var amount = Reg("armRorAmount" + _result.Count);
                    Integer(OpCode.And, amount, rotateAmountOperand, new Immediate(31));
                    var inverse = Reg("armRorInverse" + _result.Count);
                    Integer(OpCode.Subtract, inverse, new Immediate(32), amount);
                    Integer(OpCode.And, inverse, inverse, new Immediate(31));

                    var right = Reg("armRorRight" + _result.Count);
                    var left = Reg("armRorLeft" + _result.Count);
                    var shiftedResult = Reg("armRorResult" + _result.Count);
                    Integer(OpCode.ShiftRightUnsigned, right, value, amount);
                    Integer(OpCode.ShiftLeft, left, value, inverse);
                    Integer(OpCode.Or, shiftedResult, right, left);

                    if (updateCarryFlags)
                    {
                        var carryCandidate = Reg("armRorCarry" + _result.Count);
                        Integer(OpCode.ShiftRightUnsigned, carryCandidate, shiftedResult, new Immediate(31));
                        Integer(OpCode.And, carryCandidate, carryCandidate, new Immediate(1));
                        if (registerShift)
                        {
                            // A register-specified zero rotate leaves C unchanged. Any
                            // non-zero low byte updates C to bit 31 of the rotated value,
                            // including multiples of 32.
                            var hasRotation = Reg("armRorHasAmount" + _result.Count);
                            Add(OpCode.CheckNotEqual, hasRotation, lowEightBits!, new Immediate(0)).OperandWidth = 32;
                            Add(OpCode.Select, Carry, hasRotation, carryCandidate, Carry).OperandWidth = 32;
                        }
                        else if (operand.ShiftValue != 0)
                        {
                            Move(Carry, carryCandidate);
                        }
                    }
                    return shiftedResult;
                }

                var shift = operation switch
                {
                    ArmShiftOperation.ARM_SFT_LSL or ArmShiftOperation.ARM_SFT_LSL_REG => OpCode.ShiftLeft,
                    ArmShiftOperation.ARM_SFT_LSR or ArmShiftOperation.ARM_SFT_LSR_REG => OpCode.ShiftRightUnsigned,
                    ArmShiftOperation.ARM_SFT_ASR or ArmShiftOperation.ARM_SFT_ASR_REG => OpCode.ShiftRight,
                    _ => (OpCode?)null
                };
                if (shift == null) return null;

                IOperand shiftAmount;
                if (operation is ArmShiftOperation.ARM_SFT_ASR_REG
                    or ArmShiftOperation.ARM_SFT_LSL_REG
                    or ArmShiftOperation.ARM_SFT_LSR_REG)
                {
                    if (operand.ShiftRegister == null) return null;
                    shiftAmount = Reg(operand.ShiftRegister.Name);
                }
                else
                {
                    var immediateShift = operand.ShiftValue;
                    if (immediateShift < 0)
                        return null;

                    if (operation == ArmShiftOperation.ARM_SFT_LSR && immediateShift is 0 or 32)
                    {
                        var zero = Reg("armLsr32Result" + _result.Count);
                        Move(zero, new Immediate(0));
                        if (updateCarryFlags)
                        {
                            var carry = Reg("armLsr32Carry" + _result.Count);
                            Integer(OpCode.ShiftRightUnsigned, carry, value, new Immediate(31));
                            Integer(OpCode.And, Carry, carry, new Immediate(1));
                        }
                        return zero;
                    }

                    if (operation == ArmShiftOperation.ARM_SFT_ASR && immediateShift is 0 or 32)
                    {
                        var signFilled = Reg("armAsr32Result" + _result.Count);
                        Integer(OpCode.ShiftRight, signFilled, value, new Immediate(31));
                        if (updateCarryFlags)
                        {
                            var carry = Reg("armAsr32Carry" + _result.Count);
                            Integer(OpCode.ShiftRightUnsigned, carry, value, new Immediate(31));
                            Integer(OpCode.And, Carry, carry, new Immediate(1));
                        }
                        return signFilled;
                    }

                    if (immediateShift >= 32)
                        return null;
                    shiftAmount = new Immediate(immediateShift);
                }

                var shifted = Reg("armShift" + _result.Count);
                Integer(shift.Value, shifted, value, shiftAmount);
                if (updateCarryFlags && operation is ArmShiftOperation.ARM_SFT_LSL
                    or ArmShiftOperation.ARM_SFT_LSR or ArmShiftOperation.ARM_SFT_ASR)
                {
                    var amount = operand.ShiftValue;
                    if (amount > 0 && amount < 32)
                    {
                        var bitIndex = operation == ArmShiftOperation.ARM_SFT_LSL ? 32 - amount : amount - 1;
                        var carry = Reg("armShiftCarry" + _result.Count);
                        Integer(OpCode.ShiftRightUnsigned, carry, value, new Immediate(bitIndex));
                        Integer(OpCode.And, Carry, carry, new Immediate(1));
                    }
                }
                return shifted;
            }
            if (operand.Type != ArmOperandType.Memory) return null;

            var memory = operand.Memory;
            var baseName = memory.Base?.Name;
            var indexName = memory.Index?.Name;
            if (indexName is "invalid" or "") indexName = null;
            var scale = 0;
            if (indexName != null)
            {
                if (memory.Scale < 0 || operand.IsSubtracted
                    || operand.ShiftOperation is not (ArmShiftOperation.ARM_SFT_LSL or ArmShiftOperation.Invalid)
                    || operand.ShiftOperation != ArmShiftOperation.Invalid && operand.ShiftValue > 8)
                    return null;
                scale = operand.ShiftOperation == ArmShiftOperation.ARM_SFT_LSL
                    ? 1 << (int)operand.ShiftValue : 1 << memory.LeftShit;
            }
            uint? baseValue = baseName == "pc" ? pc
                : baseName != null && _constants.TryGetValue(baseName, out var known) ? known : null;
            if (baseValue is { } absolute)
            {
                if (indexName == null)
                    return new MemoryOperand(addend: unchecked(absolute + (uint)memory.Displacement));
                if (_constants.TryGetValue(indexName, out var index))
                    return new MemoryOperand(addend: unchecked(absolute + index * (uint)scale + (uint)memory.Displacement));

                // A PC-relative address with a runtime register index is a valid
                // effective address. Preserve the statically known PC+displacement
                // and retain the runtime index instead of rejecting the instruction.
                // This pattern is emitted by the ARMv7 IL2CPP metadata/GOT accessors
                // in Free Fire 1.62.2 (for example: ldr r0, [pc, r0]).
                return new MemoryOperand(
                    indexRegister: Reg(indexName),
                    addend: unchecked(absolute + (uint)memory.Displacement),
                    scale: scale);
            }
            if (baseName == "sp" && indexName == null) return new StackOffset(memory.Displacement);
            return baseName is null or "pc" or "invalid" ? null
                : new MemoryOperand(Reg(baseName), indexName == null ? null : Reg(indexName), memory.Displacement, scale);
        }
        private IOperand? ReadConstant(long address, int width, bool floating)
        {
            var binary = method.AppContext.Binary;
            if (!binary.TryMapVirtualAddressToRaw(unchecked((ulong)address), out var raw) || raw < 0 || raw > binary.RawLength - width)
                return null;
            var data = binary.GetRawBinaryContent().Slice((int)raw, width);
            if (width == 8 && floating)
                return new DoubleLiteral(BitConverter.Int64BitsToDouble(binary.IsLittleEndian
                    ? BinaryPrimitives.ReadInt64LittleEndian(data) : BinaryPrimitives.ReadInt64BigEndian(data)));
            if (width != 4) return null;
            var word = binary.IsLittleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(data) : BinaryPrimitives.ReadUInt32BigEndian(data);
            return floating ? new FloatLiteral(BitConverter.ToSingle(BitConverter.GetBytes(word), 0)) : new Immediate(word);
        }

        private void Call(ulong address)
        {
            // Free Fire 1.62.2 routes signed integer division through an ELF PLT/GOT
            // entry instead of an ARM SDIV instruction. A stale generic MethodInfo
            // can otherwise misidentify this PLT call as List<T>.get_Item. Rewrite it
            // only when the PLT bytes, R_ARM_RELATIVE GOT target and complete 220-byte
            // native __aeabi_idiv-style helper all match the pinned 2018/24.1 profile.
            if (TryLiftFreeFire1622PreloadSignedDivideModPlt(address)
                || TryLiftFreeFire1622SignedDividePlt(address))
                return;

            if (TryGetMethodCandidates(address, out var candidates, out var matchedAddress))
            {
                address = matchedAddress;
            }
            else
            {
                // Some IL2CPP call sites target a short ARM branch veneer rather than
                // the managed method pointer recorded in metadata. Resolve only a
                // recognised, bounded veneer chain, and only accept a final address
                // that is actually present in MethodsByAddress.
                var currentAddress = address;
                for (var hop = 0; hop < 4; hop++)
                {
                    if (!TryResolveArmLdrIpAddPcVeneer(currentAddress, out var nextAddress)
                        || nextAddress == currentAddress)
                        break;

                    currentAddress = nextAddress;
                    if (!TryGetMethodCandidates(currentAddress, out candidates, out matchedAddress))
                        continue;

                    address = matchedAddress;
                    break;
                }
            }

            var callee = candidates is { Count: 1 } ? candidates[0] : null;
            var call = callee?.IsVoid == true ? Add(OpCode.CallVoid, new Immediate((long)address))
                : Add(OpCode.Call, new Immediate((long)address), Reg("r0"));
            if (callee?.IsVoid == true) call.ImplicitDefinition = Reg("r0");
            // Preserve the complete raw AAPCS core-register bank. The method-aware resolver
            // runs before stack analysis for unique targets and after SSA for late targets.
            call.AddOperands(Convention.ResolveForUnmanaged(method.AppContext, address));
            InvalidateCall();
        }

        private bool TryLiftFreeFire1622SignedDividePlt(ulong address)
        {
            if (method.UnderlyingPointer != 0x01E24964
                || address != FreeFire1622SignedDividePltAddress
                || method.AppContext.MetadataVersion != 24.1f)
                return false;

            var binary = method.AppContext.Binary;
            if (!binary.IsLittleEndian
                || !TryReadArmV7Bytes(binary, address, FreeFire1622SignedDividePltBytes.Length, out var plt)
                || !TryReadArmV7Bytes(binary, FreeFire1622SignedDivideGotSlot, sizeof(uint), out var got)
                || !TryReadArmV7Bytes(binary, FreeFire1622SignedDivideTarget,
                    FreeFire1622SignedDivideBodyLength, out var body))
                return false;

            var gotTarget = BinaryPrimitives.ReadUInt32LittleEndian(got);
            if (!MatchesFreeFire1622SignedDividePltFingerprint(
                    method.UnderlyingPointer, _currentNativeInstructionAddress,
                    address, method.AppContext.MetadataVersion, plt, gotTarget, body))
                return false;

            // __aeabi_idiv AAPCS32 contract: signed numerator in r0, signed divisor
            // in r1, quotient returned in r0. The target body performs exactly that
            // operation; its zero-divisor path delegates to the runtime's idiv0 helper.
            Add(OpCode.Divide, Reg("r0"), Reg("r0"), Reg("r1")).OperandWidth = 32;
            InvalidateCall();
            return true;
        }

        private bool TryLiftFreeFire1622PreloadSignedDivideModPlt(ulong address)
        {
            if (method.UnderlyingPointer != 0x01F6641C
                || address != FreeFire1622PreloadDivModPltAddress
                || method.AppContext.MetadataVersion != 24.1f
                || _currentNativeInstructionAddress is not (0x01F668E0 or 0x01F66B30))
                return false;

            var binary = method.AppContext.Binary;
            if (!binary.IsLittleEndian
                || !TryReadArmV7Bytes(binary, address, FreeFire1622PreloadDivModPltBytes.Length, out var plt)
                || !TryReadArmV7Bytes(binary, FreeFire1622PreloadDivModGotSlot, sizeof(uint), out var got)
                || !TryReadArmV7Bytes(binary, FreeFire1622PreloadDivModTarget,
                    FreeFire1622PreloadDivModBodyLength, out var body)
                || !plt.AsSpan().SequenceEqual(FreeFire1622PreloadDivModPltBytes)
                || BinaryPrimitives.ReadUInt32LittleEndian(got) != FreeFire1622PreloadDivModTarget)
                return false;

            using var sha256 = SHA256.Create();
            var digest = BitConverter.ToString(sha256.ComputeHash(body))
                .Replace("-", string.Empty);
            if (!string.Equals(digest, FreeFire1622PreloadDivModBodySha256, StringComparison.Ordinal))
                return false;

            // The pinned helper consumes signed 64-bit numerator r0:r1 and
            // denominator r2:r3, returning quotient in r0:r1 and remainder in
            // r2:r3 (AAPCS32 __aeabi_ldivmod result pair). Rebuild both managed
            // results from the original inputs before writing either output pair.
            var int64Type = method.AppContext.SystemTypes.SystemInt64Type;
            var dividend = new LocalVariable($"preload_dividend_{_result.Count}",
                Reg($"preload_dividend_{_result.Count}"), int64Type);
            var divisor = new LocalVariable($"preload_divisor_{_result.Count}",
                Reg($"preload_divisor_{_result.Count}"), int64Type);
            var quotient = new LocalVariable($"preload_quotient_{_result.Count}",
                Reg($"preload_quotient_{_result.Count}"), int64Type);
            var remainder = new LocalVariable($"preload_remainder_{_result.Count}",
                Reg($"preload_remainder_{_result.Count}"), int64Type);

            Add(OpCode.PackInt64, dividend, int64Type, Reg("r0"), Reg("r1"));
            Add(OpCode.PackInt64, divisor, int64Type, Reg("r2"), Reg("r3"));
            Add(OpCode.Divide, quotient, dividend, divisor).OperandWidth = 64;
            Add(OpCode.Modulo, remainder, dividend, divisor).OperandWidth = 64;

            Add(OpCode.UnpackParameterWord, Reg("r0"), quotient, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.UnpackParameterWord, Reg("r1"), quotient, new Immediate(4)).OperandWidth = 32;
            Add(OpCode.UnpackParameterWord, Reg("r2"), remainder, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.UnpackParameterWord, Reg("r3"), remainder, new Immediate(4)).OperandWidth = 32;

            InvalidateCall();
            return true;
        }

        private static bool TryReadArmV7Bytes(
            LibMC2IL.Il2CppBinary binary, ulong address, int length, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (length <= 0
                || !binary.TryMapVirtualAddressToRaw(address, out var raw)
                || raw < 0
                || raw > binary.RawLength - length
                || !binary.TryMapVirtualAddressToRaw(address + (ulong)length - 1, out var rawLast)
                || rawLast != raw + length - 1)
                return false;

            bytes = binary.GetRawBinaryContent().Slice((int)raw, length).ToArray();
            return true;
        }

        private bool TryGetMethodCandidates(
            ulong requestedAddress,
            out List<MethodAnalysisContext>? candidates,
            out ulong matchedAddress)
        {
            if (method.AppContext.MethodsByAddress.TryGetValue(requestedAddress, out candidates))
            {
                matchedAddress = requestedAddress;
                return true;
            }

            matchedAddress = requestedAddress & ~1UL;
            return method.AppContext.MethodsByAddress.TryGetValue(matchedAddress, out candidates);
        }

        private bool TryResolveArmLdrIpAddPcVeneer(ulong address, out ulong targetAddress)
        {
            targetAddress = 0;
            if ((address & 3UL) != 0 || address > ulong.MaxValue - 11)
                return false;

            var binary = method.AppContext.Binary;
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

        private void IndirectTailBranch(IOperand target)
        {
            Add(OpCode.IndirectJump, target, Reg("r0"))
                .AddOperands(Convention.ResolveForUnmanaged(method.AppContext, 0));
        }

        private void InvalidateCall()
        {
            foreach (var name in new[] { "r0", "r1", "r2", "r3", "ip", "lr" }) _constants.Remove(name);
        }

        private void Return()
        {
            if (method.IsVoid)
            {
                Add(OpCode.Return);
            }
            else if (method.ReturnType.FullName is "System.Int64" or "System.UInt64" or "System.Double")
            {
                // Android ARMv7 AAPCS returns a 64-bit scalar in r0:r1. Build the
                // managed value from both words instead of reading r0 as a truncated scalar.
                var value = Reg($"returnPair_{_result.Count}");
                Add(OpCode.PackInt64, value, method.ReturnType, Reg("r0"), Reg("r1"));
                Add(OpCode.Return, value);
            }
            else
            {
                Add(OpCode.Return, Convention.ReturnValueOperand(method));
            }
            _constants.Clear();
        }

        private void Branch(long address, IOperand? condition)
        {
            var branch = condition == null ? Add(OpCode.Jump, new Immediate(address))
                : Add(OpCode.ConditionalJump, new Immediate(address), condition);
            _branches.Add((branch, address));
        }

        private void LogicalFlags(IOperand value)
        {
            Add(OpCode.CheckEqual, Zero, value, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.CheckLess, Negative, value, new Immediate(0)).OperandWidth = 32;
        }

        private void ArithmeticFlags(IOperand left, IOperand right, bool subtract)
        {
            var result = Reg("TEMP1");
            Integer(subtract ? OpCode.Subtract : OpCode.Add, result, left, right);
            var xor1 = Reg("armFlagXor1");
            var xor2 = Reg("armFlagXor2");
            var overflow = Reg("armFlagOverflow");
            Integer(OpCode.Xor, xor1, left, subtract ? right : result);
            Integer(OpCode.Xor, xor2, subtract ? left : right, result);
            Integer(OpCode.And, overflow, xor1, xor2);
            Add(OpCode.CheckLess, Negative, result, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.CheckLess, Overflow, overflow, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.CheckEqual, Zero, result, new Immediate(0)).OperandWidth = 32;
            if (subtract)
                Add(OpCode.CheckGreaterOrEqualUnsigned, Carry, left, right).OperandWidth = 32;
            else Add(OpCode.CheckLessUnsigned, Carry, result, left).OperandWidth = 32;
        }

        private void LiftAddWithCarry(
            Register destination,
            IOperand left,
            IOperand right,
            bool subtract,
            bool updateFlags)
        {
            // AAPSR.C is a one-bit predicate: ADC adds C; SBC/RSC subtract 1-C.
            // Select converts that predicate to an integer 0/1 without treating it
            // as a signed or pointer value.
            var temporaryIndex = _result.Count;
            var carryWord = Reg("armCarryWord" + temporaryIndex);
            Add(OpCode.Select, carryWord, Carry,
                new Immediate(subtract ? 0 : 1),
                new Immediate(subtract ? 1 : 0)).OperandWidth = 32;

            var partial = Reg("armCarryPartial" + temporaryIndex);
            var value = Reg("armCarryResult" + temporaryIndex);
            var arithmetic = subtract ? OpCode.Subtract : OpCode.Add;
            Integer(arithmetic, partial, left, right);
            Integer(arithmetic, value, partial, carryWord);
            Move(destination, value).OperandWidth = 32;

            if (!updateFlags)
                return;

            var leftRightXor = Reg("armCarryLeftRightXor" + temporaryIndex);
            var leftResultXor = Reg("armCarryLeftResultXor" + temporaryIndex);
            var overflowBits = Reg("armCarryOverflowBits" + temporaryIndex);
            Integer(OpCode.Xor, leftRightXor, left, right);
            Integer(OpCode.Xor, leftResultXor, left, value);

            if (subtract)
            {
                Integer(OpCode.And, overflowBits, leftRightXor, leftResultXor);
                var noBorrowBeforeCarry = Reg("armCarryNoBorrow1" + temporaryIndex);
                var noBorrowAfterCarry = Reg("armCarryNoBorrow2" + temporaryIndex);
                Add(OpCode.CheckGreaterOrEqualUnsigned, noBorrowBeforeCarry, left, right).OperandWidth = 32;
                Add(OpCode.CheckGreaterOrEqualUnsigned, noBorrowAfterCarry, partial, carryWord).OperandWidth = 32;
                Add(OpCode.And, Carry, noBorrowBeforeCarry, noBorrowAfterCarry);
            }
            else
            {
                var sameSign = Reg("armCarrySameSign" + temporaryIndex);
                Add(OpCode.Not, sameSign, leftRightXor);
                Integer(OpCode.And, overflowBits, sameSign, leftResultXor);
                var carryFromFirstAdd = Reg("armCarryOut1" + temporaryIndex);
                var carryFromSecondAdd = Reg("armCarryOut2" + temporaryIndex);
                Add(OpCode.CheckLessUnsigned, carryFromFirstAdd, partial, left).OperandWidth = 32;
                Add(OpCode.CheckLessUnsigned, carryFromSecondAdd, value, partial).OperandWidth = 32;
                Add(OpCode.Or, Carry, carryFromFirstAdd, carryFromSecondAdd);
            }

            Add(OpCode.CheckLess, Negative, value, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.CheckEqual, Zero, value, new Immediate(0)).OperandWidth = 32;
            Add(OpCode.CheckLess, Overflow, overflowBits, new Immediate(0)).OperandWidth = 32;
        }

        private void FloatFlags(IOperand left, IOperand right, bool wide)
        {
            var precision = new FloatingPointPrecision(wide);
            Add(OpCode.CheckEqual, Zero, left, right, precision);
            Add(OpCode.CheckLess, Negative, left, right, precision);
            Add(OpCode.CheckGreaterOrEqualUnsigned, Carry, left, right, precision);
            var leftNaN = Reg("armLeftNaN");
            var rightNaN = Reg("armRightNaN");
            Add(OpCode.CheckNotEqual, leftNaN, left, left, precision);
            Add(OpCode.CheckNotEqual, rightNaN, right, right, precision);
            Add(OpCode.Or, Overflow, leftNaN, rightNaN);
        }

        private IOperand Condition(ArmConditionCode condition)
        {
            IOperand SignedLess() => Not(Combine(OpCode.CheckEqual, Negative, Overflow));
            return condition switch
            {
                ArmConditionCode.ARM_CC_EQ => Zero,
                ArmConditionCode.ARM_CC_NE => Not(Zero),
                ArmConditionCode.ARM_CC_HS => Carry,
                ArmConditionCode.ARM_CC_LO => Not(Carry),
                ArmConditionCode.ARM_CC_MI => Negative,
                ArmConditionCode.ARM_CC_PL => Not(Negative),
                ArmConditionCode.ARM_CC_VS => Overflow,
                ArmConditionCode.ARM_CC_VC => Not(Overflow),
                ArmConditionCode.ARM_CC_HI => Combine(OpCode.And, Carry, Not(Zero)),
                ArmConditionCode.ARM_CC_LS => Combine(OpCode.Or, Not(Carry), Zero),
                ArmConditionCode.ARM_CC_LT => SignedLess(),
                ArmConditionCode.ARM_CC_GE => Combine(OpCode.CheckEqual, Negative, Overflow),
                ArmConditionCode.ARM_CC_GT => Combine(OpCode.And, Combine(OpCode.CheckEqual, Negative, Overflow), Not(Zero)),
                ArmConditionCode.ARM_CC_LE => Combine(OpCode.Or, SignedLess(), Zero),
                _ => new Immediate(1)
            };
        }

        private Register Not(IOperand source)
        {
            var result = Reg("armCondition" + _result.Count);
            Add(OpCode.Not, result, source);
            return result;
        }

        private Register Combine(OpCode code, IOperand left, IOperand right)
        {
            var result = Reg("armCondition" + _result.Count);
            Add(code, result, left, right);
            return result;
        }

        private Instruction Move(Register destination, IOperand source)
        {
            var constant = Constant(source);
            var instruction = Add(OpCode.Move, destination, source);
            if (constant is { } value) _constants[destination.Name] = value;
            return instruction;
        }

        private void Integer(OpCode op, Register destination, IOperand left, IOperand right)
        {
            if (Constant(left) is { } a && Constant(right) is { } b && op is OpCode.Add or OpCode.Subtract or OpCode.And or OpCode.Or or OpCode.Xor)
            {
                var result = op switch
                {
                    OpCode.Add => unchecked(a + b),
                    OpCode.Subtract => unchecked(a - b),
                    OpCode.And => a & b,
                    OpCode.Or => a | b,
                    _ => a ^ b,
                };
                Move(destination, new Immediate(result)).OperandWidth = 32;
                return;
            }
            Add(op, destination, left, right).OperandWidth = 32;
        }

        private Register ExtendUnsigned32To64(IOperand source)
        {
            var destination = Reg("armUnsignedExtend64_" + _result.Count);
            Add(
                OpCode.Convert,
                destination,
                source,
                new NumericConversion(NumericConversionKind.I64ExtendI32Unsigned));
            return destination;
        }

        private void Wrap64To32(Register destination, IOperand source)
        {
            Add(
                OpCode.Convert,
                destination,
                source,
                new NumericConversion(NumericConversionKind.U32WrapU64));
        }

        private uint? Constant(IOperand value) => value switch
        {
            Immediate immediate => unchecked((uint)immediate.Value),
            Register register when _constants.TryGetValue(register.Name, out var bits) => bits,
            _ => null
        };

        private Instruction Add(OpCode code, params IOperand[] operands)
        {
            var instruction = new Instruction(_result.Count, code, [.. operands]);
            _result.Add(instruction);
            if (instruction.Destination is Register reg) _constants.Remove(reg.Name);
            return instruction;
        }

        private void Unsupported(ArmInstruction instruction)
        {
            // Keep enough native evidence to build an instruction-coverage corpus. Mnemonics
            // alone are insufficient: ARM and Thumb encodings can share a mnemonic while
            // exposing different operand/flag/write-back semantics.
            var bytes = BitConverter.ToString(instruction.Bytes).Replace("-", string.Empty);
            Add(OpCode.NotImplemented, new StringLiteral(
                $"ARMv7[{instruction.Id}]: {instruction.Mnemonic} {instruction.Operand}; bytes={bytes}; address=0x{instruction.Address:X}"));
            _constants.Clear();
        }

        private static NumericConversionKind? Conversion(string mnemonic) => mnemonic switch
        {
            "vcvt.f32.s32" => NumericConversionKind.SignedInt32ToFloat32,
            "vcvt.f64.s32" => NumericConversionKind.SignedInt32ToFloat64,
            "vcvt.f32.u32" => NumericConversionKind.UnsignedInt32ToFloat32,
            "vcvt.f64.u32" => NumericConversionKind.UnsignedInt32ToFloat64,
            "vcvt.f32.f64" => NumericConversionKind.Float64ToFloat32,
            "vcvt.f64.f32" => NumericConversionKind.Float32ToFloat64,
            "vcvt.s32.f32" => NumericConversionKind.Float32ToInt32Signed,
            "vcvt.s32.f64" => NumericConversionKind.Float64ToInt32Signed,
            "vcvt.u32.f32" => NumericConversionKind.Float32ToInt32Unsigned,
            "vcvt.u32.f64" => NumericConversionKind.Float64ToInt32Unsigned,
            _ => null
        };
    }
}
