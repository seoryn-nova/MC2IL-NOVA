using System;
using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Utils;

// Android armeabi-v7a uses base AAPCS for calls even when the body uses VFP.
internal sealed class ArmV7CallingConventionResolver : BaseCallingConventionResolver
{
    private static readonly string[] CoreRegisters = ["r0", "r1", "r2", "r3"];
    public override Register ReturnRegister(MethodAnalysisContext ctx) => new(null, "r0");
    public override Register? HiddenReturnBufferRegister(MethodAnalysisContext ctx) => ReturnsViaHiddenBuffer(ctx) ? ReturnRegister(ctx) : null;
    public override bool ReturnsViaHiddenBuffer(MethodAnalysisContext ctx) =>
        !ctx.IsVoid && ctx.ReturnType is { IsValueType: true, IsEnumType: false } type
        && !IsFloatingPoint(type) && type.FullName is not ("System.Int64" or "System.UInt64")
        && TypeSizes.UnboxedSize(type, 4) > 4;

    protected override (string[] Integer, string[] Float) RawRegisters(ApplicationAnalysisContext app) => (CoreRegisters, []);
    public override IOperand[] ResolveForManaged(MethodAnalysisContext ctx) => Resolve(ctx, incoming: true);
    internal IOperand[] ResolveForCall(MethodAnalysisContext ctx) => Resolve(ctx, incoming: false);

    // An unresolved/ambiguous ARMv7 call initially preserves r0-r3 only. Capture
    // every outgoing stack word used by any candidate so StackAnalyzer can turn
    // these offsets into the caller's real stack locals before the target resolves.
    internal static IOperand[] GetRawStackArgumentCaptureSlots(IEnumerable<MethodAnalysisContext> candidates)
    {
        var resolver = new ArmV7CallingConventionResolver();
        var maximumOffset = candidates
            .SelectMany(resolver.ResolveForCall)
            .OfType<StackOffset>()
            .Where(offset => offset.Offset >= 0)
            .Select(offset => offset.Offset)
            .DefaultIfEmpty(-1)
            .Max();

        if (maximumOffset < 0)
            return [];

        var wordCount = maximumOffset / 4 + 1;
        return Enumerable.Range(0, wordCount)
            .Select(index => (IOperand)new StackOffset(index * 4))
            .ToArray();
    }

    public override void RemapRawArguments(Instruction call, MethodAnalysisContext resolved, MethodAnalysisContext caller)
    {
        var argumentBase = call.OpCode == OpCode.CallVoid ? 1 : 2;
        if (call.Operands.Count < argumentBase + CoreRegisters.Length)
        {
            base.RemapRawArguments(call, resolved, caller);
            return;
        }

        for (var i = 0; i < CoreRegisters.Length; i++)
        {
            if (GetRegisterName(call.Operands[argumentBase + i]) != CoreRegisters[i])
            {
                base.RemapRawArguments(call, resolved, caller);
                return;
            }
        }

        var locations = ResolveForCall(resolved);
        var stackOffsets = locations.OfType<StackOffset>()
            .Where(offset => offset.Offset >= 0)
            .Select(offset => offset.Offset)
            .Distinct()
            .OrderBy(offset => offset)
            .ToArray();

        if (stackOffsets.Length == 0)
        {
            base.RemapRawArguments(call, resolved, caller);
            return;
        }

        var maximumOffset = stackOffsets[^1];
        var stackWordCount = maximumOffset / 4 + 1;
        var suppliedArgumentCount = call.Operands.Count - argumentBase;

        // A directly resolved call already contains only the actual ABI stack
        // arguments. When alignment creates holes, its sparse argument count is
        // smaller than the word capture count; leave that already-correct layout
        // untouched. Ambiguous calls carry the full contiguous word capture.
        if (suppliedArgumentCount == locations.Length && stackOffsets.Length < stackWordCount)
            return;

        var rawStackWords = call.Operands.Skip(argumentBase + CoreRegisters.Length).ToArray();
        if (rawStackWords.Length == 0)
        {
            base.RemapRawArguments(call, resolved, caller);
            return;
        }

        var managedArgumentCount = resolved.Parameters.Count + (resolved.IsStatic ? 0 : 1);
        var remapped = call.Operands.Take(argumentBase).ToList();

        for (var i = 0; i < managedArgumentCount; i++)
        {
            var expectedType = !resolved.IsStatic && i == 0
                ? resolved.DeclaringType
                : resolved.Parameters[i - (resolved.IsStatic ? 0 : 1)].ParameterType;
            var location = i < locations.Length ? locations[i] : null;

            IOperand argument = location switch
            {
                Register register when Array.IndexOf(CoreRegisters, register.Name) is var registerIndex
                    && registerIndex >= 0 => call.Operands[argumentBase + registerIndex],
                StackOffset stack when stack.Offset >= 0 && stack.Offset % 4 == 0
                    && stack.Offset / 4 < rawStackWords.Length => rawStackWords[stack.Offset / 4],
                _ => new UnrecoveredCallArgument(expectedType ?? resolved.AppContext.SystemTypes.SystemObjectType)
            };

            remapped.Add(argument);
        }

        // The trailing MethodInfo* slot is runtime-only and is not part of the
        // managed method signature, so it is intentionally not copied to the call.
        call.SetOperands(remapped);
    }

    private static string? GetRegisterName(IOperand operand) => operand switch
    {
        Register register => register.Name,
        LocalVariable { Register.Name: var name } => name,
        _ => null
    };

    private IOperand[] Resolve(MethodAnalysisContext ctx, bool incoming)
    {
        var result = new List<IOperand>();
        var next = ReturnsViaHiddenBuffer(ctx) ? 1 : 0;
        if (!ctx.IsStatic)
            Append(null);
        foreach (var parameter in ctx.Parameters)
            Append(parameter.ParameterType);
        Append(null); // MethodInfo*
        return result.ToArray();

        void Append(TypeAnalysisContext? type)
        {
            var paired = type?.FullName is "System.Double" or "System.Int64" or "System.UInt64";
            var bytes = paired ? 8 : type is { IsValueType: true, IsEnumType: false } ? TypeSizes.UnboxedSize(type, 4) : 4;
            if (paired)
                next = (next + 1) & ~1;
            var slot = next;
            next += (int)Math.Max(1, (bytes + 3) / 4);
            if (slot < CoreRegisters.Length)
                result.Add(new Register(null, CoreRegisters[slot]));
            else if (incoming)
                result.Add(new Register(null, $"stack_{(slot - CoreRegisters.Length) * 4:X}"));
            else
                result.Add(new StackOffset((slot - CoreRegisters.Length) * 4));
        }
    }
}
