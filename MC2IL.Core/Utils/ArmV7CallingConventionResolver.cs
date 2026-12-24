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

    public override void RemapRawArguments(Instruction call, MethodAnalysisContext resolved, MethodAnalysisContext caller)
    {
        var trace = string.Equals(
                Environment.GetEnvironmentVariable("MC2IL_TRACE_ARMV7_CALL_ARGUMENTS"),
                "1",
                StringComparison.Ordinal)
            && caller.DeclaringType?.FullName == "COW.RoomCreateRuleDataManager"
            && caller.Name is "GetFirstMapConfig" or "GetMapConfigIDListByRoomType"
            && (resolved.Name is "ContainsKey" or "get_Item");

        var hasRawLayout = HasRawArgumentLayout(call, caller.AppContext);
        if (trace)
        {
            var before = string.Join(" | ", call.Operands.Select((operand, index) =>
                $"{index}:{operand.GetType().Name}:{operand}"));
            Console.WriteLine(
                $"[ARMV7_CALL_ARGUMENT_TRACE] phase=before caller={caller.FullNameWithSignature} " +
                $"callee={resolved.FullNameWithSignature} opcode={call.OpCode} " +
                $"argBase={ArgBase(call)} expectedRawLayout={hasRawLayout} " +
                $"operandCount={call.Operands.Count} operands=[{before}]");
        }

        if (!hasRawLayout)
        {
            if (trace)
                Console.WriteLine("[ARMV7_CALL_ARGUMENT_TRACE] result=SKIPPED_RAW_LAYOUT_MISMATCH");
            return;
        }

        // ARMv7 Android uses base AAPCS: floating-point parameters also occupy
        // core argument registers (r0-r3). The generic resolver separates float
        // parameters into a VFP register bank, which is empty for this ABI and
        // incorrectly marks even a first float argument as an unrecovered stack
        // argument. Resolve the signature with the ARMv7 slot allocator instead.
        var expectedTypes = new List<TypeAnalysisContext?>();
        if (!resolved.IsStatic)
            expectedTypes.Add(resolved.DeclaringType);
        foreach (var parameter in resolved.Parameters)
            expectedTypes.Add(parameter.ParameterType);
        expectedTypes.Add(null); // Hidden MethodInfo* argument.

        var resolvedArguments = ResolveForCall(resolved);
        if (resolvedArguments.Length != expectedTypes.Count)
        {
            if (trace)
                Console.WriteLine(
                    $"[ARMV7_CALL_ARGUMENT_TRACE] result=SKIPPED_SIGNATURE_LAYOUT_MISMATCH " +
                    $"resolvedArguments={resolvedArguments.Length} expectedTypes={expectedTypes.Count}");
            return;
        }

        var argBase = ArgBase(call);
        var remapped = new List<IOperand>(argBase + resolvedArguments.Length);
        for (var i = 0; i < argBase; i++)
            remapped.Add(call.Operands[i]);

        for (var i = 0; i < resolvedArguments.Length; i++)
        {
            switch (resolvedArguments[i])
            {
                case Register register:
                {
                    var registerIndex = Array.IndexOf(CoreRegisters, register.Name);
                    if (registerIndex < 0)
                    {
                        if (trace)
                            Console.WriteLine(
                                $"[ARMV7_CALL_ARGUMENT_TRACE] result=SKIPPED_UNKNOWN_REGISTER " +
                                $"register={register.Name} argumentIndex={i}");
                        return;
                    }

                    remapped.Add(call.Operands[argBase + registerIndex]);
                    break;
                }
                case StackOffset:
                    if (expectedTypes[i] is { } expectedType)
                        remapped.Add(new UnrecoveredCallArgument(expectedType));
                    break;
                default:
                    if (trace)
                        Console.WriteLine(
                            $"[ARMV7_CALL_ARGUMENT_TRACE] result=SKIPPED_UNSUPPORTED_OPERAND " +
                            $"argumentIndex={i} operand={resolvedArguments[i]}");
                    return;
            }
        }

        call.SetOperands(remapped);

        if (trace)
        {
            var after = string.Join(" | ", call.Operands.Select((operand, index) =>
                $"{index}:{operand.GetType().Name}:{operand}"));
            Console.WriteLine(
                $"[ARMV7_CALL_ARGUMENT_TRACE] result=REMAPPED caller={caller.FullName} " +
                $"callee={resolved.FullName} opcode={call.OpCode} " +
                $"operandCount={call.Operands.Count} operands=[{after}]");
        }
    }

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
