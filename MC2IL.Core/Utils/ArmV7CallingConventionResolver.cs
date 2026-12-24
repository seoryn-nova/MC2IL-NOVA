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
        && ArgumentSizeBytes(type) > 4;

    protected override (string[] Integer, string[] Float) RawRegisters(ApplicationAnalysisContext app) => (CoreRegisters, []);
    public override IOperand[] ResolveForManaged(MethodAnalysisContext ctx) => Resolve(ctx, incoming: true);
    internal IOperand[] ResolveForCall(MethodAnalysisContext ctx)
    {
        var arguments = Resolve(ctx, incoming: false);
        var managedTypes = new List<TypeAnalysisContext?>();
        if (!ctx.IsStatic)
            managedTypes.Add(ctx.DeclaringType);
        managedTypes.AddRange(ctx.Parameters.Select(parameter => (TypeAnalysisContext?)parameter.ParameterType));

        for (var i = 0; i < managedTypes.Count && i < arguments.Length; i++)
        {
            var isValueTypeReceiver = !ctx.IsStatic && i == 0;
            if (!isValueTypeReceiver && !IsSingleWordArgument(managedTypes[i]))
                arguments[i] = new UnrecoveredCallArgument(managedTypes[i]!);
        }

        return arguments;
    }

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
        var managedArgumentCount = (resolved.IsStatic ? 0 : 1) + resolved.Parameters.Count;
        var nativeArguments = ResolveForCall(resolved);
        if (nativeArguments.Length != managedArgumentCount + 1)
            return; // ResolveForCall's final entry is the hidden MethodInfo*.

        var managedTypes = new List<TypeAnalysisContext?>(managedArgumentCount);
        if (!resolved.IsStatic)
            managedTypes.Add(resolved.DeclaringType);
        managedTypes.AddRange(resolved.Parameters.Select(parameter => (TypeAnalysisContext?)parameter.ParameterType));

        var originalOperands = new IOperand[call.Operands.Count];
        for (var i = 0; i < originalOperands.Length; i++)
            originalOperands[i] = call.Operands[i];
        var operands = new List<IOperand>(argBase + managedArgumentCount);
        for (var i = 0; i < argBase; i++)
            operands.Add(originalOperands[i]);

        for (var i = 0; i < managedArgumentCount; i++)
        {
            var expectedType = managedTypes[i];
            switch (nativeArguments[i])
            {
                case Register register:
                {
                    // A value-type receiver is passed by address; ordinary parameters,
                    // however, must fit in one word until pair/aggregate reconstruction exists.
                    var isValueTypeReceiver = !resolved.IsStatic && i == 0;
                    if (!isValueTypeReceiver && !IsSingleWordArgument(expectedType))
                    {
                        operands.Add(new UnrecoveredCallArgument(expectedType!));
                        break;
                    }

                    var registerIndex = Array.IndexOf(CoreRegisters, register.Name);
                    if (registerIndex < 0)
                        return;
                    operands.Add(originalOperands[argBase + registerIndex]);
                    break;
                }
                case UnrecoveredCallArgument missingArgument:
                    operands.Add(missingArgument);
                    break;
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
                        && operandIndex >= 0 && operandIndex < originalOperands.Length
                        && IsDefinitelyInitialized(originalOperands[operandIndex], caller, []))
                    {
                        operands.Add(originalOperands[operandIndex]);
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

        call.SetOperands(operands);
        call.CapturedStackArgumentOperandIndices.Clear();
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

        var size = TypeSizes.UnboxedSize(type, 4);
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
            var bytes = paired ? 8 : ArgumentSizeBytes(type);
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
