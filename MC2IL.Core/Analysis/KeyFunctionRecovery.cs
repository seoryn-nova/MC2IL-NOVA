using System;
using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Il2CppApiFunctions;
using MC2IL.Core.Logging;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Analysis;

/// <summary>
/// Maps calls to KeyFunctionAddresses to their underlying IL opcodes. E.g. il2cpp_codegen_object_new => newobj.
/// Eventually will include box/unbox/throw/etc
/// </summary>
public static class KeyFunctionRecovery
{
    //All of these have the same params in the same order so we treat them as equal.
    private static readonly HashSet<string> ObjectNewFunctions =
    [
        "il2cpp_object_new",
        "il2cpp_vm_object_new",
        "il2cpp_codegen_object_new",
    ];

    //These all take the exception to throw as their only real argument.
    private static readonly HashSet<string> ArrayNewFunctions =
    [
        nameof(BaseKeyFunctionAddresses.il2cpp_array_new_specific),
        nameof(BaseKeyFunctionAddresses.il2cpp_vm_array_new_specific),
        nameof(BaseKeyFunctionAddresses.SzArrayNew),
    ];

    // Object::IsInst returns the original object when it is compatible with the target class,
    // or null otherwise. This is the same managed operation as CIL isinst.
    private static readonly HashSet<string> IsInstanceFunctions =
    [
        nameof(BaseKeyFunctionAddresses.il2cpp_vm_object_is_inst),
    ];

    private static readonly HashSet<string> RaiseExceptionFunctions =
    [
        nameof(BaseKeyFunctionAddresses.il2cpp_raise_exception),
        nameof(BaseKeyFunctionAddresses.il2cpp_vm_exception_raise),
        nameof(BaseKeyFunctionAddresses.il2cpp_codegen_raise_exception),
    ];

    //Both take the class to box as and a pointer to the value.
    private static readonly HashSet<string> BoxFunctions =
    [
        nameof(BaseKeyFunctionAddresses.il2cpp_value_box),
        nameof(BaseKeyFunctionAddresses.il2cpp_vm_object_box),
    ];

    public static void Run(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        var throwTopologyChanged = false;

        foreach (var instruction in cfg.Blocks.SelectMany(block => block.Instructions).ToList())
        {
            if (instruction.Operands is not [StringLiteral { Value: var keyFunction }, ..])
                continue;

            if (ObjectNewFunctions.Contains(keyFunction))
                RewriteObjectNew(instruction);
            else if (ArrayNewFunctions.Contains(keyFunction))
                RewriteArrayNew(instruction);
            else if (IsInstanceFunctions.Contains(keyFunction))
                RewriteIsInstance(instruction, method);
            else if (keyFunction == nameof(BaseKeyFunctionAddresses.il2cpp_codegen_write_barrier))
                RemoveWriteBarrier(instruction);
            else if (RaiseExceptionFunctions.Contains(keyFunction))
            {
                RewriteRaiseException(instruction);
                if (instruction.OpCode == OpCode.Throw)
                {
                    cfg.MarkThrowAsTerminator(instruction);
                    throwTopologyChanged = true;
                }
            }
            else if (BoxFunctions.Contains(keyFunction))
                RewriteBox(instruction);
            else if (keyFunction == nameof(BaseKeyFunctionAddresses.il2cpp_vm_reflection_get_type_object))
                RewriteTypeObject(instruction);
            else if (keyFunction == nameof(BaseKeyFunctionAddresses.InternalCalls_Resolve))
                RewriteInternalCallResolve(instruction, method);
        }

        // Run after key-function lowering: SZArrayNew calls in the original ISIL
        // have only now become typed NewArr producers, so the exact producer proof
        // can be evaluated without widening the accepted source shapes.
        RewriteExactAllocatedArrayClassPointerLoads(method);

        if (throwTopologyChanged)
            cfg.RemoveUnreachableBlocks();
    }

    private static void RemoveWriteBarrier(Instruction instruction)
    {
        instruction.OpCode = OpCode.Nop;
        instruction.SetOperands();
    }
    
    private static void RewriteRaiseException(Instruction instruction)
    {
        // A void call has no return value operand, so the exception is one slot earlier
        var exceptionIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;

        if (!instruction.IsCall || instruction.Operands.Count <= exceptionIndex)
            return;

        var exception = instruction.Operands[exceptionIndex];

        instruction.OpCode = OpCode.Throw;
        instruction.SetOperands(exception);
    }

    private static void RewriteBox(Instruction instruction)
    {
        // function name, result, class, address of value.
        if (instruction.OpCode != OpCode.Call || instruction.Operands is not [_, var result, TypeAnalysisContext boxedType, var value, ..])
            return;

        instruction.OpCode = OpCode.Box;
        instruction.SetOperands(result, boxedType, value);
    }

    private static void RewriteTypeObject(Instruction instruction)
    {
        if (instruction.OpCode != OpCode.Call || instruction.Operands is not [_, var result, TypeAnalysisContext type, ..])
            return;

        instruction.OpCode = OpCode.Move;
        instruction.SetOperands(result, type);
    }

    private static void RewriteInternalCallResolve(Instruction instruction, MethodAnalysisContext method)
    {
        if (instruction.OpCode != OpCode.Call || instruction.Operands is not [_, var result, Immediate nameAddress, ..])
            return;

        if (ThrowHelperRecovery.ReadCStringAtVirtualAddress(method.AppContext, nameAddress.UnsignedValue, 256) is not { } name)
            return;

        if (ResolveInternalCallName(method.AppContext, name) is not { DeclaringType.DeclaringAssembly: { } assembly } resolved)
            return;

        var pointer = new RuntimeMethodInfoAnalysisContext(resolved, assembly);

        instruction.OpCode = OpCode.Move;
        instruction.SetOperands(result, pointer);

        RewriteCachedPointerLoads(method, result, pointer);
    }

    private static void RewriteCachedPointerLoads(MethodAnalysisContext method, IOperand result, RuntimeMethodInfoAnalysisContext pointer)
    {
        var instructions = method.ControlFlowGraph!.Instructions;
        var cache = instructions
            .Where(i => i is { OpCode: OpCode.Move, Operands: [MemoryOperand { IsConstant: true }, _] })
            .Where(i => ReferenceEquals(i.Operands[1], result))
            .Select(i => ((MemoryOperand)i.Operands[0]).Addend)
            .Distinct()
            .ToList();

        if (cache.Count != 1)
            return;

        foreach (var instruction in instructions)
        {
            if (instruction is { OpCode: OpCode.Move, Operands: [LocalVariable destination, MemoryOperand { IsConstant: true } load] }
                && load.Addend == cache[0])
                instruction.SetOperands(destination, pointer);
        }
    }

    internal static MethodAnalysisContext? ResolveInternalCallName(ApplicationAnalysisContext appContext, string name)
    {
        var separator = name.IndexOf("::", StringComparison.Ordinal);

        if (separator < 0)
            return null;

        var typeName = name[..separator];
        var signature = name[(separator + 2)..];
        var parenthesis = signature.IndexOf('(');
        var methodName = parenthesis < 0 ? signature : signature[..parenthesis];

        if (appContext.LibMC2ILContext.ReflectionCache.GetTypeByFullName(typeName) is not { } typeDefinition
            || appContext.ResolveContextForType(typeDefinition) is not { } type)
            return null;

        var candidates = type.Methods.Where(m => m.Name == methodName).ToList();

        if (candidates.Count <= 1)
            return candidates.FirstOrDefault();

        // Overloaded, so fall back on the parameter list in the name
        var parameters = parenthesis < 0 ? "" : signature[(parenthesis + 1)..].TrimEnd(')');
        var count = parameters.Length == 0 ? 0 : parameters.Split(',').Length;

        var byParameterCount = candidates.Where(m => m.Parameters.Count == count).ToList();

        return byParameterCount.Count == 1 ? byParameterCount[0] : null;
    }

    private static void RewriteIsInstance(Instruction instruction, MethodAnalysisContext method)
    {
        // Native Object::IsInst takes the candidate object and its target Il2CppClass.
        // Preserve the managed target type; an Il2CppClass* itself is not a CIL type.
        if (instruction.OpCode != OpCode.Call
            || instruction.Operands is not [_, var result, var value, var targetClass, ..])
            return;

        var targetType = ResolveIsInstanceTargetType(method, targetClass);
        if (targetType == null)
            return;

        instruction.OpCode = OpCode.IsInstance;
        instruction.SetOperands(result, value, targetType);
    }

    private static void RewriteExactAllocatedArrayClassPointerLoads(MethodAnalysisContext method)
    {
        if (!method.AppContext.Binary.is32Bit || method.AppContext.MetadataVersion != 24.1f)
            return;

        var instructions = method.ControlFlowGraph!.Instructions;
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        var candidateLoads = 0;
        var exactArrayProducers = 0;
        var rewrittenLoads = 0;
        foreach (var instruction in instructions)
        {
            if (instruction is not
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable destination, MemoryOperand
                    {
                        Base: LocalVariable arrayObject,
                        Index: null,
                        Scale: 0,
                        Addend: 0
                    }]
                })
                continue;

            // A known non-pointer-width read is not an Il2CppClass* load. Some
            // lifted A32 LDR call paths leave the width unset, so accept null
            // only when the exact producer and zero-offset object-header proof
            // below independently identify the source as a freshly allocated
            // SZARRAY.
            if (instruction.MemoryAccessSize is not (null or 4))
                continue;

            candidateLoads++;
            var exactArrayType = ResolveExactAllocatedSzArrayType(
                arrayObject, definitions, new HashSet<LocalVariable>(), 8);
            if (exactArrayType == null)
            {
                if (method.FullName == "COW.COWGameEntry::Start"
                    && arrayObject.Type?.FullName == "System.String[]")
                {
                    var producer = definitions.TryGetValue(arrayObject, out var sourceDefinition)
                        ? $"{sourceDefinition.OpCode}: {string.Join(" | ", sourceDefinition.Operands)}"
                        : "<no unique local definition>";
                    Logger.WarnNewline(
                        $"[FFNOVA_ARRAY_CLASS_HEADER] rejected candidate local={arrayObject.Name}; " +
                        $"width={instruction.MemoryAccessSize?.ToString() ?? "unknown"}; " +
                        $"type={arrayObject.Type.FullName}; producer={producer}");
                }
                continue;
            }

            exactArrayProducers++;
            var runtimeClass = new RuntimeClassTypeAnalysisContext(
                exactArrayType, exactArrayType.DeclaringAssembly);
            destination.Type = runtimeClass;
            instruction.SetOperands(destination, runtimeClass);
            rewrittenLoads++;
        }

        if (method.FullName == "COW.COWGameEntry::Start")
        {
            Logger.InfoNewline(
                $"[FFNOVA_ARRAY_CLASS_HEADER] candidates={candidateLoads}; " +
                $"exactArrayProducers={exactArrayProducers}; rewritten={rewrittenLoads}");
        }
    }

    private static SzArrayTypeAnalysisContext? ResolveExactAllocatedSzArrayType(
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        HashSet<LocalVariable> visited,
        int remainingDepth)
    {
        if (remainingDepth <= 0 || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition))
            return null;

        if (definition is
            {
                OpCode: OpCode.NewArr,
                Operands: [LocalVariable newArrayResult, SzArrayTypeAnalysisContext arrayType, _]
            }
            && ReferenceEquals(newArrayResult, local))
            return arrayType;

        // In Unity 2018.4 ARMv7, the native SZArrayNew call can retain
        // additional ABI-only operands (rgctx/hidden arguments) after the
        // typed array class and length. KeyFunctionRecovery intentionally
        // refuses to rewrite that wider call shape yet, but its exact result
        // local and typed SZARRAY class still prove the allocation producer.
        // Accept only these named array allocators, only at operand 1's exact
        // result local, and only with a concrete SZARRAY type operand.
        if (definition is
            {
                OpCode: OpCode.Call,
                Operands:
                [
                    StringLiteral { Value: var allocatorName },
                    LocalVariable allocationResult,
                    SzArrayTypeAnalysisContext allocatedArrayType,
                    ..
                ]
            }
            && ArrayNewFunctions.Contains(allocatorName)
            && ReferenceEquals(allocationResult, local))
            return allocatedArrayType;

        // Follow only a direct SSA copy. A phi, field load, method result, or
        // widened object/array assignment is not sufficient proof of exact type.
        if (definition is
            {
                OpCode: OpCode.Move,
                Operands: [LocalVariable copyResult, LocalVariable source]
            }
            && ReferenceEquals(copyResult, local))
            return ResolveExactAllocatedSzArrayType(
                source, definitions, visited, remainingDepth - 1);

        return null;
    }

    private static TypeAnalysisContext? ResolveIsInstanceTargetType(
        MethodAnalysisContext method, IOperand targetClass)
    {
        // Some ARMv7 call sites pass a direct class-metadata value. Convert its
        // RuntimeClassType wrapper back to the managed type it represents.
        if (targetClass is RuntimeClassTypeAnalysisContext runtimeClass)
            return runtimeClass.RepresentedType;

        if (targetClass is TypeAnalysisContext directType)
            return directType;

        if (targetClass is not LocalVariable targetClassLocal)
            return null;

        if (targetClassLocal.Type is RuntimeClassTypeAnalysisContext localRuntimeClass)
            return localRuntimeClass.RepresentedType;
        if (targetClassLocal.Type is TypeAnalysisContext localDirectType)
            return localDirectType;

        // For array covariance checks, IL2CPP loads Il2CppClass::element_class
        // from offset 0x20 of the array's runtime class. The source local retains
        // the array's represented managed type, so this offset has a precise
        // managed meaning: the array element type.
        foreach (var definition in method.ControlFlowGraph!.Instructions)
        {
            if (definition.OpCode != OpCode.Move
                || !ReferenceEquals(definition.Destination, targetClassLocal)
                || definition.Operands.Count < 2
                || definition.Operands[1] is not MemoryOperand
                {
                    Base: LocalVariable { Type: RuntimeClassTypeAnalysisContext baseRuntimeClass },
                    Index: null,
                    Addend: 0x20,
                    Scale: 0
                })
                continue;

            if (baseRuntimeClass.RepresentedType is WrappedTypeAnalysisContext arrayType
                && (arrayType is ArrayTypeAnalysisContext || arrayType is SzArrayTypeAnalysisContext))
                return arrayType.ElementType;
        }

        // Unity 2018.4 / metadata 24.1 shared generic methods can obtain an
        // Il2CppClass* for their sole method type argument through the hidden
        // MethodInfo* generic-method context. Preserve the open generic parameter
        // only when the complete SSA producer chain leads back to that exact
        // hidden MethodInfo* argument. Methods with multiple generic parameters
        // are deliberately left unresolved until their RGCTX argument index is
        // proven; never guess between T and P.
        if (ResolveSingleMethodGenericParameter(method, targetClassLocal) is { } genericType)
            return genericType;

        return null;
    }

    private static TypeAnalysisContext? ResolveSingleMethodGenericParameter(
        MethodAnalysisContext method, LocalVariable targetClassLocal)
    {
        var genericParameters = method.GenericParameters;
        if (genericParameters.Count != 1
            || genericParameters[0].Type != LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_MVAR
            || method.DeclaringType is not { } declaringType
            || declaringType.GenericParameters.Count != 0)
            return null;

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in method.ControlFlowGraph!.Instructions)
        {
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;
        }

        return IsMethodInfoGenericTypeArgument(targetClassLocal, definitions, maxDepth: 4)
            ? genericParameters[0]
            : null;
    }

    private static bool IsMethodInfoGenericTypeArgument(
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        int maxDepth)
    {
        if (maxDepth <= 0 || !definitions.TryGetValue(local, out var definition))
            return false;

        // One Unity 2018.4 call-site shape is:
        //   local = [methodInfo + 0x18]
        //   targetClass = [local + {0, 4}]
        // A second observed shape materializes methodInfo + 0x18 with Add,
        // then follows two pointer-sized loads before reaching the class.
        if (definition.OpCode == OpCode.Move
            && definition.Operands is [_, MemoryOperand
            {
                Base: LocalVariable baseLocal,
                Index: null,
                Scale: 0,
                Addend: var addend
            }])
        {
            if (baseLocal.IsMethodInfo)
                return addend == 0x18;

            if (addend is 0 or 4)
                return IsMethodInfoGenericTypeArgument(baseLocal, definitions, maxDepth - 1);
        }

        if (definition.OpCode == OpCode.Add
            && definition.Operands is [_, LocalVariable { IsMethodInfo: true }, Immediate { UnsignedValue: 0x18 }])
            return true;

        return false;
    }

    private static void RewriteArrayNew(Instruction instruction)
    {
        // SZArrayNew takes the Il2CppClass for T[] and the requested element count.
        // Preserve the concrete SZArray type so the IL generator emits a real newarr.
        if (instruction.OpCode != OpCode.Call
            || instruction.Operands is not [_, var result, SzArrayTypeAnalysisContext arrayType, var length])
            return;

        instruction.OpCode = OpCode.NewArr;
        instruction.SetOperands(result, arrayType, length);
    }

    private static void RewriteObjectNew(Instruction instruction)
    {
        // Needs the function name, the result, and the class argument.
        if (instruction.OpCode != OpCode.Call || instruction.Operands.Count < 3)
            return;

        var result = instruction.Operands[1];
        var klass = instruction.Operands[2];

        instruction.OpCode = OpCode.Newobj;
        instruction.SetOperands(result, klass);
    }
}
