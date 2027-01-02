using System;
using System.Collections.Generic;
using System.Linq;
using MC2IL.Core.Extensions;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;

namespace MC2IL.Core.Analysis;

public static class LocalVariables
{
    // A high optional ceiling protects against a non-monotonic resolver bug. Hitting it
    // now preserves the partially resolved method instead of aborting the whole method body.
    public static int MaxTypePropagationLoopCount = 20000;

    internal const long StaticFieldsOffset64 = 0xB8;
    private const long StaticFieldsOffset32 = 0x5C;

    internal static LocalVariable EnsureThisParameterLocal(
        List<LocalVariable> locals, Register thisOperand)
    {
        var thisLocal = locals.FirstOrDefault(local =>
            local.Register.Number == thisOperand.Number && local.Register.Version == -1);
        if (thisLocal == null)
        {
            thisLocal = new LocalVariable("this", thisOperand.Copy());
            locals.Add(thisLocal);
        }

        thisLocal.Name = "this";
        thisLocal.IsThis = true;
        return thisLocal;
    }

    public static void CreateAll(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        var instructions = cfg.Instructions;

        // Get all registers
        var registers = new List<Register>();
        var seenRegisters = new HashSet<Register>();
        foreach (var instruction in instructions)
            AddRegisters(instruction, registers, seenRegisters);

        // Map those to locals
        var locals = new Dictionary<Register, LocalVariable>(registers.Count);
        for (var i = 0; i < registers.Count; i++)
        {
            var register = registers[i];
            locals.Add(register, new LocalVariable($"v{i}", register));
        }

        // Replace registers with locals
        foreach (var instruction in instructions)
        {
            for (var i = 0; i < instruction.Operands.Count; i++)
            {
                var operand = instruction.Operands[i];

                if (operand is Register register)
                    instruction.SetOperand(i, locals[register]);

                if (operand is AddressOf { Target: Register addressed })
                    instruction.SetOperand(i, new AddressOf(locals[addressed]));

                if (operand is MemoryOperand memory)
                {
                    if (memory.Base != null)
                    {
                        var baseRegister = (Register)memory.Base;
                        memory.Base = locals[baseRegister];
                    }

                    if (memory.Index != null)
                    {
                        var index = (Register)memory.Index;
                        memory.Index = locals[index];
                    }

                    instruction.SetOperand(i, memory);
                }
            }
        }

        method.Locals = locals.Select(kv => kv.Value).ToList();

        // Return local names
        var retValIndex = 0;
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Return || instruction.Operands.Count != 1) continue;

            // Return values can be constants (for example, an immediate zero from a
            // trivial getter). Instruction.Sources intentionally filters constants, so
            // Sources[0] is not guaranteed to exist. Only rename a return operand when it
            // is an actual local created above.
            if (instruction.Operands[0] is not LocalVariable returnLocal)
                continue;

            returnLocal.Name = $"returnVal{retValIndex + 1}";
            returnLocal.IsReturn = true;
            retValIndex++;
        }

        // Add parameter names
        var paramLocals = new List<LocalVariable>();

        var operandOffset = method.IsStatic ? 0 : 1; // 'this'

        // 'this' param
        if (!method.IsStatic && method.ParameterOperands.Count > 0)
        {
            // ARMv7 AAPCS recovery can deliberately retain an UnrecoveredCallArgument
            // when an unsupported aggregate prevents the exact incoming ABI location from
            // being proven. Do not cast such a placeholder to Register: keep the method
            // analysis alive and make the missing receiver explicit in its audit warnings.
            if (method.ParameterOperands[0] is Register thisOperand)
            {
                // Optimized native methods may never read their incoming instance
                // receiver. In that case the architectural register is absent from
                // the lifted body and SSA has no local for it. Still materialize the
                // managed implicit 'this' parameter: later recovered calls may need
                // to pass the real receiver even when the native ABI path ignored it.
                var thisLocal = EnsureThisParameterLocal(method.Locals, thisOperand);
                paramLocals.Add(thisLocal);
            }
            else
            {
                method.AddWarning($"'this' argument could not be reconstructed as a register (operand: {method.ParameterOperands[0]})");
            }
        }

        // Check if method has MethodInfo*
        var hasMethodInfo = (method.ParameterOperands.Count - operandOffset) > method.Parameters.Count;
        var methodInfoIndex = method.ParameterOperands.Count - 1;

        // Add normal parameter names
        for (var i = 0; i < method.Parameters.Count; i++)
        {
            var operandIndex = i + operandOffset;
            if (hasMethodInfo && operandIndex == methodInfoIndex)
                break; // Skip MethodInfo*

            if (operandIndex >= method.ParameterOperands.Count)
                break;

            if (method.ParameterOperands[operandIndex] is not Register reg)
                continue;

            var local = method.Locals.FirstOrDefault(l => l.Register.Number == reg.Number && l.Register.Version == -1);
            if (local == null)
                continue;

            local.Name = method.Parameters[i].ParameterName;
            paramLocals.Add(local);
        }

        // Add MethodInfo*
        if (hasMethodInfo)
        {
            // MethodInfo* is an ABI-only trailing argument, not a managed parameter.
            // If an earlier unsupported aggregate made the remaining AAPCS layout
            // unknowable, ResolveParameters emits UnrecoveredCallArgument for it too.
            // Guard the index as well: malformed or partially rebuilt signatures must
            // never abort recovery of the rest of the assembly.
            if (methodInfoIndex >= 0
                && methodInfoIndex < method.ParameterOperands.Count
                && method.ParameterOperands[methodInfoIndex] is Register methodInfoOperand)
            {
                var methodInfoLocal = method.Locals.FirstOrDefault(l => l.Register.Number == methodInfoOperand.Number && l.Register.Version == -1);

                if (methodInfoLocal != null)
                {
                    methodInfoLocal.Name = "methodInfo";
                    methodInfoLocal.IsMethodInfo = true;
                    paramLocals.Add(methodInfoLocal);
                }
            }
            else
            {
                var trailingOperand = methodInfoIndex >= 0 && methodInfoIndex < method.ParameterOperands.Count
                    ? method.ParameterOperands[methodInfoIndex].ToString()
                    : "missing/out-of-range";
                method.AddWarning($"Trailing MethodInfo* argument could not be reconstructed as a register (operand: {trailingOperand})");
            }
        }

        method.ParameterLocals = paramLocals;

        // the hidden return buffer takes the first argument register. we type it as the return
        // type so stores into it resolve to fields
        if (method.AppContext.InstructionSet.CallingConventionResolver?.HiddenReturnBufferRegister(method) is { } bufferRegister
            && method.Locals.FirstOrDefault(l => l.Register.Number == bufferRegister.Number && l.Register.Version == -1) is { } bufferLocal)
        {
            bufferLocal.Name = "returnBuffer";
            bufferLocal.Type = method.ReturnType;

            // The machine function returns a pointer to the caller-provided buffer (or leaves the
            // scalar return register unspecified). In reconstructed CIL the method returns the
            // value accumulated in that buffer, so make each native return read the synthetic local.
            foreach (var instruction in instructions)
            {
                if (instruction.OpCode == OpCode.Return
                    && instruction.Operands.FirstOrDefault() is LocalVariable result
                    && result.Register.Number == bufferRegister.Number)
                    instruction.SetOperand(0, bufferLocal);
            }
        }
    }

    public static void RemoveUnused(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        cfg.BuildUseDefLists();

        var usedLocals = new HashSet<LocalVariable>();

        foreach (var block in cfg.Blocks)
        {
            foreach (var usedVar in block.Use.OfType<LocalVariable>())
                usedLocals.Add(usedVar);

            foreach (var definedVar in block.Def.OfType<LocalVariable>())
                usedLocals.Add(definedVar);

            foreach (var operand in block.Use)
                if (operand is AddressOf { Target: FieldReference receiverField }
                    && !HasStaticFieldRoot(receiverField))
                    usedLocals.Add(receiverField.Local);
        }

        method.Locals.RemoveAll(x => !usedLocals.Contains(x));
    }

    private static void AddRegisters(Instruction instruction, List<Register> registers, HashSet<Register> seenRegisters)
    {
        foreach (var operand in instruction.Operands)
        {
            if (operand is AddressOf { Target: Register addressed } && seenRegisters.Add(addressed))
                registers.Add(addressed);

            if (operand is Register register && seenRegisters.Add(register))
                registers.Add(register);

            if (operand is MemoryOperand memory)
            {
                if (memory.Base != null)
                {
                    var baseRegister = (Register)memory.Base;
                    if (seenRegisters.Add(baseRegister))
                        registers.Add(baseRegister);
                }

                if (memory.Index != null)
                {
                    var index = (Register)memory.Index;
                    if (seenRegisters.Add(index))
                        registers.Add(index);
                }
            }
        }
    }

    private static bool HasStaticFieldRoot(FieldReference field)
    {
        for (var current = field; current != null; current = current.Parent)
            if (current.Field.IsStatic)
                return true;

        return false;
    }

    /// <summary>
    /// Resolves field accesses and propagates types together, to a fixpoint, while the method is
    /// still in SSA form (every local has a single, version-stable definition).
    ///
    /// The two are mutually enabling and so cannot be ordered as separate passes: a typed base lets
    /// <see cref="MetadataResolver.ResolveFieldOffsets"/> turn <c>[base + offset]</c> into a
    /// <see cref="FieldReference"/>, a resolved field load types its result with the field's type,
    /// and that result is in turn the base of the next access (directly, or after flowing through
    /// moves/phis). Both steps are monotonic - each only ever resolves an operand or fills a
    /// previously-unknown type - so the loop converges.
    /// </summary>
    public static void ResolveTypesAndFields(MethodAnalysisContext method)
    {
        // This fixpoint changes only operands and local types, not the CFG's block or instruction
        // membership. Reuse one traversal across every seed and propagation sweep.
        var instructions = method.ControlFlowGraph!.Instructions;

        // Seed types from fixed ground truth - the method's own signature, and type-metadata global
        // loads. Applied once up front and, being applied first, they win over anything inferred later.
        PropagateFromReturn(method, instructions);
        PropagateFromParameters(method);
        SeedRuntimeClassTypes(method, instructions);
        SeedNewobjResults(method, instructions);
        SeedFloatAggregateTypes(instructions, method.AppContext.Binary.PointerSizeBytes);
        SeedInt64PairTypes(instructions);
        SeedMethodInfoTypes(method, instructions);
        SeedComparisonResults(method, instructions);
        SeedLiteralTypes(method, instructions);
        SeedFloatingPointArithmeticResults(method, instructions);

        // Everywhere there's a CallVoid after a Newobj, we can resolve the constructor call.
        MetadataResolver.ResolveConstructorCalls(method, instructions);

        // Everything else is mutually enabling and so runs to a fixpoint: a typed receiver lets an
        // ambiguous call resolve, a resolved call types its return value and arguments, a typed base
        // lets a field offset resolve, a field load types its result, and any of those can be the
        // receiver/base of the next step. A resolved producer can also narrow a reference type
        // previously inferred from one of its consumers.
        var changed = true;
        var loopCount = 0;

        while (changed)
        {
            if (MaxTypePropagationLoopCount != -1 && ++loopCount > MaxTypePropagationLoopCount)
            {
                method.AddWarning($"Type and field resolution reached its safety ceiling ({MaxTypePropagationLoopCount} passes); emitting the method with the types resolved so far.");
                break;
            }

            changed = false;
            changed |= MetadataResolver.ResolveCallsViaMethodInfo(method, instructions);
            method.TraceFfnovaCallTargets($"TYPE_FIXPOINT_{loopCount}_METHODINFO", focusedOnly: true);
            changed |= MetadataResolver.ResolveAmbiguousCalls(method, instructions);
            method.TraceFfnovaCallTargets($"TYPE_FIXPOINT_{loopCount}_AMBIGUOUS", focusedOnly: true);
            changed |= MetadataResolver.ResolveVirtualCalls(method, instructions);
            method.TraceFfnovaCallTargets($"TYPE_FIXPOINT_{loopCount}_VIRTUAL", focusedOnly: true);
            changed |= PropagateFromCallResults(method, instructions);
            changed |= MetadataResolver.ResolveFieldOffsets(method, instructions);
            changed |= RefineArmV7NativeIntPtrFieldReceivers(method, instructions);
            changed |= RefineAbsoluteMemoryPlaceholderTypes(instructions);
            changed |= RgctxResolver.Run(method, instructions);
            changed |= PropagateStaticFieldStorage(method, instructions);
            changed |= TypeAddressedLocals(method, instructions);
            changed |= PropagateTypesOnce(method, instructions);
            changed |= SpecializeSingleUseDelegateAllocations(method, instructions);
            changed |= MetadataResolver.ResolveConstructorCalls(method, instructions);

            // A use as a base class or interface is only a fallback. Give the defining
            // loads, copies and phis a chance to establish the type before filling it
            // from a call argument; otherwise derived field accesses can be lost.
            if (!changed)
                changed = PropagateFromCallParameters(instructions);
        }
    }

    private static bool SpecializeSingleUseDelegateAllocations(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;

        foreach (var call in instructions)
        {
            if (!call.IsCall || call.Operands[0] is not MethodAnalysisContext calledMethod)
                continue;

            var firstArgument = call.OpCode == OpCode.CallVoid
                ? (calledMethod.IsStatic ? 1 : 2)
                : (calledMethod.IsStatic ? 2 : 3);

            for (var operandIndex = firstArgument; operandIndex < call.Operands.Count; operandIndex++)
            {
                var parameterIndex = operandIndex - firstArgument;
                if (parameterIndex >= calledMethod.Parameters.Count
                    || calledMethod.Parameters[parameterIndex].ParameterType is not GenericInstanceTypeAnalysisContext expectedType
                    || !IsDelegateType(expectedType.GenericType)
                    || call.Operands[operandIndex] is not LocalVariable delegateLocal
                    || CountDirectLocalUses(instructions, delegateLocal) != 1)
                    continue;

                var definitions = instructions.Where(instruction => ReferenceEquals(instruction.Destination, delegateLocal)).ToList();
                if (definitions.Count != 1
                    || definitions[0] is not { OpCode: OpCode.Newobj, Operands: [_, var allocatedOperand] } allocation
                    || InstantiatedType(allocatedOperand) is not GenericInstanceTypeAnalysisContext allocatedType
                    || !SameGenericDefinition(allocatedType.GenericType, expectedType.GenericType)
                    || allocatedType.GenericArguments.Count != expectedType.GenericArguments.Count)
                    continue;

                if (allocatedType.GenericArguments.Select((type, index) => SameType(type, expectedType.GenericArguments[index])).All(equal => equal))
                    continue;

                // The consuming method's closed delegate parameter is stronger type evidence than
                // an erased generic allocation such as Action<object>. Refine only when the value
                // is constructed once and passed to one known delegate parameter.
                delegateLocal.Type = expectedType;
                allocation.SetOperand(1, expectedType);
                changed = true;

                foreach (var constructorCall in instructions)
                {
                    if (constructorCall is not { OpCode: OpCode.CallVoid, Operands: [MethodAnalysisContext { Name: ".ctor" } oldConstructor, LocalVariable receiver, ..] }
                        || !ReferenceEquals(receiver, delegateLocal)
                        || oldConstructor.DeclaringType is not GenericInstanceTypeAnalysisContext oldType
                        || !SameGenericDefinition(oldType.GenericType, expectedType.GenericType))
                        continue;

                    var constructors = expectedType.GenericType.Methods
                        .Where(candidate => candidate is { Name: ".ctor", IsStatic: false }
                            && candidate.Parameters.Count == oldConstructor.Parameters.Count)
                        .ToList();
                    if (constructors is not [{ } constructor])
                        continue;

                    var specializedConstructor = new ConcreteGenericMethodAnalysisContext(constructor, expectedType.GenericArguments, []);
                    constructorCall.SetOperand(0, specializedConstructor);
                    specializedConstructor.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(constructorCall, specializedConstructor, method);
                }
            }
        }

        return changed;
    }

    private static int CountDirectLocalUses(List<Instruction> instructions, LocalVariable local)
    {
        var count = 0;
        foreach (var instruction in instructions)
            for (var i = 0; i < instruction.Operands.Count; i++)
            {
                var constructorReceiver = instruction.IsCall
                    && instruction.Operands[0] is MethodAnalysisContext { Name: ".ctor" }
                    && i == (instruction.OpCode == OpCode.CallVoid ? 1 : 2);
                if (!constructorReceiver
                    && !ReferenceEquals(instruction.Operands[i], instruction.Destination)
                    && ReferenceEquals(instruction.Operands[i], local))
                    count++;
            }
        return count;
    }

    private static bool IsDelegateType(TypeAnalysisContext type) =>
        type.BaseType?.FullName == "System.MulticastDelegate";

    private static bool SameGenericDefinition(TypeAnalysisContext left, TypeAnalysisContext right) =>
        ReferenceEquals(left, right) || left.FullName == right.FullName;

    private static bool SameType(TypeAnalysisContext left, TypeAnalysisContext right) =>
        ReferenceEquals(left, right) || left.FullName == right.FullName;

    // A type-metadata global load (Move local, typeof(T)) puts the runtime class pointer for T into
    // the local - an Il2CppClass*, not an instance of T. That is known exactly from the instruction,
    // so it is seeded as ground truth (overriding any prior guess) before the inference fixpoint,
    // rather than letting a monotonic pass first mistype the local as T itself.
    private static void SeedRuntimeClassTypes(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Move || instruction.Operands.Count < 2)
                continue;

            if (instruction.Operands[0] is LocalVariable destination
                && instruction.Operands[1] is TypeAnalysisContext type and not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext))
                destination.Type = new RuntimeClassTypeAnalysisContext(type, type.DeclaringAssembly);
        }
    }

    private static void SeedNewobjResults(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Newobj || instruction.Operands.Count < 2)
                continue;

            if (instruction.Operands[0] is LocalVariable destination && InstantiatedType(instruction.Operands[1]) is { } type)
                destination.Type = type;
        }
    }

    private static void SeedFloatAggregateTypes(List<Instruction> instructions, int pointerSizeBytes)
    {
        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.PackFloatAggregate, Operands: [LocalVariable destination, TypeAnalysisContext type, ..] }
                || Arm64CallingConventionResolver.GetFloatAggregateFields(type, pointerSizeBytes) is not { } fields)
                continue;

            destination.Type = type;
            for (var i = 0; i < fields.Length; i++)
                if (instruction.Operands[i + 2] is LocalVariable lane)
                    lane.Type ??= fields[i].FieldType;
        }
    }

    private static void SeedInt64PairTypes(List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.PackInt64,
                    Operands: [LocalVariable destination, TypeAnalysisContext type, ..] })
                continue;

            destination.Type = type;
        }
    }

    // ARM64 may pass a Unity constant as separate reads of its readonly backing field.
    internal static void RecoverFloatAggregateSources(MethodAnalysisContext method)
    {
        var graph = method.ControlFlowGraph!;
        foreach (var block in graph.Blocks)
        {
            for (var i = 0; i < block.Instructions.Count; i++)
            {
                var pack = block.Instructions[i];
                if (pack is not { OpCode: OpCode.PackFloatAggregate,
                        Operands: [LocalVariable result, TypeAnalysisContext type, ..] }
                    || type.DeclaringAssembly.CleanAssemblyName != "UnityEngine.CoreModule")
                    continue;

                var (propertyName, fieldName, laneCount) = type.FullName switch
                {
                    "UnityEngine.Vector3" => ("zero", "zeroVector", 3),
                    "UnityEngine.Quaternion" => ("identity", "identityQuaternion", 4),
                    _ => (null, null, 0),
                };
                if (propertyName == null || pack.Operands.Count != laneCount + 2
                    || !pack.Operands.Skip(2).All(operand => operand is LocalVariable))
                    continue;

                var getter = type.Properties.FirstOrDefault(property => property.Name == propertyName)?.Getter;
                if (getter is not { IsStatic: true, Parameters.Count: 0 } || getter.ReturnType != type)
                    continue;

                var lanes = pack.Operands.Skip(2).Cast<LocalVariable>().ToArray();
                var loads = new Dictionary<LocalVariable, Instruction>();
                for (var j = i - 1; j >= 0 && loads.Count < laneCount; j--)
                {
                    var candidate = block.Instructions[j];
                    if (candidate.OpCode == OpCode.Nop)
                        continue;
                    if (candidate is not { OpCode: OpCode.Move, Operands: [LocalVariable lane, var source] })
                        break;
                    if (lanes.Any(input => ReferenceEquals(input, lane)))
                    {
                        if (loads.ContainsKey(lane))
                            break;
                        loads.Add(lane, candidate);
                    }
                    else if (source is not (Immediate or LocalVariable))
                        break;
                }

                if (loads.Count != laneCount
                    || loads[lanes[0]].Operands[1] is not FieldReference { Parent: null, Field: { IsStatic: true } field } first
                    || field.Name != fieldName || field.DeclaringType != type || field.FieldType != type
                    || (field.Attributes & System.Reflection.FieldAttributes.InitOnly) == 0
                    || lanes.Skip(1).Where((lane, index) => !IsLaneAt(loads[lane], first, (index + 1) * sizeof(float))).Any())
                    continue;

                if (graph.Instructions.Any(instruction => !ReferenceEquals(instruction, pack)
                    && DeadCodeEliminator.UsedLocals(instruction).Any(loads.ContainsKey)))
                    continue;

                foreach (var load in loads.Values)
                {
                    load.OpCode = OpCode.Nop;
                    load.SetOperands();
                }
                pack.OpCode = OpCode.Call;
                pack.SetOperands(getter, result);
            }
        }

        FloatAggregateRecovery.Run(method);

        static bool IsLaneAt(Instruction load, FieldReference first, int byteOffset) =>
            load.Operands[1] is MemoryOperand { Index: null, Scale: 0, Base: LocalVariable storage } memory
            && ReferenceEquals(first.Local, storage)
            && memory.Addend == first.Offset + byteOffset;
    }

    private static TypeAnalysisContext? InstantiatedType(IOperand classOperand) =>
        classOperand switch
        {
            LocalVariable { Type: RuntimeClassTypeAnalysisContext { RepresentedType: var t } } => t,
            RuntimeClassTypeAnalysisContext { RepresentedType: var t } => t,
            TypeAnalysisContext type => type, //not sure this is actually valid but for completeness
            _ => null,
        };

    // A method/field-metadata global load (Move local, methodof(M) / fieldof(F)) puts a MethodInfo*
    // or FieldInfo* into the local. MetadataResolver already resolved the address to a context naming
    // the member; that same context is the local's type (a runtime handle, recoverable via its
    // RepresentedMethod/RepresentedField).
    private static void SeedMethodInfoTypes(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Move || instruction.Operands.Count < 2)
                continue;

            if (instruction.Operands[0] is LocalVariable destination
                && instruction.Operands[1] is RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext)
                destination.Type = (TypeAnalysisContext)instruction.Operands[1];
        }
    }

    // A comparison (CheckEqual, CheckLess, ...) writes a 0/1 result into its destination, so that local
    // is a System.Boolean regardless of what the compared operands are.
    private static void SeedComparisonResults(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var booleanType = method.AppContext.SystemTypes.SystemBooleanType;

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode is < OpCode.CheckEqual or > OpCode.CheckLessOrEqualUnsigned)
                continue;

            if (instruction.Destination is LocalVariable destination)
                destination.Type = booleanType;
        }
    }

    //Handles typing of locals for ref/out params. Returns whether anything new was typed
    public static bool TypeAddressedLocals(MethodAnalysisContext method)
        => TypeAddressedLocals(method, method.ControlFlowGraph!.Instructions);

    // A value that is consumed as the storage field of System.IntPtr/UIntPtr is a
    // native-pointer wrapper, even when ARMv7 register arithmetic previously tagged
    // that SSA local as Int32/Object. The metadata field owner is exact type evidence;
    // a field merely named "m_value" on another type is not accepted.
    internal static TypeAnalysisContext? NativePointerWrapperReceiverType(FieldReference field)
    {
        if (field.Parent != null || field.Field.IsStatic || field.Offset != 0
            || field.Field.Name != "m_value")
            return null;

        return field.Field.DeclaringType.FullName is "System.IntPtr" or "System.UIntPtr"
            ? field.Field.DeclaringType
            : null;
    }

    private static bool RefineArmV7NativeIntPtrFieldReceivers(
        MethodAnalysisContext method, List<Instruction> instructions)
    {
        var app = method.AppContext;
        if (!app.Binary.is32Bit || app.InstructionSet is not ArmV7InstructionSet
            || app.MetadataVersion != 24.1f)
            return false;

        var candidates = new Dictionary<LocalVariable, TypeAnalysisContext>();
        var conflicts = new HashSet<LocalVariable>();
        foreach (var field in instructions.SelectMany(instruction => instruction.Operands)
                     .OfType<FieldReference>())
        {
            if (NativePointerWrapperReceiverType(field) is not { } pointerType)
                continue;

            if (candidates.TryGetValue(field.Local, out var existing)
                && !ReferenceEquals(existing, pointerType))
                conflicts.Add(field.Local);
            else
                candidates[field.Local] = pointerType;
        }

        var changed = false;
        foreach (var (local, pointerType) in candidates)
        {
            if (conflicts.Contains(local)
                || instructions.Count(instruction => ReferenceEquals(instruction.Destination, local)) != 1)
                continue;

            var currentType = local.Type;
            if (currentType != null
                && currentType.FullName is not ("System.Object" or "System.Int32" or "System.UInt32"
                    or "System.IntPtr" or "System.UIntPtr"))
                continue;

            if (ReferenceEquals(currentType, pointerType))
                continue;

            local.Type = pointerType;
            changed = true;
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_NATIVE_POINTER_WRAPPER_TYPE] method={method.FullName}; "
                    + $"local={local.Name}; previous={currentType?.FullName ?? "<unknown>"}; "
                    + $"type={pointerType.FullName}; proof=exact m_value field owner and offset 0");
        }

        return changed;
    }

    // Pointer arithmetic is only inferred when the result is actually consumed as
    // an address (memory base or pointer-wrapper field receiver). This avoids
    // converting ordinary Int32 arithmetic into IntPtr merely because a register
    // once held a pointer. In particular, only a known IntPtr/UIntPtr left operand
    // is allowed to seed the result.
    internal static bool PropagateArmV7NativePointerArithmetic(
        Instruction instruction, MethodAnalysisContext method, IReadOnlyList<Instruction> instructions)
    {
        if (method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit
            || method.AppContext.MetadataVersion != 24.1f
            || instruction.OperandWidth != 32
            || instruction.OpCode is not (OpCode.Add or OpCode.Subtract)
            || instruction.Operands is not [LocalVariable destination, var left, var right])
            return false;

        var pointerType = left switch
        {
            LocalVariable { Type: { FullName: "System.IntPtr" } type } => type,
            LocalVariable { Type: { FullName: "System.UIntPtr" } type } => type,
            _ => null
        };
        if (pointerType == null || !IsConsumedAsNativeAddress(destination, instructions))
            return false;

        bool IsOffsetOrReceiver(IOperand operand)
        {
            if (operand is Immediate)
                return true;
            if (operand is not LocalVariable { Type: { } type })
                return false;
            if (type.FullName is "System.Byte" or "System.SByte" or "System.Int16"
                or "System.UInt16" or "System.Int32" or "System.UInt32")
                return true;

            // The native C++ code may subtract the managed object's address from an
            // already-proven IntPtr to form a pointer to an inline field/temporary.
            return !type.IsValueType
                && type is not (ByRefTypeAnalysisContext or PointerTypeAnalysisContext
                    or PinnedTypeAnalysisContext or RuntimeClassTypeAnalysisContext
                    or StaticFieldStorageTypeAnalysisContext or RuntimeMethodInfoAnalysisContext
                    or RuntimeFieldInfoAnalysisContext);
        }

        if (!IsOffsetOrReceiver(right))
            return false;

        if (destination.Type != null
            && destination.Type.FullName is not ("System.Object" or "System.Int32" or "System.UInt32"
                or "System.IntPtr" or "System.UIntPtr"))
            return false;

        if (ReferenceEquals(destination.Type, pointerType))
            return false;

        destination.Type = pointerType;
        if (method.ShouldTraceFfnovaSemantic)
            Console.Error.WriteLine(
                $"[FFNOVA_NATIVE_POINTER_ARITHMETIC] method={method.FullName}; "
                + $"destination={destination.Name}; type={pointerType.FullName}; "
                + $"source={left} {instruction.OpCode} {right}");
        return true;
    }

    private static bool IsConsumedAsNativeAddress(
        LocalVariable local, IReadOnlyList<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        foreach (var operand in instruction.Operands)
        {
            if (operand is MemoryOperand memory && ReferenceEquals(memory.Base, local))
                return true;
            if (operand is FieldReference field
                && ReferenceEquals(field.Local, local)
                && NativePointerWrapperReceiverType(field) != null)
                return true;
            if (operand is AddressOf { Target: LocalVariable addressed }
                && ReferenceEquals(addressed, local))
                return true;
        }

        return false;
    }

    private static bool TypeAddressedLocals(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall || instruction.Operands[0] is not MethodAnalysisContext calledMethod)
                continue;

            var firstArg = instruction.OpCode == OpCode.CallVoid ? 1 : 2;

            // the receiver of a value type's instance method is a pointer to the value
            if (!calledMethod.IsStatic && firstArg < instruction.Operands.Count
                && instruction.Operands[firstArg] is AddressOf { Target: LocalVariable receiver }
                && calledMethod.DeclaringType is { IsValueType: true } declaringType)
                changed |= SetTypeIfUnknown(receiver, declaringType);

            var paramOffset = firstArg + (calledMethod.IsStatic ? 0 : 1);

            for (var i = paramOffset; i < instruction.Operands.Count; i++)
            {
                var parameterIndex = i - paramOffset;
                if (parameterIndex > calledMethod.Parameters.Count - 1) // Probably MethodInfo*
                    continue;

                if (instruction.Operands[i] is not AddressOf { Target: LocalVariable referenced })
                    continue;

                var parameterType = calledMethod.Parameters[parameterIndex].ParameterType;
                if (parameterType is ByRefTypeAnalysisContext { ElementType: { } referencedType })
                    changed |= SetTypeIfUnknown(referenced, referencedType);
                else if (parameterType.IsValueType)
                    // IL2CPP may pass a by-value struct through its address on ARM64. The
                    // managed signature still defines the type of the temporary at the call.
                    changed |= SetTypeIfUnknown(referenced, parameterType);
            }
        }

        return changed;
    }

    // Fills in a local's type only when it is currently unknown, keeping propagation monotonic (a
    // type, once set, is never changed) so the fixpoint terminates. Returns whether it set anything.
    private static bool SetTypeIfUnknown(LocalVariable local, TypeAnalysisContext? type)
    {
        if (type == null || local.Type != null)
            return false;

        local.Type = type;
        return true;
    }

    internal static bool PropagateProducedType(LocalVariable local, TypeAnalysisContext? produced)
    {
        if (SetTypeIfUnknown(local, produced))
            return true;

        if (produced == null || local.Type is not { } inferred
            || MetadataResolver.IsSameType(inferred, produced)
            || !CanJoinReferenceTypes(produced) || !CanJoinReferenceTypes(inferred)
            || !produced.IsAssignableTo(inferred))
            return false;

        // The producer determines the type; a use such as UnityEngine.Object.op_Equality
        // only requires that the value be assignable to its parameter.
        local.Type = produced;
        return true;
    }

    // A managed call writes its declared return type to the destination register. On ARMv7,
    // that register may previously have carried an unrelated ordinary object reference.
    // Unlike generic field/use propagation, the resolved call signature is an authoritative
    // producer contract, so the stale ordinary reference can be replaced. Synthetic runtime
    // handles and static-storage markers are deliberately not eligible for this refinement.
    internal static bool PropagateCallResultType(LocalVariable local, TypeAnalysisContext? produced)
    {
        if (SetTypeIfUnknown(local, produced))
            return true;

        if (produced == null || local.Type is not { } inferred
            || MetadataResolver.IsSameType(inferred, produced)
            || !IsRefinableStaleArithmeticReference(inferred))
            return false;

        local.Type = produced;
        return true;
    }

    private static bool PropagateStaticFieldStorage(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var staticFieldsOffset = method.AppContext.Binary.is32Bit ? StaticFieldsOffset32 : StaticFieldsOffset64;
        var changed = false;

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Move || instruction.Operands.Count < 2)
                continue;

            if (instruction.Operands[0] is not LocalVariable destination || destination.Type is StaticFieldStorageTypeAnalysisContext)
                continue;

            if (instruction.Operands[1] is not MemoryOperand { Index: null, Scale: 0 } memory || memory.Addend != staticFieldsOffset)
                continue;

            if (memory.Base is not LocalVariable { Type: RuntimeClassTypeAnalysisContext { RepresentedType: var owner } })
                continue;

            var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
            destination.Type = storage;
            // Resolved static field accesses emit ldsfld/stsfld and do not read this
            // pointer. Keep a symbolic handle for any other uses so the native load
            // and its class-info input can disappear when there are no uses left.
            instruction.SetOperand(1, storage);
            changed = true;
        }

        return changed;
    }

    // A single propagation sweep over every move and phi. Returns whether it filled in any type.
    private static bool PropagateTypesOnce(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;
        Dictionary<LocalVariable, Instruction?>? definitions = null;

        foreach (var instruction in instructions)
        {
            switch (instruction.OpCode)
            {
                case OpCode.Move:
                    changed |= PropagateMove(instruction, method.AppContext.Binary.PointerSizeBytes);
                    break;
                case OpCode.Select:
                    changed |= PropagateSelect(instruction);
                    break;
                case OpCode.Convert:
                    changed |= PropagateNumericConversion(instruction, method.AppContext.SystemTypes);
                    break;
                case OpCode.Phi:
                {
                    var traceRuntimeClassPhi = method.DeclaringType?.FullName switch
                    {
                        "COW.RoomCreateRuleDataManager" => method.Name is "GetFirstMapConfig" or "GetCSShopWeaponList",
                        "COW.UIModelCustomRoom" => method.Name == "InitDefaultCSSettingFromConfig",
                        _ => false,
                    }
                        && instruction.Operands.FirstOrDefault() is LocalVariable { Type: null }
                        && instruction.Operands.Skip(1).OfType<LocalVariable>()
                            .Any(input => input.Type is RuntimeClassTypeAnalysisContext or StaticFieldStorageTypeAnalysisContext);
                    if (traceRuntimeClassPhi)
                        Console.WriteLine($"[FFNOVA_PHI_TRACE] BEFORE {instruction}; inputs={string.Join(" | ", instruction.Operands.Skip(1).Select(input => input is LocalVariable local ? $"{local.Name}:{local.Type?.GetType().Name ?? "<null>"}:{local.Type?.FullName ?? "<unknown>"}" : input.ToString()))}");

                    var phiChanged = PropagatePhi(
                        instruction,
                        definitions ??= BuildUniqueDefinitionMap(instructions),
                        method.ControlFlowGraph,
                        method);
                    if (traceRuntimeClassPhi && instruction.Operands[0] is LocalVariable merged)
                        Console.WriteLine($"[FFNOVA_PHI_TRACE] AFTER {merged.Name}; changed={phiChanged}; type={merged.Type?.GetType().Name ?? "<null>"}:{merged.Type?.FullName ?? "<unknown>"}");
                    changed |= phiChanged;
                    break;
                }
                case OpCode.Add or OpCode.Subtract or OpCode.Multiply:
                {
                    var traceFfnovaRegisterReuse =
                        method.FullName == "COW.UIModelCustomRoom::InitDefaultCSSettingFromConfig"
                        && instruction.OpCode == OpCode.Subtract
                        && instruction.Destination is LocalVariable;
                    var traceDestination = instruction.Destination as LocalVariable;
                    var traceBefore = traceDestination?.Type?.FullName ?? "<unknown>";
                    var traceInputs = traceFfnovaRegisterReuse
                        ? string.Join(" | ", instruction.Operands.Skip(1).Select(operand =>
                            $"{operand}<{(operand as LocalVariable)?.Type?.FullName ?? operand.GetType().Name}>"))
                        : string.Empty;

                    var arithmeticChanged = PropagateArithmetic(instruction, method);
                    var integerArithmeticChanged = false;
                    if (!arithmeticChanged)
                        integerArithmeticChanged = PropagateIntegerArithmetic(instruction, method);
                    var nativePointerArithmeticChanged =
                        PropagateArmV7NativePointerArithmetic(instruction, method, instructions);

                    if (traceFfnovaRegisterReuse)
                    {
                        Console.WriteLine(
                            $"[FFNOVA_STALE_ARITH_TRACE] index={instruction.Index}; op={instruction.OpCode}; " +
                            $"dest={traceDestination}; before={traceBefore}; width={instruction.OperandWidth}; " +
                            $"inputs=[{traceInputs}]; arithmeticChanged={arithmeticChanged}; " +
                            $"integerChanged={integerArithmeticChanged}; after={traceDestination?.Type?.FullName ?? "<unknown>"}");
                    }

                    changed |= arithmeticChanged || integerArithmeticChanged || nativePointerArithmeticChanged;
                    break;
                }
                case OpCode.Divide or OpCode.DivideUnsigned or OpCode.Modulo or OpCode.ModuloUnsigned:
                    changed |= PropagateArithmetic(instruction, method) || PropagateIntegerResult(instruction, method);
                    break;
                case OpCode.And or OpCode.Or or OpCode.Xor or OpCode.Not or OpCode.Negate
                    or OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned:
                    changed |= PropagateBooleanResult(instruction, method.AppContext.SystemTypes)
                        || PropagateIntegerResult(instruction, method);
                    break;
            }
        }

        return changed;
    }

    private static Dictionary<LocalVariable, Instruction?> BuildUniqueDefinitionMap(List<Instruction> instructions)
    {
        var definitions = new Dictionary<LocalVariable, Instruction?>();
        foreach (var instruction in instructions)
        {
            if (instruction.Destination is not LocalVariable destination)
                continue;

            if (definitions.ContainsKey(destination))
                definitions[destination] = null;
            else
                definitions.Add(destination, instruction);
        }

        return definitions;
    }

    internal static bool PropagateSelect(Instruction select)
    {
        if (select.Operands.FirstOrDefault() is not LocalVariable destination)
            return false;

        var staleReferenceType = destination.Type is { } priorType
            && IsRefinableStaleArithmeticReference(priorType);
        if (destination.Type != null && !staleReferenceType)
            return false;

        bool SetSelectedType(TypeAnalysisContext type) =>
            SetOrRefineType(destination, type, staleReferenceType);

        if (select.Operands.Count != 4)
            return false;

        var whenTrue = select.Operands[2];
        var whenFalse = select.Operands[3];
        var trueType = SelectValueType(whenTrue);
        var falseType = SelectValueType(whenFalse);

        // A conditional select can merge a typed value with an immediate. The immediate
        // must be representable by the selected managed type; zero is accepted for null
        // reference paths, while non-zero values are restricted to the exact integral
        // range (including canonical Boolean 0/1).
        if (trueType != null && falseType == null && whenFalse is Immediate falseImmediate)
            return ArePhiImmediatesCompatible(trueType, [falseImmediate])
                && SetSelectedType(trueType);

        if (falseType != null && trueType == null && whenTrue is Immediate trueImmediate)
            return ArePhiImmediatesCompatible(falseType, [trueImmediate])
                && SetSelectedType(falseType);

        if (trueType == null || falseType == null)
            return false;

        if (ReferenceEquals(trueType, falseType) || MetadataResolver.IsSameType(trueType, falseType))
            return SetSelectedType(trueType);

        // Different reference inputs can safely join at their nearest common class base.
        // Do not merge unrelated value types, pointers, byrefs, or runtime metadata handles.
        if (!CanJoinReferenceTypes(trueType) || !CanJoinReferenceTypes(falseType))
            return false;

        for (var candidate = trueType; candidate != null; candidate = candidate.BaseType)
        {
            if (CanJoinReferenceTypes(candidate)
                && (ReferenceEquals(falseType, candidate) || falseType.IsAssignableTo(candidate)))
                return SetSelectedType(candidate);
        }

        return false;
    }

    private static TypeAnalysisContext? SelectValueType(IOperand value) => value switch
    {
        LocalVariable local => local.Type,
        FieldReference field => field.Field.FieldType,
        ArrayLength => null,
        TypeAnalysisContext type => type,
        _ => null,
    };

    private static void SeedLiteralTypes(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode == OpCode.UnpackParameterWord
                && instruction.Destination is LocalVariable unpackedWord)
            {
                unpackedWord.Type ??= method.AppContext.SystemTypes.SystemInt32Type;
                continue;
            }

            if (instruction.OpCode != OpCode.Move || instruction.Operands[0] is not LocalVariable destination)
                continue;

            destination.Type = instruction.Operands[1] switch
            {
                StringLiteral => method.AppContext.SystemTypes.SystemStringType,
                FloatLiteral => method.AppContext.SystemTypes.SystemSingleType,
                DoubleLiteral => method.AppContext.SystemTypes.SystemDoubleType,
                Immediate when instruction.OperandWidth == 32 && destination.Type == null
                    => method.AppContext.SystemTypes.SystemInt32Type,
                // ARM NEON D-register immediates are 64-bit bit patterns, not object refs.
                Immediate when instruction.OperandWidth == 64 && destination.Type == null
                    => method.AppContext.SystemTypes.SystemUInt64Type,
                _ => destination.Type,
            };
        }
    }

    // The ARM64 lifter records S/D precision explicitly for scalar FP arithmetic because both
    // register widths are normalized to the same ISIL V register name. This instruction metadata
    // is ground truth and must win even before operand types have propagated.
    private static void SeedFloatingPointArithmeticResults(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode is >= OpCode.CheckEqual and <= OpCode.CheckLessOrEqualUnsigned
                || instruction.Destination is not LocalVariable destination
                || instruction.Operands.LastOrDefault() is not FloatingPointPrecision precision)
                continue;

            destination.Type = precision.IsDouble
                ? method.AppContext.SystemTypes.SystemDoubleType
                : method.AppContext.SystemTypes.SystemSingleType;
        }
    }

    // Arithmetic on a float operand is float arithmetic, so the result is that float type.
    private static bool PropagateArithmetic(Instruction instruction, MethodAnalysisContext method)
    {
        if (instruction.Operands is not [LocalVariable { Type: null } destination, var left, var right, ..])
            return false;

        if (instruction.Operands.LastOrDefault() is FloatingPointPrecision precision)
            return SetTypeIfUnknown(destination, precision.IsDouble
                ? method.AppContext.SystemTypes.SystemDoubleType
                : method.AppContext.SystemTypes.SystemSingleType);

        if ((FloatOperandType(left, method) ?? FloatOperandType(right, method)) is not { } floatType)
            return false;

        return SetTypeIfUnknown(destination, floatType);
    }

    // An integer operand makes the result an integer. Excludes bool operands so flag logic stays boolean.
    internal static bool PropagateIntegerResult(Instruction instruction, MethodAnalysisContext method)
    {
        if (instruction.Operands[0] is not LocalVariable destination)
            return false;

        var staleReferenceType = destination.Type is { } priorType
            && IsRefinableStaleArithmeticReference(priorType);
        if (destination.Type != null && !staleReferenceType)
            return false;

        if (instruction.OperandWidth == 64)
        {
            if (staleReferenceType)
            {
                // For an old reference-typed destination, preserve the actual signedness
                // of the proven 64-bit value operand instead of assuming every wide
                // shift/OR result is Int64/UInt64.
                if (instruction.OpCode is OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned)
                {
                    if (instruction.Operands.Count > 1
                        && IntegerResultType(instruction.Operands[1], method) is
                            { FullName: "System.Int64" or "System.UInt64" } shiftedType)
                        return SetOrRefineType(destination, shiftedType, staleReferenceType);
                    return false;
                }

                if (instruction is { OpCode: OpCode.Or, Operands: [_, _, Immediate] }
                    && IntegerResultType(instruction.Operands[1], method) is
                        { FullName: "System.Int64" or "System.UInt64" } orType)
                    return SetOrRefineType(destination, orType, staleReferenceType);
            }
            else
            {
                if (instruction.OpCode is OpCode.ShiftLeft or OpCode.ShiftRight or OpCode.ShiftRightUnsigned)
                    return SetTypeIfUnknown(destination, method.AppContext.SystemTypes.SystemInt64Type);
                if (instruction is { OpCode: OpCode.Or, Operands: [_, _, Immediate] })
                    return SetTypeIfUnknown(destination, method.AppContext.SystemTypes.SystemUInt64Type);
            }
        }

        if (!staleReferenceType)
        {
            for (var i = 1; i < instruction.Operands.Count; i++)
                if (IntegerResultType(instruction.Operands[i], method) is { } integerType)
                    return SetTypeIfUnknown(destination, integerType);

            return false;
        }

        // An ordinary object/ref local can be a stale ARM register type. Reclassify it
        // only when every non-constant operand is a proven integer of a compatible
        // promoted type; do not infer through unknowns, Boolean flags, pointers or refs.
        TypeAnalysisContext? resultType = null;
        var valueOperandIndex = instruction.OpCode is OpCode.ShiftLeft or OpCode.ShiftRight
            or OpCode.ShiftRightUnsigned ? 1 : -1;
        for (var i = 1; i < instruction.Operands.Count; i++)
        {
            var operand = instruction.Operands[i];
            if (operand is Immediate)
                continue;

            var integerType = IntegerResultType(operand, method);
            if (integerType == null)
                return false;

            if (valueOperandIndex == i)
            {
                resultType = integerType;
                continue;
            }

            // Shift-count operands are Int32 regardless of the shifted value width.
            if (valueOperandIndex >= 0)
            {
                if (integerType.FullName != "System.Int32")
                    return false;
                continue;
            }

            if (resultType != null && !ReferenceEquals(resultType, integerType))
                return false;
            resultType ??= integerType;
        }

        return resultType != null && SetOrRefineType(destination, resultType, staleReferenceType);
    }

    private static bool SetOrRefineType(
        LocalVariable destination, TypeAnalysisContext type, bool staleReferenceType)
    {
        if (staleReferenceType)
        {
            destination.Type = type;
            return true;
        }
        return SetTypeIfUnknown(destination, type);
    }

    // Integer arithmetic often has an unknown accumulator on one side and a resolved field or
    // call result on the other. A 32-bit native operation is enough to recover the accumulator's
    // managed Int32 when the known operand is signed Int32. Otherwise every operand must have the
    // same promoted integer type; mixed signedness and pointer arithmetic stay unresolved.
    internal static bool PropagateIntegerArithmetic(Instruction instruction, MethodAnalysisContext method)
    {
        if (instruction.Operands[0] is not LocalVariable destination)
            return false;

        // A 32-bit ARM register can hold different values at different SSA versions.
        // If the destination already carries an ordinary managed reference type but
        // this arithmetic instruction has fully proven integer inputs, the old type
        // is stale (typically a register-reuse/phi artifact) and must not survive the
        // write. Never override synthetic runtime handles or pointer/byref types.
        var destinationTypeIsStaleReference = destination.Type is { } priorType
            && IsRefinableStaleArithmeticReference(priorType);
        if (destination.Type != null && !destinationTypeIsStaleReference)
            return false;

        TypeAnalysisContext? resultType = null;
        var hasUnknownLocal = false;
        var hasBooleanArithmeticOperand = false;

        for (var i = 1; i < instruction.Operands.Count; i++)
        {
            var operand = instruction.Operands[i];
            if (operand is Immediate)
                continue;

            TypeAnalysisContext? type = operand switch
            {
                LocalVariable local => local.Type,
                FieldReference field => field.Field.FieldType,
                ArrayLength => method.AppContext.SystemTypes.SystemInt32Type,
                _ => null,
            };

            if (operand is LocalVariable { Type: null })
            {
                hasUnknownLocal = true;
                if (instruction.OperandWidth != 32)
                    return false;
                continue;
            }

            if (type == null)
                return false;

            var booleanArithmeticOperand = IsBooleanArithmeticOperand(operand, instruction);
            hasBooleanArithmeticOperand |= booleanArithmeticOperand;
            var integerType = booleanArithmeticOperand
                ? method.AppContext.SystemTypes.SystemInt32Type
                : IntegerResultType(operand, method);
            if (integerType == null)
                return false;
            if (resultType != null && !ReferenceEquals(resultType, integerType))
                return false;

            resultType = integerType;
        }

        if (resultType == null)
            return false;

        if (hasUnknownLocal
            && (instruction.OperandWidth != 32
                || resultType.FullName != "System.Int32"
                || hasBooleanArithmeticOperand))
            return false;

        if (destinationTypeIsStaleReference)
        {
            // A stale reference type is refined only when every non-constant input
            // has a proven integral type. An unknown input may still be a pointer,
            // so retain the conservative old type in that case.
            if (hasUnknownLocal)
                return false;

            destination.Type = resultType;
            return true;
        }

        return SetTypeIfUnknown(destination, resultType);
    }

    /// <summary>
    /// Re-checks arithmetic after SSA destruction and copy coalescing. Some ARM register
    /// values acquire their final operand types only when phi-edge copies are removed.
    /// Refine an untyped or stale-reference destination only when this instruction is its sole
    /// remaining definition and every non-constant input is already proven integral.
    /// </summary>
    internal static int RefineProvenIntegerArithmeticAfterSsa(
        List<Instruction> instructions, MethodAnalysisContext method)
    {
        var definitionCounts = new Dictionary<LocalVariable, int>();
        foreach (var instruction in instructions)
        {
            if (instruction.Destination is not LocalVariable destination)
                continue;

            definitionCounts[destination] = definitionCounts.TryGetValue(destination, out var count)
                ? count + 1
                : 1;
        }

        var eligible = instructions.Where(instruction =>
            instruction.OpCode is OpCode.Add or OpCode.Subtract or OpCode.Multiply
            && instruction.OperandWidth == 32
            && instruction.Operands.Count == 3
            && instruction.Destination is LocalVariable destination
            && (destination.Type == null
                || IsRefinableStaleArithmeticReference(destination.Type))
            && definitionCounts.TryGetValue(destination, out var count)
            && count == 1)
            .ToArray();

        var refined = new HashSet<Instruction>();
        bool changed;
        var passes = 0;
        do
        {
            changed = false;
            foreach (var instruction in eligible)
            {
                if (refined.Contains(instruction)
                    || !instruction.Operands.Skip(1).All(operand =>
                        operand is Immediate
                        || IsBooleanArithmeticOperand(operand, instruction)
                        || IntegerResultType(operand, method) != null))
                    continue;

                if (!PropagateIntegerArithmetic(instruction, method))
                    continue;

                refined.Add(instruction);
                changed = true;
            }
        }
        while (changed && ++passes <= eligible.Length);

        return refined.Count;
    }

    private static bool IsBooleanArithmeticOperand(IOperand operand, Instruction instruction)
    {
        if (instruction.OperandWidth != 32
            || instruction.OpCode is not (OpCode.Add or OpCode.Subtract or OpCode.Multiply))
            return false;

        return operand switch
        {
            LocalVariable { Type: { FullName: "System.Boolean" } } => true,
            FieldReference { Field.FieldType: { FullName: "System.Boolean" } } => true,
            _ => false,
        };
    }

    private static bool IsRefinableStaleArithmeticReference(TypeAnalysisContext type) =>
        !type.IsValueType
        && type is not (ByRefTypeAnalysisContext or PointerTypeAnalysisContext
            or PinnedTypeAnalysisContext or RuntimeClassTypeAnalysisContext
            or StaticFieldStorageTypeAnalysisContext or RuntimeMethodInfoAnalysisContext
            or RuntimeFieldInfoAnalysisContext);

    // Logical operations on boolean flags stay boolean. Without this edge, negated/composed
    // branch conditions lose their type, become object locals, and decompile as numeric 0/1.
    internal static bool PropagateBooleanResult(Instruction instruction, SystemTypesContext types)
    {
        if (instruction.Operands[0] is not LocalVariable destination)
            return false;

        // ARM register/stack SSA can retain an earlier reference type after that
        // physical register is reused for a boolean flag. Replace it only when this
        // operation's complete inputs prove a Boolean result.
        var staleReferenceType = destination.Type is { } priorType
            && IsRefinableStaleArithmeticReference(priorType);
        if (destination.Type != null && !staleReferenceType)
            return false;

        bool SetBooleanType()
        {
            if (staleReferenceType)
            {
                destination.Type = types.SystemBooleanType;
                return true;
            }
            return SetTypeIfUnknown(destination, types.SystemBooleanType);
        }

        static bool IsBooleanType(TypeAnalysisContext? type) =>
            type?.FullName == "System.Boolean";

        if (instruction.OpCode == OpCode.Not)
            return instruction.Operands[1] is LocalVariable { Type: { } sourceType }
                && IsBooleanType(sourceType)
                && SetBooleanType();

        if (instruction.OpCode is not (OpCode.And or OpCode.Or or OpCode.Xor)
            || instruction.Operands.Count < 3)
            return false;

        var leftIsBoolean = instruction.Operands[1] is LocalVariable { Type: { } leftType }
            && IsBooleanType(leftType);
        var rightIsBoolean = instruction.Operands[2] is LocalVariable { Type: { } rightType }
            && IsBooleanType(rightType);
        if (!leftIsBoolean && !rightIsBoolean)
            return false;

        static bool IsBooleanOrBit(IOperand operand, bool isBoolean, bool andOperation) =>
            isBoolean
            || operand is Immediate { Value: 0 or 1 }
            // A canonical Boolean is only 0 or 1, so AND with an all-ones
            // low byte (or the full all-ones word) remains exactly 0 or 1.
            // Do not apply this to OR/XOR, which can produce non-Boolean bits.
            || andOperation && operand is Immediate { Value: -1 or 255 };

        return IsBooleanOrBit(instruction.Operands[1], leftIsBoolean, instruction.OpCode == OpCode.And)
            && IsBooleanOrBit(instruction.Operands[2], rightIsBoolean, instruction.OpCode == OpCode.And)
            && SetBooleanType();
    }

    internal static bool PropagateNumericConversion(Instruction instruction, SystemTypesContext types)
    {
        if (instruction.Operands is not [var destinationOperand, var sourceOperand, NumericConversion conversion])
            return false;

        var (sourceType, destinationType) = NumericConversionTypes.Get(conversion.Kind, types);

        var changed = false;
        if (sourceOperand is LocalVariable source && sourceType != null)
        {
            var staleSourceReference = source.Type is { } priorSourceType
                && IsRefinableStaleArithmeticReference(priorSourceType);
            changed |= SetOrRefineType(source, sourceType, staleSourceReference);
        }
        if (destinationOperand is LocalVariable destination && destinationType != null)
        {
            var staleDestinationReference = destination.Type is { } priorDestinationType
                && IsRefinableStaleArithmeticReference(priorDestinationType);
            changed |= SetOrRefineType(destination, destinationType, staleDestinationReference);
        }
        return changed;
    }

    private static TypeAnalysisContext? IntegerResultType(IOperand operand, MethodAnalysisContext method)
        => IntegerResultType(operand, method.AppContext.SystemTypes);

    private static TypeAnalysisContext? IntegerResultType(IOperand operand, SystemTypesContext types)
    {
        var type = operand switch
        {
            LocalVariable { Type: { } localType } => localType,
            FieldReference field => field.Field.FieldType,
            ArrayLength => types.SystemInt32Type,
            _ => null,
        };

        if (type is { IsEnumType: true })
            type = type.EnumUnderlyingType;

        return type?.FullName switch
        {
            "System.Byte" or "System.SByte" or "System.Int16" or "System.UInt16"
                or "System.Int32" or "System.Char" => types.SystemInt32Type,
            "System.UInt32" => types.SystemUInt32Type,
            "System.Int64" => types.SystemInt64Type,
            "System.UInt64" => types.SystemUInt64Type,
            _ => null,
        };
    }

    private static TypeAnalysisContext? FloatOperandType(IOperand operand, MethodAnalysisContext method) =>
        operand switch
        {
            FloatLiteral => method.AppContext.SystemTypes.SystemSingleType,
            DoubleLiteral => method.AppContext.SystemTypes.SystemDoubleType,
            LocalVariable { Type: { FullName: "System.Single" } single } => single,
            LocalVariable { Type: { FullName: "System.Double" } @double } => @double,
            _ => null,
        };

    private static bool PropagateMove(Instruction move, int pointerSize)
    {
        var destination = move.Operands[0];
        var source = move.Operands[1];

        // Move local, local: copy a known type in whichever direction is missing it.
        if (destination is LocalVariable destLocal && source is LocalVariable sourceLocal)
            return PropagateProducedType(destLocal, sourceLocal.Type) || SetTypeIfUnknown(sourceLocal, destLocal.Type);

        // Move local, field: a field load types its result with the field's type. This is the edge
        // that lets the loaded value go on to be the base of a further field access.
        if (destination is LocalVariable loadDest && source is FieldReference loadField)
            return PropagateProducedType(loadDest, loadField.Field.FieldType);

        // Move field, local: a field store types the stored value with the field's type.
        if (destination is FieldReference storeField && source is LocalVariable storeSource)
            return SetTypeIfUnknown(storeSource, storeField.Field.FieldType);

        // An element of T[] is a T, whether we loaded it (reference arrays) or only computed its address
        if (destination is LocalVariable { Type: null } elementDest
            && source is MemoryOperand { Base: LocalVariable { Type: SzArrayTypeAnalysisContext { ElementType: { } elementType } } } elementAccess
            && (elementAccess.Index != null || elementAccess.Addend >= 4L * pointerSize))
            return SetTypeIfUnknown(elementDest, elementType);

        // Move local, [byref]: dereferencing a managed pointer to a reference type yields that referent
        // (a struct byref accesses fields directly with no deref, so this only fires for class referents).
        if (destination is LocalVariable { Type: null } derefDest
            && source is MemoryOperand { Index: null, Scale: 0, Addend: 0, Base: LocalVariable { Type: ByRefTypeAnalysisContext { ElementType: { IsValueType: false } referent } } })
            return SetTypeIfUnknown(derefDest, referent);

        // Move local, [obj]: offset 0 of a reference-typed value is its klass pointer.
        if (destination is LocalVariable { Type: null } klassDest
            && source is MemoryOperand { Index: null, Scale: 0, Addend: 0, Base: LocalVariable { Type: { } baseType } }
            && baseType is not (RuntimeClassTypeAnalysisContext or StaticFieldStorageTypeAnalysisContext or RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext or ByRefTypeAnalysisContext)
            && !baseType.IsValueType)
            return SetTypeIfUnknown(klassDest, new RuntimeClassTypeAnalysisContext(baseType, baseType.DeclaringAssembly));

        return false;
    }

    // Absolute native reads which could not be resolved are emitted as typed defaults. A local
    // initially typed as object can later flow into a more specific reference field or call
    // parameter; preserve that known type so the generated placeholder is null (and the C# output
    // remains typed) instead of an IntPtr zero assigned through an object local. SSA gives each
    // candidate local a single definition, and conflicting use types are deliberately left alone.
    private static bool RefineAbsoluteMemoryPlaceholderTypes(List<Instruction> instructions)
    {
        var roots = new Dictionary<LocalVariable, LocalVariable>();
        var copies = new List<(LocalVariable Destination, LocalVariable Source)>();
        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.Move, Operands: [LocalVariable destination, var source] })
                continue;

            if (source is MemoryOperand { IsConstant: true })
                roots[destination] = destination;
            else if (source is LocalVariable sourceLocal)
                copies.Add((destination, sourceLocal));
        }

        // Copies retain the unresolved load's provenance, even when the address is forwarded through
        // one or more SSA locals before reaching a typed field or call parameter.
        var rootsChanged = true;
        while (rootsChanged)
        {
            rootsChanged = false;
            foreach (var copy in copies)
            {
                if (!roots.ContainsKey(copy.Destination) && roots.TryGetValue(copy.Source, out var root))
                {
                    roots.Add(copy.Destination, root);
                    rootsChanged = true;
                }
            }
        }

        var candidateTypes = new Dictionary<LocalVariable, TypeAnalysisContext>();
        var conflictingTypes = new HashSet<LocalVariable>();
        foreach (var instruction in instructions)
        {
            if (instruction is { OpCode: OpCode.Move, Operands: [FieldReference field, LocalVariable source] })
                AddCandidate(source, field.Field.FieldType);

            if (!instruction.IsCall
                || instruction.Operands[0] is not MethodAnalysisContext calledMethod)
                continue;

            var thisParamIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
            if (!calledMethod.IsStatic
                && calledMethod.DeclaringType is { } receiverType
                && thisParamIndex < instruction.Operands.Count
                && instruction.Operands[thisParamIndex] is LocalVariable receiver)
                AddCandidate(receiver, receiverType);

            var parameterOffset = calledMethod.IsStatic ? 1 : 2;
            if (instruction.OpCode == OpCode.Call)
                parameterOffset++;
            for (var i = parameterOffset; i < instruction.Operands.Count; i++)
            {
                var parameterIndex = i - parameterOffset;
                if (parameterIndex >= calledMethod.Parameters.Count
                    || calledMethod.Parameters[parameterIndex].ParameterType is not { } parameterType)
                    continue;

                if (parameterType is not ByRefTypeAnalysisContext
                    && instruction.Operands[i] is LocalVariable argument)
                    AddCandidate(argument, parameterType);
            }
        }

        var changed = false;
        foreach (var mapping in roots)
        {
            var local = mapping.Key;
            var root = mapping.Value;
            if (conflictingTypes.Contains(root)
                || !candidateTypes.TryGetValue(root, out var type)
                || (local.Type != null && local.Type.FullName != "System.Object"))
                continue;

            if (local.Type == null || local.Type.FullName == "System.Object")
            {
                local.Type = type;
                changed = true;
            }
        }

        return changed;

        void AddCandidate(LocalVariable local, TypeAnalysisContext type)
        {
            if (!roots.TryGetValue(local, out var root)
                || !CanJoinReferenceTypes(type)
                || type.FullName == "System.Object")
                return;

            if (candidateTypes.TryGetValue(root, out var existingType))
            {
                if (!ReferenceEquals(existingType, type))
                    conflictingTypes.Add(root);
            }
            else
                candidateTypes.Add(root, type);
        }
    }

    // A phi merges values from multiple predecessors. Keep value types exact, but use the nearest
    // common reference base when every input is known. Choosing the first input's concrete type
    // makes inference depend on predecessor order and can resolve fields or calls incorrectly.
    internal static bool PropagatePhi(Instruction phi, Dictionary<LocalVariable, Instruction?> definitions)
        => PropagatePhi(phi, definitions, null, null);

    private static bool PropagatePhi(
        Instruction phi,
        Dictionary<LocalVariable, Instruction?> definitions,
        ISILControlFlowGraph? graph,
        MethodAnalysisContext? method)
    {
        if (phi.Operands.Count < 2 || phi.Operands[0] is not LocalVariable destination)
            return false;

        var changed = NormalizeNullPhiInputs(phi, definitions);
        if (graph != null && destination.Type is { } phiDestinationType && CanJoinReferenceTypes(phiDestinationType))
            changed |= NormalizeProvenNullBooleanPhiInputs(phi, definitions, graph, method);
        var phiInputs = phi.Operands.Skip(1).ToArray();
        if (phiInputs.Any(input => input is not LocalVariable and not Immediate))
            return changed;

        var inputs = phiInputs.OfType<LocalVariable>().ToArray();
        var immediateInputs = phiInputs.OfType<Immediate>().ToArray();
        if (inputs.Length == 0)
            return changed;

        var knownInputs = inputs.Where(input => input.Type != null).ToArray();

        // ARMv7 switch/state values can pass through several untyped register phis before
        // reaching 32-bit CMP instructions. If every reaching definition is a small immediate
        // (or another phi with the same proof), and every use is a 32-bit comparison against
        // a non-zero small immediate, the value is an Int32, not an unknown object reference.
        if (destination.Type == null && graph != null && method != null
            && TryInferArmV7ImmediateComparisonPhi(
                phi, definitions, graph.Instructions, method.AppContext.SystemTypes))
            return true;

        // A small ARMv7 enum value can be selected into a core register and masked
        // before being passed to a managed method. This is a scalar I4 value even
        // when the And destination is already typed as an enum. Do not let the
        // untyped incoming Phi be emitted as an object local.
        if (destination.Type == null && method != null
            && TryInferArmV7ImmediateMaskPhi(
                phi, definitions, graph?.Instructions ?? [], method.AppContext.SystemTypes,
                method.AppContext.Binary.is32Bit))
            return true;

        // Forward: require every input to be known. For references, their nearest common class
        // base is a safe join and preserves inherited field/method resolution after a branch.
        if (destination.Type == null)
        {
            if (knownInputs.Length != inputs.Length || knownInputs.Length == 0)
                return changed;

            var inputType = knownInputs[0].Type!;
            if (knownInputs.All(input => ReferenceEquals(input.Type, inputType)))
            {
                if (!ArePhiImmediatesCompatible(inputType, immediateInputs))
                    return changed;
                return SetTypeIfUnknown(destination, inputType) || changed;
            }

            if (knownInputs.All(input => SameRuntimeHandleType(inputType, input.Type!)))
            {
                if (!ArePhiImmediatesCompatible(inputType, immediateInputs))
                    return changed;
                return SetTypeIfUnknown(destination, inputType) || changed;
            }

            if (knownInputs.Any(input => !CanJoinReferenceTypes(input.Type!)))
                return changed;

            for (var candidate = inputType; candidate != null; candidate = candidate.BaseType)
            {
                if (!CanJoinReferenceTypes(candidate))
                    continue;

                if (knownInputs.All(input => input.Type == candidate || input.Type!.IsAssignableTo(candidate)))
                {
                    if (!ArePhiImmediatesCompatible(candidate, immediateInputs))
                        continue;
                    return SetTypeIfUnknown(destination, candidate) || changed;
                }
            }

            return changed;
        }

        // Backward: a base/interface type on the result can safely type an unknown reference
        // input when every known input is assignable to it. Value and synthetic pointer types
        // still require an exact match to avoid conflating handles with managed objects.
        if (knownInputs.Length == 0)
            return changed;

        var destinationType = destination.Type;
        if (!ArePhiImmediatesCompatible(destinationType, immediateInputs))
            return changed;

        var canPropagateToUnknowns = knownInputs.All(input =>
            ReferenceEquals(input.Type, destinationType)
            || SameRuntimeHandleType(destinationType, input.Type!)
            || CanJoinReferenceTypes(input.Type!)
                && CanJoinReferenceTypes(destinationType)
                && input.Type!.IsAssignableTo(destinationType));
        if (!canPropagateToUnknowns)
            return changed;

        foreach (var input in inputs)
            changed |= SetTypeIfUnknown(input, destinationType);
        return changed;
    }

    internal static bool TryInferArmV7ImmediateComparisonPhi(
        Instruction phi,
        IReadOnlyDictionary<LocalVariable, Instruction?> definitions,
        IReadOnlyList<Instruction> instructions,
        SystemTypesContext types)
    {
        if (phi.OpCode != OpCode.Phi
            || phi.Operands.FirstOrDefault() is not LocalVariable destination
            || destination.Type != null)
            return false;

        // This inference is intentionally restricted to a switch-like value whose every
        // direct use is a 32-bit compare. A pointer/reference used for field access, calls,
        // memory addressing, or arbitrary arithmetic cannot satisfy this condition.
        var consumers = instructions.Where(instruction => instruction != phi
            && DeadCodeEliminator.UsedLocals(instruction)
                .Any(local => ReferenceEquals(local, destination)))
            .ToArray();
        if (consumers.Length == 0
            || consumers.Any(instruction =>
                instruction.OperandWidth != 32
                || instruction.OpCode is < OpCode.CheckEqual or > OpCode.CheckLessOrEqualUnsigned))
            return false;

        var hasNonZeroSwitchConstant = consumers.Any(instruction =>
            instruction.Operands.Skip(1).OfType<Immediate>()
                .Any(immediate => immediate.Value is >= -32768 and <= 32767 && immediate.Value != 0));
        if (!hasNonZeroSwitchConstant)
            return false;

        var inferredLocals = new HashSet<LocalVariable>();
        var completed = new HashSet<LocalVariable>();
        var visiting = new HashSet<LocalVariable>();
        var constants = new List<long>();

        bool Collect(IOperand operand)
        {
            if (operand is Immediate immediate)
            {
                if (immediate.Value is < -32768 or > 32767)
                    return false;
                constants.Add(immediate.Value);
                return true;
            }

            if (operand is not LocalVariable local)
                return false;

            if (local.Type != null)
                return local.Type == types.SystemInt32Type;

            if (completed.Contains(local))
                return true;
            if (!visiting.Add(local)
                || !definitions.TryGetValue(local, out var definition)
                || definition == null
                || !ReferenceEquals(definition.Destination, local))
                return false;

            inferredLocals.Add(local);
            bool valid;
            if (definition is { OpCode: OpCode.Move, Operands.Count: 2 }
                && definition.Operands[1] is Immediate moveValue)
            {
                valid = Collect(moveValue);
            }
            else if (definition is { OpCode: OpCode.Phi, Operands.Count: >= 2 })
            {
                valid = definition.Operands.Skip(1).All(Collect);
            }
            else
            {
                valid = false;
            }

            visiting.Remove(local);
            if (valid)
                completed.Add(local);
            return valid;
        }

        if (!phi.Operands.Skip(1).All(Collect)
            || constants.Count == 0
            || !constants.Any(value => value != 0))
            return false;

        // All upstream definitions have been proven to be small scalar constants; type every
        // node in the chain together so the Phi cannot be split into object-typed copies later.
        foreach (var local in inferredLocals)
            local.Type = types.SystemInt32Type;
        destination.Type = types.SystemInt32Type;
        return true;
    }

    internal static bool TryInferArmV7ImmediateMaskPhi(
        Instruction phi,
        IReadOnlyDictionary<LocalVariable, Instruction?> definitions,
        IReadOnlyList<Instruction> instructions,
        SystemTypesContext types,
        bool is32Bit)
    {
        if (!is32Bit
            || phi.OpCode != OpCode.Phi
            || phi.Operands.FirstOrDefault() is not LocalVariable destination
            || destination.Type != null
            || phi.Operands.Count < 2)
            return false;

        var consumers = instructions.Where(instruction => instruction != phi
            && DeadCodeEliminator.UsedLocals(instruction)
                .Any(local => ReferenceEquals(local, destination)))
            .ToArray();

        // Accept only a 32-bit And that masks this exact value by a byte-sized
        // literal and writes a value whose managed type is integral (including
        // an enum with an integral underlying type). Any other consumer rejects
        // the inference, especially calls and memory/field address operations.
        if (consumers.Length == 0
            || consumers.Any(instruction =>
                instruction is not
                {
                    OpCode: OpCode.And,
                    OperandWidth: 32,
                    Operands: [var result, LocalVariable source, Immediate mask]
                }
                || !ReferenceEquals(source, destination)
                || mask.Value is < 0 or > 255
                || IntegerResultType(result, types) == null))
            return false;

        var inferredLocals = new HashSet<LocalVariable>();
        var completed = new HashSet<LocalVariable>();
        var visiting = new HashSet<LocalVariable>();
        var constants = new List<long>();

        bool Collect(IOperand operand)
        {
            if (operand is Immediate immediate)
            {
                if (immediate.Value is < 0 or > 255)
                    return false;
                constants.Add(immediate.Value);
                return true;
            }

            if (operand is not LocalVariable local)
                return false;

            if (local.Type != null)
                return IntegerResultType(local, types) == types.SystemInt32Type;

            if (completed.Contains(local))
                return true;
            if (!visiting.Add(local)
                || !definitions.TryGetValue(local, out var definition)
                || definition == null
                || !ReferenceEquals(definition.Destination, local))
                return false;

            inferredLocals.Add(local);
            var valid = false;
            if (definition is { OpCode: OpCode.Move, Operands.Count: 2 }
                && definition.Operands[1] is Immediate moveValue)
            {
                valid = Collect(moveValue);
            }
            else if (definition is { OpCode: OpCode.Phi, Operands.Count: >= 2 })
            {
                valid = definition.Operands.Skip(1).All(Collect);
            }

            visiting.Remove(local);
            if (valid)
                completed.Add(local);
            return valid;
        }

        if (!phi.Operands.Skip(1).All(Collect)
            || constants.Count == 0
            || !constants.Any(value => value != 0))
            return false;

        foreach (var local in inferredLocals)
            local.Type = types.SystemInt32Type;
        destination.Type = types.SystemInt32Type;
        return true;
    }

    // Immediate is stored as a signed 64-bit value, while native 32-bit unsigned constants
    // may arrive sign-extended. Accept only bit patterns representable by the inferred stack type.
    // Zero remains valid for reference/null merges and for existing zero-initialized value merges.
    private static bool ArePhiImmediatesCompatible(TypeAnalysisContext inferredType, Immediate[] immediates)
    {
        if (immediates.Length == 0 || immediates.All(static immediate => immediate.Value == 0))
            return true;

        if (CanJoinReferenceTypes(inferredType)
            || inferredType is RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext)
            return false;

        var numericType = inferredType.IsEnumType ? inferredType.EnumUnderlyingType : inferredType;
        if (numericType == null)
            return false;

        return numericType.FullName switch
        {
            "System.Boolean" => immediates.All(static immediate => immediate.Value is 0 or 1),
            "System.SByte" => immediates.All(static immediate => immediate.Value >= sbyte.MinValue && immediate.Value <= sbyte.MaxValue),
            "System.Byte" => immediates.All(static immediate => immediate.Value >= byte.MinValue && immediate.Value <= byte.MaxValue),
            "System.Int16" => immediates.All(static immediate => immediate.Value >= short.MinValue && immediate.Value <= short.MaxValue),
            "System.UInt16" or "System.Char" => immediates.All(static immediate => immediate.Value >= 0 && immediate.Value <= ushort.MaxValue),
            "System.Int32" => immediates.All(static immediate => immediate.Value >= int.MinValue && immediate.Value <= int.MaxValue),
            // Values in the signed Int32 range may be sign-extended native representations of UInt32 bits.
            "System.UInt32" => immediates.All(static immediate => immediate.Value >= int.MinValue && immediate.Value <= uint.MaxValue),
            "System.Int64" or "System.UInt64" => true,
            _ => false,
        };
    }

    // A native metadata pointer can merge with integer zero in a shared IL2CPP body.
    // Turn only proven zero-only local inputs into constants on that phi edge, then infer
    // the merged type from its remaining typed inputs.
    private static bool NormalizeNullPhiInputs(Instruction phi,
        Dictionary<LocalVariable, Instruction?> definitions)
    {
        var hasReferenceInput = phi.Operands.Skip(1).OfType<LocalVariable>()
            .Any(input => input.Type is { } type && (CanJoinReferenceTypes(type)
                || type is RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext));
        if (!hasReferenceInput)
            return false;

        var changed = false;
        for (var i = 1; i < phi.Operands.Count; i++)
        {
            if (phi.Operands[i] is not LocalVariable local || !IsZeroValue(local, definitions, []))
                continue;

            phi.SetOperand(i, new Immediate(0));
            changed = true;
        }

        return changed;
    }

    // ARM32 returns both integer and reference values in r0. When an IL2CPP method
    // returns a managed reference, a zero in r0 on one control-flow edge is null even if
    // the same register was typed as Boolean by a preceding native bool-returning call.
    //
    // Normalize only a Boolean phi input whose exact incoming edge proves that the
    // Boolean is zero. This avoids the unsafe alternative of treating every bool/reference
    // phi as a nullable reference.
    private static bool NormalizeProvenNullBooleanPhiInputs(
        Instruction phi,
        Dictionary<LocalVariable, Instruction?> definitions,
        ISILControlFlowGraph graph,
        MethodAnalysisContext? method)
    {
        var trace = method?.ShouldTraceFfnovaSemantic == true;
        void Trace(string message)
        {
            if (trace)
                Console.WriteLine($"[FFNOVA_NULL_PHI_TRACE] Method={method!.FullName} {message}");
        }

        var destination = phi.Operands.FirstOrDefault() as LocalVariable;
        Trace($"ENTER Phi={phi}; destinationType={destination?.Type?.GetType().Name}:{destination?.Type?.FullName ?? "<unknown>"}; "
            + $"inputs=[{string.Join(" | ", phi.Operands.Skip(1).Select(input => input is LocalVariable local
                ? $"{local.Name}:{local.Type?.GetType().Name}:{local.Type?.FullName ?? "<unknown>"}"
                : input.ToString()))}]");

        if (phi.Operands[0] is not LocalVariable { Type: { } phiReferenceType }
            || !CanJoinReferenceTypes(phiReferenceType))
        {
            Trace("SKIP destination is not a joinable reference type.");
            return false;
        }

        var phiBlock = graph.Blocks.FirstOrDefault(block => block.Instructions.Contains(phi));
        if (phiBlock == null)
        {
            Trace("SKIP Phi instruction is not present in CFG blocks.");
            return false;
        }

        var predecessors = phiBlock.Predecessors;
        Trace($"BLOCK id={phiBlock.ID}; predecessors=[{string.Join(",", predecessors.Select(p => p.ID))}]; "
            + $"operandCount={phi.Operands.Count}; successorEdges=[{string.Join(" | ", predecessors.Select(p =>
                $"{p.ID}->[{string.Join(",", p.Successors.Select(s => s.ID))}]"))}]");
        if (predecessors.Count != phi.Operands.Count - 1)
        {
            Trace($"SKIP predecessor/operand mismatch ({predecessors.Count} != {phi.Operands.Count - 1}).");
            return false;
        }

        var changed = false;
        for (var predecessorIndex = 0; predecessorIndex < predecessors.Count; predecessorIndex++)
        {
            var operandIndex = predecessorIndex + 1;
            if (phi.Operands[operandIndex] is not LocalVariable booleanInput)
            {
                Trace($"INPUT[{predecessorIndex}] skip non-local operand={phi.Operands[operandIndex]}.");
                continue;
            }
            if (booleanInput.Type?.FullName != "System.Boolean")
            {
                Trace($"INPUT[{predecessorIndex}] skip type={booleanInput.Type?.FullName ?? "<unknown>"} local={booleanInput.Name}.");
                continue;
            }

            var predecessor = predecessors[predecessorIndex];
            var terminator = predecessor.Instructions.LastOrDefault();
            if (terminator is not
                {
                    OpCode: OpCode.ConditionalJump,
                    Operands.Count: >= 2
                } branch || branch.Operands[0] is not Block branchTarget)
            {
                Trace($"INPUT[{predecessorIndex}] skip predecessor={predecessor.ID}; terminator={terminator}; local={booleanInput.Name}.");
                continue;
            }

            bool conditionIsTrue;
            if (ReferenceEquals(branchTarget, phiBlock))
            {
                conditionIsTrue = true;
            }
            else if (predecessor.Successors.Contains(phiBlock)
                && predecessor.Successors.Contains(branchTarget))
            {
                conditionIsTrue = false;
            }
            else
            {
                // The phi input is not associated with either proven edge of this
                // conditional terminator. Do not infer a null value.
                Trace($"INPUT[{predecessorIndex}] skip edge mapping; predecessor={predecessor.ID}; branchTarget={branchTarget.ID}; phiBlock={phiBlock.ID}.");
                continue;
            }

            var provesZero = ConditionProvesZero(
                branch.Operands[1], conditionIsTrue, booleanInput, definitions, []);
            Trace($"INPUT[{predecessorIndex}] local={booleanInput.Name}; predecessor={predecessor.ID}; branchTarget={branchTarget.ID}; "
                + $"phiBlock={phiBlock.ID}; edgeConditionValue={conditionIsTrue}; branch={branch}; condition={branch.Operands[1]}; provesZero={provesZero}.");
            if (!provesZero)
                continue;

            phi.SetOperand(operandIndex, new Immediate(0));
            changed = true;
        }

        Trace($"EXIT changed={changed}; resultingPhi={phi}.");
        return changed;
    }

    internal static bool ConditionProvesZero(
        IOperand condition,
        bool conditionValue,
        LocalVariable soughtValue,
        Dictionary<LocalVariable, Instruction?> definitions,
        HashSet<LocalVariable> visited)
    {
        if (condition is not LocalVariable local
            || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition)
            || definition == null)
            return false;

        switch (definition.OpCode)
        {
            case OpCode.Move when definition.Operands.Count == 2:
                return ConditionProvesZero(
                    definition.Operands[1], conditionValue, soughtValue, definitions, visited);

            case OpCode.Not when definition.Operands.Count == 2:
                return ConditionProvesZero(
                    definition.Operands[1], !conditionValue, soughtValue, definitions, visited);

            case OpCode.CheckEqual:
            case OpCode.CheckNotEqual:
            {
                if (definition.Operands.Count != 3)
                    return false;

                // CheckEqual is true exactly when its inputs are equal; CheckNotEqual
                // is true exactly when they differ. A false CheckNotEqual or a true
                // CheckEqual against zero proves the compared native Boolean is zero.
                var equalityHolds = definition.OpCode == OpCode.CheckEqual
                    ? conditionValue
                    : !conditionValue;

                if (definition.Operands[2] is Immediate { Value: 0 })
                    return equalityHolds
                        && IsIdentityOfValue(definition.Operands[1], soughtValue, definitions, []);
                if (definition.Operands[1] is Immediate { Value: 0 })
                    return equalityHolds
                        && IsIdentityOfValue(definition.Operands[2], soughtValue, definitions, []);

                // A canonical Boolean is exactly 0 or 1. Therefore a proven
                // not-equal-to-one edge also proves the Boolean is zero:
                //   CheckEqual(flag, 1) with a false edge, or
                //   CheckNotEqual(flag, 1) with a true edge.
                // Never apply this rule to integers/enums or pointer-like locals.
                if (!equalityHolds
                    && soughtValue.Type?.FullName == "System.Boolean"
                    && (definition.Operands[2] is Immediate { Value: 1 }
                        && IsIdentityOfValue(definition.Operands[1], soughtValue, definitions, [])
                        || definition.Operands[1] is Immediate { Value: 1 }
                        && IsIdentityOfValue(definition.Operands[2], soughtValue, definitions, [])))
                    return true;
                return false;
            }

            default:
                return false;
        }
    }

    private static bool IsIdentityOfValue(
        IOperand expression,
        LocalVariable soughtValue,
        Dictionary<LocalVariable, Instruction?> definitions,
        HashSet<LocalVariable> visited)
    {
        if (ReferenceEquals(expression, soughtValue))
            return true;

        if (expression is not LocalVariable local
            || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition)
            || definition == null
            || definition.Operands.Count != 3)
            return false;

        var left = definition.Operands[1];
        var right = definition.Operands[2];

        // Follow only exact 32-bit identity operations observed in ARM condition
        // construction. No general algebraic simplification is performed here.
        switch (definition.OpCode)
        {
            case OpCode.Subtract when right is Immediate { Value: 0 }:
            case OpCode.Add when right is Immediate { Value: 0 }:
            case OpCode.Or when right is Immediate { Value: 0 }:
            case OpCode.Xor when right is Immediate { Value: 0 }:
            case OpCode.And when right is Immediate { Value: -1 }:
                return IsIdentityOfValue(left, soughtValue, definitions, visited);

            case OpCode.Add or OpCode.Or or OpCode.Xor
                when left is Immediate { Value: 0 }:
                return IsIdentityOfValue(right, soughtValue, definitions, visited);

            default:
                return false;
        }
    }

    private static bool IsZeroValue(IOperand operand, Dictionary<LocalVariable, Instruction?> definitions,
        HashSet<LocalVariable> seen)
    {
        if (operand is Immediate { Value: 0 })
            return true;

        return operand is LocalVariable local && seen.Add(local)
            && definitions.TryGetValue(local, out var definition)
            && definition is { OpCode: OpCode.Move, Operands: [LocalVariable, var source] }
            && IsZeroValue(source, definitions, seen);
    }

    private static bool SameRuntimeHandleType(TypeAnalysisContext left, TypeAnalysisContext right) =>
        (left, right) switch
        {
            (RuntimeClassTypeAnalysisContext a, RuntimeClassTypeAnalysisContext b) =>
                SameType(a.RepresentedType, b.RepresentedType),
            (StaticFieldStorageTypeAnalysisContext a, StaticFieldStorageTypeAnalysisContext b) =>
                SameType(a.OwnerType, b.OwnerType),
            (RuntimeMethodInfoAnalysisContext a, RuntimeMethodInfoAnalysisContext b) =>
                ReferenceEquals(a.RepresentedMethod, b.RepresentedMethod),
            (RuntimeFieldInfoAnalysisContext a, RuntimeFieldInfoAnalysisContext b) =>
                ReferenceEquals(a.RepresentedField, b.RepresentedField),
            _ => false,
        };

    private static bool CanJoinReferenceTypes(TypeAnalysisContext type) =>
        !type.IsValueType
        && type is not (ByRefTypeAnalysisContext or PointerTypeAnalysisContext or PinnedTypeAnalysisContext
            or RuntimeClassTypeAnalysisContext or StaticFieldStorageTypeAnalysisContext
            or RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext);

    private static bool PropagateFromCallResults(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;
        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall || instruction.Operands[0] is not MethodAnalysisContext calledMethod
                || instruction.Destination is not LocalVariable returnValue)
                continue;

            var producedType = calledMethod.Name is ".ctor" or ".cctor" ? calledMethod.DeclaringType : calledMethod.ReturnType;
            if (producedType != method.AppContext.SystemTypes.SystemVoidType)
                changed |= PropagateCallResultType(returnValue, producedType);
        }
        return changed;
    }

    private static bool PropagateFromCallParameters(List<Instruction> instructions)
    {
        var changed = false;

        // A lea and the call it's passed to are still separate here. The address only gets folded into the
        // call later, so an argument's address-of has to be found through the local carrying it.
        var addressesOf = new Dictionary<LocalVariable, LocalVariable>();
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode == OpCode.Move
                && instruction.Operands[0] is LocalVariable pointer
                && instruction.Operands[1] is AddressOf { Target: LocalVariable pointee })
                addressesOf[pointer] = pointee;
        }

        LocalVariable? Addressed(IOperand operand) => operand switch
        {
            AddressOf { Target: LocalVariable direct } => direct,
            LocalVariable local when addressesOf.TryGetValue(local, out var indirect) => indirect,
            _ => null
        };

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall)
                continue;

            if (instruction.Operands[0] is not MethodAnalysisContext calledMethod)
                continue;

            // Return value: a constructor yields its declaring type, otherwise the declared return type.
            if (instruction.Destination is LocalVariable returnValue)
            {
                var producedType = calledMethod.Name is ".ctor" or ".cctor" ? calledMethod.DeclaringType : calledMethod.ReturnType;

                if (producedType != calledMethod.AppContext.SystemTypes.SystemVoidType)
                    changed |= PropagateCallResultType(returnValue, producedType);
            }

            // Call operands
            // 0. Target
            // 1. ReturnValue
            // 2. thisParam
            // ... parameters

            // CallVoid operands
            // 0. Target
            // 1. thisParam
            // ... parameters
            var thisParamIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;

            // 'this' param
            if (!calledMethod.IsStatic
                && instruction.Operands[thisParamIndex] is LocalVariable thisParam)
            {
                changed |= SetTypeIfUnknown(thisParam, calledMethod.DeclaringType);
            }

            // Value type instance method, first arg is address of value, but we need to type the value
            if (!calledMethod.IsStatic
                && Addressed(instruction.Operands[thisParamIndex]) is { } addressedReceiver
                && calledMethod.DeclaringType is { IsValueType: true } valueType)
            {
                changed |= SetTypeIfUnknown(addressedReceiver, valueType);
            }

            // Remaining arguments map positionally onto the callee's declared parameters.
            var paramOffset = calledMethod.IsStatic ? 1 : 2;
            if (instruction.OpCode == OpCode.Call) // Skip the return value operand
                paramOffset += 1;

            for (var i = paramOffset; i < instruction.Operands.Count; i++)
            {
                var parameterIndex = i - paramOffset;
                if (parameterIndex > calledMethod.Parameters.Count - 1) // Probably MethodInfo*
                    continue;

                var parameterType = calledMethod.Parameters[parameterIndex].ParameterType;

                if (parameterType is ByRefTypeAnalysisContext { ElementType: { } referencedType }
                    && Addressed(instruction.Operands[i]) is { } referenced)
                {
                    changed |= SetTypeIfUnknown(referenced, referencedType);
                    continue;
                }

                if (instruction.Operands[i] is LocalVariable local)
                    changed |= SetTypeIfUnknown(local, parameterType);
            }
        }

        return changed;
    }

    private static void PropagateFromParameters(MethodAnalysisContext method)
    {
        // 'this'
        if (!method.IsStatic)
        {
            var thisLocal = method.ParameterLocals.FirstOrDefault(p => p.IsThis);
            if (thisLocal != null)
                thisLocal.Type = method.DeclaringType is { GenericParameters.Count: > 0 } generic
                    ? new GenericInstanceTypeAnalysisContext(generic, generic.GenericParameters)
                    : method.DeclaringType;
        }

        if (method.ParameterLocals.FirstOrDefault(p => p.IsMethodInfo) is { } methodInfoLocal && method.DeclaringType is { } owner)
            methodInfoLocal.Type = new RuntimeMethodInfoAnalysisContext(method, owner.DeclaringAssembly);

        if (method.Parameters.Count == 0)
            return;

        // ParameterLocals is sparse: unused parameters may have no local. Use the ABI slot,
        // so a later argument is never assigned the type of a skipped one.
        var offset = method.IsStatic ? 0 : 1;
        for (var i = 0; i < method.Parameters.Count && i + offset < method.ParameterOperands.Count; i++)
        {
            if (method.ParameterOperands[i + offset] is Register register
                && method.ParameterLocals.FirstOrDefault(local => local.Register == register
                    && !local.IsThis && !local.IsMethodInfo) is { } argument)
                argument.Type = method.Parameters[i].ParameterType;
        }
    }

    private static void PropagateFromReturn(MethodAnalysisContext method, List<Instruction> instructions)
    {
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Return)
                continue;

            if (instruction.Operands.Count == 1 && instruction.Operands[0] is LocalVariable local)
                local.Type = method.ReturnType;
        }
    }
}
