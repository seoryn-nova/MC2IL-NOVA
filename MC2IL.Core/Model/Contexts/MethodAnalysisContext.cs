using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Logging;
using MC2IL.Core.Utils;
using LibMC2IL;
using LibMC2IL.Metadata;
using StableNameDotNet.Providers;

namespace MC2IL.Core.Model.Contexts;

/// <summary>
/// Represents one method within the application. Can be analyzed to attempt to reconstruct the function body.
/// </summary>
public class MethodAnalysisContext : HasGenericParameters, IMethodInfoProvider, ISIL.IOperand
{
    /// <summary>
    /// The underlying metadata for the method.
    ///
    /// Nullable iff this is a subclass.
    /// </summary>
    public readonly Il2CppMethodDefinition? Definition;

    /// <summary>
    /// The analysis context for the declaring type of this method.
    /// </summary>
    public readonly TypeAnalysisContext? DeclaringType;

    /// <summary>
    /// The address of this method as defined in the underlying metadata.
    /// </summary>
    public virtual ulong UnderlyingPointer => Definition?.MethodPointer ?? throw new("Subclasses of MethodAnalysisContext should override UnderlyingPointer");

    public ulong Rva => UnderlyingPointer == 0 ? 0 : AppContext.Binary.GetRva(UnderlyingPointer);

    /// <summary>
    /// The raw method body as machine code in the active instruction set.
    /// </summary>
    public BinarySlice RawBytes = BinarySlice.Empty;

    /// <summary>
    /// The first-stage-analyzed Instruction-Set-Independent Language Instructions.
    /// </summary>
    public List<Instruction>? ConvertedIsil;

    /// <summary>
    /// All ISIL local variables.
    /// </summary>
    public List<LocalVariable> Locals = [];

    /// <summary>
    /// Operands used as parameters.
    /// </summary>
    public List<ISIL.IOperand> ParameterOperands = [];

    /// <summary>
    /// The control flow graph for this method, if one is built.
    /// </summary>
    public ISILControlFlowGraph? ControlFlowGraph;

    /// <summary>
    /// Dominance info for the control flow graph.
    /// </summary>
    public DominatorInfo? DominatorInfo;

    public List<string> AnalysisWarnings = [];

    // -1 means no method-size cutoff. Set a positive value only when an operator explicitly
    // wants to cap analysis. The default must attempt large game methods instead of silently
    // replacing them with empty bodies.
    public static int MaxMethodSizeBytes = -1;

    public List<ParameterAnalysisContext> Parameters = [];

    public List<LocalVariable> ParameterLocals = [];

    /// <summary>
    /// Does this method return void?
    /// </summary>
    public bool IsVoid => ReturnType == AppContext.SystemTypes.SystemVoidType;

    public bool IsStatic => (Attributes & MethodAttributes.Static) != 0;

    public bool IsVirtual => (Attributes & MethodAttributes.Virtual) != 0;

    public bool IsAbstract => (Attributes & MethodAttributes.Abstract) != 0;

    public bool IsNewSlot => (Attributes & MethodAttributes.NewSlot) != 0;

    public bool IsFinal => (Attributes & MethodAttributes.Final) != 0;

    protected override int CustomAttributeIndex => Definition?.customAttributeIndex ?? throw new("Subclasses of MethodAnalysisContext should override CustomAttributeIndex if they have custom attributes");

    public override AssemblyAnalysisContext CustomAttributeAssembly => DeclaringType?.DeclaringAssembly ?? throw new("Subclasses of MethodAnalysisContext should override CustomAttributeAssembly if they have custom attributes");

    /// <summary>Attributes attached to the return parameter, when IL2CPP provides its token.</summary>
    public HasCustomAttributes? ReturnParameterCustomAttributes { get; }

    public override string DefaultName => Definition?.Name ?? throw new("Subclasses of MethodAnalysisContext should override DefaultName");

    public string FullName => DeclaringType == null ? Name : $"{DeclaringType.FullName}::{Name}";

    public string FullNameWithSignature => $"{ReturnType.FullName} {FullName}({string.Join(", ", Parameters.Select(p => p.HumanReadableSignature))})";

    public virtual MethodAttributes DefaultAttributes => Definition?.Attributes ?? throw new($"Subclasses of MethodAnalysisContext should override {nameof(DefaultAttributes)}");

    public virtual MethodAttributes? OverrideAttributes { get; set; }

    public MethodAttributes Attributes
    {
        get => OverrideAttributes ?? DefaultAttributes;
        set => OverrideAttributes = value;
    }

    public virtual MethodImplAttributes DefaultImplAttributes => Definition?.MethodImplAttributes ?? throw new($"Subclasses of MethodAnalysisContext should override {nameof(DefaultImplAttributes)}");

    public virtual MethodImplAttributes? OverrideImplAttributes { get; set; }

    public MethodImplAttributes ImplAttributes
    {
        get => OverrideImplAttributes ?? DefaultImplAttributes;
        set => OverrideImplAttributes = value;
    }

    public MethodAttributes Visibility
    {
        get
        {
            return Attributes & MethodAttributes.MemberAccessMask;
        }
        set
        {
            Attributes = (Attributes & ~MethodAttributes.MemberAccessMask) | (value & MethodAttributes.MemberAccessMask);
        }
    }

    private List<GenericParameterTypeAnalysisContext>? _genericParameters;
    public override List<GenericParameterTypeAnalysisContext> GenericParameters
    {
        get
        {
            // Lazy load the generic parameters
            _genericParameters ??= Definition?.GenericContainer?.GenericParameters.Select(p => new GenericParameterTypeAnalysisContext(p, this)).ToList() ?? [];
            return _genericParameters;
        }
    }

    private ushort Slot => Definition?.slot ?? ushort.MaxValue;

    public virtual TypeAnalysisContext DefaultReturnType => AppContext.ResolveIl2CppType(Definition?.RawReturnType) ?? throw new($"Subclasses of MethodAnalysisContext should override {nameof(DefaultReturnType)}");

    public TypeAnalysisContext? OverrideReturnType { get; set; }

    //TODO Support custom attributes on return types (v31 feature)
    public TypeAnalysisContext ReturnType
    {
        get => OverrideReturnType ?? DefaultReturnType;
        set => OverrideReturnType = value;
    }

    public MethodAnalysisContext? BaseMethod
    {
        get
        {
            if (Definition == null)
                return null;

            var vtable = DeclaringType?.Definition?.VTable;
            if (vtable == null)
                return null;

            for (var i = 0; i < vtable.Length; ++i)
            {
                var vtableEntry = vtable[i];
                if (vtableEntry is null or { Type: not MetadataUsageType.MethodDef } || vtableEntry.AsMethod() != Definition)
                    continue;

                if (IsInterfaceSlot(this, i))
                {
                    continue;
                }

                var baseType = DeclaringType?.DefaultBaseType;
                while (baseType is not null)
                {
                    if (TryGetMethodForSlot(baseType, i, out var method))
                    {
                        return method;
                    }
                    baseType = baseType.DefaultBaseType;
                }
            }
            return null;
        }
    }

    private List<MethodAnalysisContext>? _overrides;

    /// <summary>
    /// The set of interface methods which this method explicitly overrides.
    /// </summary>
    public List<MethodAnalysisContext> Overrides
    {
        get
        {
            // Lazy load the overrides
            return _overrides ??= GetOverrides().ToList();
        }
    }

    private IEnumerable<MethodAnalysisContext> GetOverrides()
    {
        if (Definition == null)
            return [];

        var declaringTypeDefinition = DeclaringType?.Definition;
        if (declaringTypeDefinition == null)
            return [];

        var vtable = declaringTypeDefinition.VTable;
        if (vtable == null)
            return [];

        return GetOverriddenMethods(declaringTypeDefinition, vtable);

        IEnumerable<MethodAnalysisContext> GetOverriddenMethods(Il2CppTypeDefinition declaringTypeDefinition, MetadataUsage?[] vtable)
        {
            for (var i = 0; i < vtable.Length; ++i)
            {
                var vtableEntry = vtable[i];
                if (vtableEntry is null or { Type: not MetadataUsageType.MethodDef })
                    continue;

                if (vtableEntry.AsMethod() != Definition)
                    continue;

                // Interface inheritance
                foreach (var interfaceOffset in declaringTypeDefinition.InterfaceOffsets)
                {
                    if (i >= interfaceOffset.offset)
                    {
                        var interfaceTypeContext = AppContext.ResolveIl2CppType(interfaceOffset.Type);
                        var slot = i - interfaceOffset.offset;
                        if (TryGetMethodForSlot(interfaceTypeContext, slot, out var method) && !IsInterfaceSlot(method, slot))
                        {
                            yield return method;
                        }
                    }
                }
            }
        }
    }

    private static bool IsInterfaceSlot(MethodAnalysisContext method, int slot)
    {
        var declaringTypeDefinition = method.DeclaringType?.Definition;
        if (declaringTypeDefinition == null)
            return false;

        foreach (var interfaceOffset in declaringTypeDefinition.InterfaceOffsets)
        {
            if (slot >= interfaceOffset.offset)
            {
                var interfaceTypeContext = method.AppContext.ResolveIl2CppType(interfaceOffset.Type);
                if (HasMethodForSlot(interfaceTypeContext, slot - interfaceOffset.offset))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static bool HasMethodForSlot(TypeAnalysisContext declaringType, int slot)
    {
        if (declaringType is GenericInstanceTypeAnalysisContext genericInstanceType)
        {
            return genericInstanceType.GenericType.Methods.Any(m => m.Slot == slot);
        }
        else
        {
            return declaringType.Methods.Any(m => m.Slot == slot);
        }
    }

    private static bool TryGetMethodForSlot(TypeAnalysisContext declaringType, int slot, [NotNullWhen(true)] out MethodAnalysisContext? method)
    {
        if (declaringType is GenericInstanceTypeAnalysisContext genericInstanceType)
        {
            var genericMethod = genericInstanceType.GenericType.Methods.FirstOrDefault(m => m.Slot == slot);
            if (genericMethod is not null)
            {
                method = new ConcreteGenericMethodAnalysisContext(genericMethod, genericInstanceType.GenericArguments, []);
                return true;
            }
        }
        else
        {
            var baseMethod = declaringType.Methods.FirstOrDefault(m => m.Slot == slot);
            if (baseMethod is not null)
            {
                method = baseMethod;
                return true;
            }
        }

        method = null;
        return false;
    }

    public MethodAnalysisContext(Il2CppMethodDefinition? definition, TypeAnalysisContext parent) : base(definition?.token ?? 0, parent.AppContext)
    {
        DeclaringType = parent;
        Definition = definition;

        if (Definition != null)
        {
            InitCustomAttributeData();

            // A parameter token with row ID zero means there is no return parameter entry.
            var returnToken = Definition.returnParameterToken;
            if ((returnToken & 0x00FFFFFF) != 0)
                ReturnParameterCustomAttributes = new ReturnParameterAttributeContext(this, returnToken);

            for (var i = 0; i < Definition.InternalParameterData!.Length; i++)
            {
                var parameterDefinition = Definition.InternalParameterData![i];
                Parameters.Add(new(parameterDefinition, i, this));
            }
        }
    }

    private sealed class ReturnParameterAttributeContext : HasCustomAttributes
    {
        private readonly MethodAnalysisContext _method;

        public ReturnParameterAttributeContext(MethodAnalysisContext method, uint token) : base(token, method.AppContext)
        {
            _method = method;
            InitCustomAttributeData();
        }

        protected override int CustomAttributeIndex => -1;
        public override AssemblyAnalysisContext CustomAttributeAssembly => _method.CustomAttributeAssembly;
        public override string ToString() => $"Return parameter of {_method}";
    }

    public void EnsureRawBytes()
    {
        //Some abstract methods (on interfaces, no less) apparently have a body? Unity doesn't support default interface methods so idk what's going on here.
        //E.g. UnityEngine.Purchasing.AppleCore.dll: UnityEngine.Purchasing.INativeAppleStore::SetUnityPurchasingCallback on among us (itch.io build)
        if (UnderlyingPointer != 0 && !DefaultAttributes.HasFlag(MethodAttributes.Abstract))
        {
            RawBytes = AppContext.InstructionSet.GetRawBytesForMethod(this, this is AttributeGeneratorMethodAnalysisContext);

            if (RawBytes.Length == 0)
            {
                Logger.VerboseNewline("\t\t\tUnexpectedly got 0-byte method body for " + this + $". Pointer was 0x{UnderlyingPointer:X}", "MAC");
            }
        }
    }

    protected MethodAnalysisContext(ApplicationAnalysisContext context) : base(0, context)
    { }

    [MemberNotNull(nameof(ConvertedIsil))]
    public void Analyze()
    {
        if (MaxMethodSizeBytes > 0 && RawBytes.Length > MaxMethodSizeBytes)
        {
            Logger.WarnNewline($"Method {FullName} is too big ({RawBytes.Length} bytes), skipping analysis.");
            ConvertedIsil = [];
            return;
        }

        if (ConvertedIsil != null)
            return;

        if (UnderlyingPointer == 0)
        {
            ConvertedIsil = [];
            return;
        }

        ConvertedIsil = AppContext.InstructionSet.GetIsilFromMethod(this);
        ParameterOperands = AppContext.InstructionSet.GetParameterOperandsFromMethod(this);
        TraceFfnovaSemantic("ISIL_DECODED", ConvertedIsil);

        if (ConvertedIsil.Count == 0)
            return; //Nothing to do, empty function

        ControlFlowGraph = new ISILControlFlowGraph(ConvertedIsil);

        // Resolve uniquely addressed ARMv7 managed calls while outgoing stack arguments
        // are still StackOffset operands. StackAnalyzer will normalize them into the
        // corresponding SSA locals at each call site.
        MetadataResolver.ResolveDirectCallsBeforeStackAnalysis(this);

        StackAnalyzer.Analyze(this);
        TraceFfnovaSemantic("STACK_ANALYZED");
        Arm64StackValueRecovery.Run(this);
        ValueTypeReceiverRecovery.BindStackConstructorReceivers(this);

        // Dominator info must be computed after stack analysis, which removes unreachable/empty
        // blocks and would otherwise leave the dominator tree out of sync with the graph SSA sees.
        DominatorInfo = new DominatorInfo(ControlFlowGraph);

        // Create locals
        SsaForm.Build(this);
        LocalVariables.CreateAll(this);
        TraceFfnovaSemantic("SSA_INITIALIZED");
        PackedInt32PairArgumentRecovery.Run(this);
        Arm64FloatPairRecovery.Run(this);
        FloatLiteralRecovery.RecoverPackedFieldInitializers(this);
        FloatLiteralRecovery.RecoverNativeLoads(this);

        // Fold the explicit per-comparison flag arithmetic back into single relational comparisons,
        // then eliminate the now-dead flag computations. Both run in SSA form, where each
        // flag/temporary has a single, version-stable definition.
        FlagConditionRecovery.Run(this);

        // Resolve call targets, strings and getters, then run the combined type-propagation and
        // field-resolution fixpoint - all while still in SSA form, so every local is
        // single-assignment and a type, once known, is stable for that value.
        MetadataResolver.ResolveAll(this);
        TraceFfnovaSemantic("METADATA_RESOLVED");
        TraceFfnovaCallTargets("METADATA_RESOLVED");
        FloatAggregateRecovery.RecoverAggregateStackReceivers(this);
        DeadCodeEliminator.Run(this);

        // Resolve KeyFunctionAddress calls, then collect what removing the write barriers left dead.
        KeyFunctionRecovery.Run(this);
        TraceFfnovaCallTargets("KEY_FUNCTION_RECOVERY");
        DeadCodeEliminator.Run(this);

        // Delete any il2cpp_codegen_initialize_runtime_metadata/il2cpp_codegen_initialize_method
        MetadataInitGuardRemover.Run(this);

        // Materialize remaining metadata-init calls as handle copies before type propagation.
        // Their results can be MethodInfo* arguments to shared generic bodies; resolving those
        // calls requires the runtime method context to flow through this copy first.
        MetadataInitGuardRemover.RewriteUnguardedInits(this);

        // Delete inlined GC write barriers
        WriteBarrierRecovery.Run(this);

        // Interface slow-path operands can be loaded from Il2CppClass* metadata
        // slots. Resolve those local memory-read types before matching the helper's
        // interface argument; ResolveAll runs earlier while several such locals
        // still have no managed type attached.
        LocalVariables.ResolveTypesAndFields(this);
        TraceFfnovaCallTargets("LOCAL_TYPES_FIELDS_BEFORE_INTERFACE_DISPATCH");

        InterfaceDispatchRecovery.Run(this);
        TraceFfnovaCallTargets("INTERFACE_DISPATCH_RECOVERY");

        // Re-run the type fixpoint after direct interface calls have replaced the
        // native VirtualInvokeData dispatch sequence.
        LocalVariables.ResolveTypesAndFields(this);
        TraceFfnovaCallTargets("LOCAL_TYPES_FIELDS");

        // Recover the opaque ARMv7 il2cpp_vm_object_is_inst helper after runtime
        // Il2CppClass pointers have converged to represented managed types.
        var recoveredArmV7IsInstanceHelpers = MetadataResolver.ResolveArmV7IsInstanceHelpers(this);
        if (recoveredArmV7IsInstanceHelpers > 0)
        {
            TraceFfnovaCallTargets("ARMV7_ISINSTANCE_HELPER_RECOVERY");
            LocalVariables.ResolveTypesAndFields(this);
        }

        // Resolve the stripped FF 1.62.2 Class::Init helper after class-pointer
        // locals and static fields have received their managed types. Resolving it
        // earlier can lose this exact type evidence and leaves stale ABI spill args.
        if (MetadataResolver.ResolveVerifiedArmV7ClassInitCalls(this))
        {
            TraceFfnovaCallTargets("LATE_CLASS_INIT_RECOVERY");
            DeadCodeEliminator.Run(this);
        }

        // Revisit Unity 2018 ARMv7 Class::Init guards after the verified native
        // helper calls have been removed. This is deliberately later than helper
        // elision: the duplicate GameFacade slow path may now contain only the
        // repeated CurrentGame field load/null-check. The same-field dominance,
        // null-edge, phi, and side-effect proofs still gate removal; a later
        // guard after a virtual call remains intact.
        if (MetadataInitGuardRemover.RemoveVerifiedArmV7CctorGuardsAfterFieldResolution(this))
        {
            TraceFfnovaCallTargets("POST_CLASS_INIT_ELISION_CCTOR_GUARD_RECOVERY");
            DeadCodeEliminator.Run(this);
        }

        // Some ARMv7 null-check helpers are only provable after receiver type propagation.
        // Retry the exact single-predecessor null-edge proof now that reference types are known.
        MetadataResolver.ResolveProvenNullReceiverThrows(this);
        TraceFfnovaCallTargets("LATE_NULL_THROW_RECOVERY");

        ValueTypeReceiverRecovery.ResolveStaticFieldAddresses(this);
        MetadataInitGuardRemover.RunClassReloads(this);
        MetadataResolver.RecoverDelegateTargets(this);
        LocalVariables.RecoverFloatAggregateSources(this);

        // A struct-valued native getter may load each component separately and return its hidden
        // buffer pointer. Once field offsets are known, collapse the safe straight-line shape back
        // to the single managed field return.
        MetadataResolver.ResolveSimpleStructGetter(this);
        TraceFfnovaCallTargets("SIMPLE_STRUCT_GETTER");

        // Needs the MethodInfo* receivers typed, so runs after resolution unlike the class-init guards
        MetadataInitGuardRemover.RunRgctx(this);
        TraceFfnovaCallTargets("RGCTX_GUARD_REMOVAL");

        // Needs type resolved for delegate locals
        DelegateInvokeRecovery.Run(this);
        TraceFfnovaCallTargets("DELEGATE_INVOKE_RECOVERY");
        BooleanFlagSimplifier.Run(this);
        DeadCodeEliminator.Run(this);

        if (AppContext.ReuseSingletonInstances)
            SingletonInstanceReuse.Run(this);

        // Copy/constant propagation belongs in SSA, where one definition dominates all uses and phis
        // make joins explicit, so forwarding a value is an unconditional global substitution.
        SsaSimplifier.Run(this);
        TraceFfnovaCallTargets("SSA_SIMPLIFICATION");
        // Resolve native memory accesses against the recovered IL2CPP field offsets
        // for both supported ARM ABIs. The resolver itself guards ARM64-only address
        // folding and uses the target pointer size for ARMv7/ARM64 field layouts.
        MetadataResolver.ResolveFieldOffsets(this);
        TraceFfnovaSemantic("FIELD_OFFSETS_RESOLVED");
        TraceFfnovaCallTargets("FIELD_OFFSETS_RESOLVED");

        // C# generic code can contain a redundant isinst T on a value already
        // returned as T (for example Activator.CreateInstance<T> in UI view
        // construction). Preserve null semantics, then fold later contradictory
        // null branches only when a dominating CFG edge proves the same SSA value
        // non-null on every path.
        var identityInstanceCasts = MetadataResolver.ResolveIdentityIsInstanceCasts(this);
        var dominatedNullBranches = MetadataResolver.SimplifyDominatedNullCheckBranches(this);
        if (identityInstanceCasts != 0 || dominatedNullBranches != 0)
        {
            TraceFfnovaCallTargets("IDENTITY_ISINSTANCE_AND_DOMINATED_NULL_GUARD");
            DeadCodeEliminator.Run(this);
        }

        // ARMv7 object-header reads are typed as virtual-dispatch-only runtime-class
        // handles by ResolveFieldOffsets. Resolve their vtable calls only after those
        // managed receiver types are known; the earlier ResolveAll pass cannot see them.
        if (MetadataResolver.ResolveVirtualCalls(this))
        {
            TraceFfnovaCallTargets("LATE_VIRTUAL_DISPATCH_RECOVERY");
            MetadataResolver.RevalidatePostSsaInstanceCallReceivers(this);
            DeadCodeEliminator.Run(this);
            TraceFfnovaCallTargets("LATE_VIRTUAL_DISPATCH_VALIDATION");
        }
        FloatLiteralRecovery.RecoverTypedBitCopies(this);
        Arm64FloatFieldAddressRecovery.Run(this);
        ValueTypeReceiverRecovery.ResolveRefArgumentFieldAddresses(this);
        FloatAggregateRecovery.RecoverByRefArgumentLanes(this);
        BooleanFlagSimplifier.TypeMaskedReturnMerges(this);

        // Folding a constant exposes more to propagate
        for (var i = 0; i < 8 && ConstantFolder.Run(this); i++)
            SsaSimplifier.Run(this);

        // Copy propagation has exposed register-word uses of packed struct arguments.
        if (PackedByteAggregateRecovery.RecoverParameters(this))
            LocalVariables.ResolveTypesAndFields(this);

        Arm64UncheckedCastRecovery.Run(this);
        Arm64RemainderRecovery.Run(this);

        InternalCallGuardRemover.Run(this);
        TraceFfnovaCallTargets("INTERNAL_CALL_RECOVERY");
        KeyFunctionRecovery.Run(this);
        TraceFfnovaCallTargets("LATE_KEY_FUNCTION_RECOVERY");
        TrivialConstructorRecovery.Run(this);
        TraceFfnovaCallTargets("TRIVIAL_CONSTRUCTOR_RECOVERY");
        PackedByteAggregateRecovery.RecoverReturns(this);

        ArrayRecovery.RecoverSplitElementAccesses(this);
        TraceFfnovaCallTargets("SPLIT_ARRAY_RECOVERY");
        // Array and call recovery can finish typing boolean flag expressions only after the
        // earlier cleanup pass. Simplify them while locals are still in SSA form, so the
        // definition chain stays unambiguous and dead numeric mask operations can be removed.
        BooleanFlagSimplifier.Run(this);
        TraceFfnovaCallTargets("FINAL_BOOLEAN_FLAGS");
        SsaForm.Remove(this);

        // Phi removal leaves a copy per merged version, most of which can share one local
        CopyCoalescer.Run(this);
        DeadCopyEliminator.Run(ControlFlowGraph!);

        // Now out of SSA: clean up the per-edge copies that phi removal introduced (a local can have
        // several definitions merging at a join here, so this pass propagates conservatively), then
        // drop dead locals.
        Simplifier.Simplify(this);

        // After phi removal and copy coalescing, ARM register values may have their
        // final integer operand types even when the earlier SSA fixpoint could not
        // prove them. Only unique-definition arithmetic with fully typed integral
        // inputs is eligible; ambiguous post-SSA locals remain untouched.
        var postSsaIntegerRefinements = LocalVariables.RefineProvenIntegerArithmeticAfterSsa(
            ControlFlowGraph!.Instructions, this);
        if (postSsaIntegerRefinements > 0)
            TraceFfnovaSemantic($"POST_SSA_INTEGER_REFINEMENT count={postSsaIntegerRefinements}");

        // Some A32 instance methods provably never read incoming R0 before replacing it.
        // Their native caller may therefore leave an integer in R0 while placing the real
        // managed arguments in R1/R2. Correct that receiver while the unique direct-call
        // binding is still available, before the conservative post-SSA validator restores
        // the original raw call on a receiver-type mismatch.
        UnusedReceiverRecovery.Run(this);
        TraceFfnovaCallTargets("PRE_POST_SSA_UNUSED_RECEIVER_RECOVERY");

        // Exact Free Fire 1.62.2 GameStartup branches prove that these two
        // GameObject.GetComponent<T> receivers are the same sealed GameObject
        // checked against typeof(GameObject). Recover the receiver before the
        // conservative post-SSA method-binding validator can restore the calls.
        ClassHierarchyTestRecovery.RecoverArmV7StartupGetComponentReceivers(this);
        ClassHierarchyTestRecovery.RecoverArmV7CreateUiGameObjectReceivers(this);
        ClassHierarchyTestRecovery.RecoverArmV7StartupCheckAndAdjustLanguageReceiver(this);
        ClassHierarchyTestRecovery.RecoverArmV7StartLauncherMessageBoxFactoryReceiver(this);

        var rejectedPostSsaReceivers = MetadataResolver.RevalidatePostSsaInstanceCallReceivers(this);
        if (rejectedPostSsaReceivers > 0)
            TraceFfnovaSemantic($"POST_SSA_CALL_RECEIVER_REJECTED count={rejectedPostSsaReceivers}");

        var rejectedPostSsaReturnTypes = MetadataResolver.RevalidatePostSsaCallReturnTypes(this);
        if (rejectedPostSsaReturnTypes > 0)
            TraceFfnovaSemantic($"POST_SSA_CALL_RETURN_REJECTED count={rejectedPostSsaReturnTypes}");

        Arm64ZeroStoreRecovery.Run(this);
        // Zero-store recovery can finish typing constructor-inlined field initializers.
        TrivialConstructorRecovery.RecoverInlinedFieldConstructors(this);

        // Fix float literals
        FloatLiteralRecovery.Run(this);

        // Runs late so the array type and length reach the allocation call as operands after copy propagation has inlined them
        ArrayRecovery.Run(this);

        // The resolved signature tells which register values are actually used by a call.
        CallArgumentTrimmer.Run(this);
        TraceFfnovaCallTargets("CALL_ARGUMENT_TRIMMING");
        UnusedReceiverRecovery.Run(this);
        TraceFfnovaCallTargets("UNUSED_RECEIVER_RECOVERY");
        ValueTypeReceiverRecovery.Run(this);
        TraceFfnovaCallTargets("VALUE_TYPE_RECEIVER_RECOVERY");
        IteratorFactoryRecovery.Run(this);
        TraceFfnovaCallTargets("ITERATOR_FACTORY_RECOVERY");
        InlinedListAddRecovery.Run(this);
        TraceFfnovaCallTargets("INLINED_LIST_ADD_RECOVERY");

        // The opaque Free Fire 1.62.2 ARMv7 boxing helper can only be rewritten
        // after metadata handles, value types, and byref stack locals have been
        // fully recovered. Earlier ResolveCalls runs intentionally leave it raw.
        var recoveredArmV7BoxCalls = MetadataResolver.ResolveArmV7BoxHelpers(this);
        if (recoveredArmV7BoxCalls > 0)
            TraceFfnovaSemantic($"ARMV7_BOX_HELPER_RECOVERY rewritten={recoveredArmV7BoxCalls}");
        TraceFfnovaCallTargets("ARMV7_BOX_HELPER_RECOVERY");

        // Only remove guards once the managed operations that replace their checks are known.
        InlinedFieldGetterRecovery.Run(this);
        InjectedCheckRemover.Run(this);
        if (ArrayStoreGuardRecovery.Run(this))
            InjectedCheckRemover.Run(this, removeNullChecks: true, removeBoundsChecks: false);
        ArrayRecovery.MergeReloadedLoopArrayLengths(ControlFlowGraph!);

        LocalVariables.TypeAddressedLocals(this);
        BooleanFlagSimplifier.FoldTypedBitwiseOperations(this);

        ConstantBranchFolder.Run(this);
        Arm64ClampRecovery.Run(this);
        ConstantBranchFolder.MergeConstantReturnPaths(this);

        // Near-last, as it depends on the final block layout
        EqualityBranchInverter.Run(this);
        ClassHierarchyTestRecovery.Run(this);

        StructReturnFieldRecovery.Run(this);
        StructArgumentFieldRecovery.Run(this);

        // Call trimming and late guard recovery can make class-init byte reads dead
        // only at this point. Re-check the exact Il2CppClass+0xBF pattern after all
        // managed-call consumers have been narrowed to their resolved signatures.
        MetadataResolver.RemoveDeadArmV7ClassInitFlagLoads(this);

        DeadCodeEliminator.Run(ControlFlowGraph!, MetadataResolver.FindMethodMetadataReads(this),
            discardUnusedCallResults: true);

        LocalVariables.RemoveUnused(this);
        TraceFfnovaCallTargets("FINAL_ANALYSIS");
        TraceFfnovaSemantic("FINAL_ANALYSIS");
    }

    internal bool ShouldTraceFfnovaSemantic
    {
        get
        {
            if (!string.Equals(Environment.GetEnvironmentVariable("MC2IL_FFNOVA_SEMANTIC_TRACE"), "1", StringComparison.Ordinal))
                return false;

            var explicitTargets = Environment.GetEnvironmentVariable("MC2IL_FFNOVA_SEMANTIC_TRACE_TARGET");
            if (!string.IsNullOrWhiteSpace(explicitTargets)
                && explicitTargets.Split(';').Any(target =>
                    string.Equals(FullName, target.Trim(), StringComparison.Ordinal)))
                return true;

            return (DeclaringType?.FullName is "COW.UISutoritoMainController" or "COW.UIWeaponSkinLobbyMainController")
                && (Name is "SetSpineView" or "OnUIInit" or "RefreshEquipBtn");
        }
    }

    internal void TraceFfnovaCallTargets(string stage, bool focusedOnly = false)
    {
        if (!ShouldTraceFfnovaSemantic || ControlFlowGraph == null)
            return;

        foreach (var instruction in ControlFlowGraph.Instructions.Where(candidate => candidate.IsCall))
        {
            var callTarget = instruction.Operands.Count == 0 ? null : instruction.Operands[0];
            var targetDescription = callTarget switch
            {
                Immediate immediate when AppContext.MethodsByAddress.TryGetValue(immediate.UnsignedValue, out var candidates)
                    => $"native:0x{immediate.UnsignedValue:X8}; candidates={string.Join(" || ", candidates.Select(candidate => candidate.FullNameWithSignature))}",
                Immediate immediate => $"native:0x{immediate.UnsignedValue:X8}; candidates=0",
                MethodAnalysisContext target => $"managed:{target.FullNameWithSignature}; native=0x{target.UnderlyingPointer:X8}",
                StringLiteral literal => $"key:{literal.Value}",
                var other => other?.ToString() ?? "<unknown>"
            };
            if (focusedOnly)
            {
                var interesting = callTarget switch
                {
                    Immediate immediate => immediate.UnsignedValue is 0x1F17538 or 0x1D054C8 or 0x78F71C or 0x79DE20 or 0x7A3B9C or 0x79DD8C or 0x79E0CC,
                    MethodAnalysisContext target => target.Name == "TryGetValue"
                        && target.DeclaringType?.FullName?.StartsWith("System.Collections.Generic.Dictionary", StringComparison.Ordinal) == true,
                    StringLiteral literal => literal.Value == "il2cpp_vm_object_is_inst",
                    _ => false
                };
                if (!interesting)
                    continue;
            }
            Logger.InfoNewline(
                $"FFNOVA_CALL_TRACE Stage={stage} Method={FullNameWithSignature} "
                + $"InstructionIndex={instruction.Index} OpCode={instruction.OpCode} "
                + $"Target={targetDescription} Operands=[{string.Join(", ", instruction.Operands.Skip(1))}]",
                "FFNOVA_TRACE");
        }
    }

    private void TraceFfnovaSemantic(string stage, IEnumerable<Instruction>? instructions = null)
    {
        if (!ShouldTraceFfnovaSemantic)
            return;

        var snapshot = instructions ?? ControlFlowGraph?.Instructions ?? ConvertedIsil ?? [];
        Logger.InfoNewline(
            $"FFNOVA_SEMANTIC_TRACE_BEGIN Stage={stage} Type={DeclaringType?.FullName} "
            + $"Method={FullNameWithSignature} Native=0x{UnderlyingPointer:X8} "
            + $"InstructionCount={snapshot.Count()} Warnings={AnalysisWarnings.Count}",
            "FFNOVA_TRACE");
        Logger.InfoNewline(
            $"FFNOVA_SEMANTIC_TRACE_PARAMETERS Stage={stage} "
            + string.Join(" | ", ParameterOperands.Select((operand, index) => $"{index}:{operand}")),
            "FFNOVA_TRACE");
        var blockIds = new Dictionary<Instruction, int>();
        if (ControlFlowGraph != null)
            foreach (var block in ControlFlowGraph.Blocks)
                foreach (var instruction in block.Instructions)
                    blockIds[instruction] = block.ID;

        var index = 0;
        foreach (var instruction in snapshot)
        {
            var nativeAddress = instruction.NativeAddress is { } address
                ? $" NativeAddress=0x{address:X8}"
                : string.Empty;
            var blockId = blockIds.TryGetValue(instruction, out var id) ? $" Block={id}" : string.Empty;
            Logger.InfoNewline(
                $"FFNOVA_SEMANTIC_TRACE Stage={stage} #{index++:D4}{nativeAddress}{blockId} OperandWidth={instruction.OperandWidth?.ToString() ?? "<infer>"} MemoryAccessSize={instruction.MemoryAccessSize?.ToString() ?? "<infer>"} {instruction}",
                "FFNOVA_TRACE");
        }
        foreach (var warning in AnalysisWarnings)
            Logger.InfoNewline($"FFNOVA_SEMANTIC_TRACE_WARNING Stage={stage} {warning}", "FFNOVA_TRACE");
        Logger.InfoNewline($"FFNOVA_SEMANTIC_TRACE_END Stage={stage} Method={FullNameWithSignature}", "FFNOVA_TRACE");
    }

    public void AddWarning(string warning) => AnalysisWarnings.Add(warning);

    public void ReleaseAnalysisData()
    {
        ConvertedIsil = null;
        ControlFlowGraph = null;
        DominatorInfo = null;
    }

    public ConcreteGenericMethodAnalysisContext MakeGenericInstanceMethod(params IEnumerable<TypeAnalysisContext> methodGenericParameters)
    {
        if (this is ConcreteGenericMethodAnalysisContext methodOnGenericInstanceType)
        {
            return new ConcreteGenericMethodAnalysisContext(methodOnGenericInstanceType.BaseMethodContext, methodOnGenericInstanceType.TypeGenericParameters, methodGenericParameters);
        }
        else
        {
            return new ConcreteGenericMethodAnalysisContext(this, [], methodGenericParameters);
        }
    }

    public ConcreteGenericMethodAnalysisContext MakeConcreteGenericMethod(IEnumerable<TypeAnalysisContext> typeGenericParameters, IEnumerable<TypeAnalysisContext> methodGenericParameters)
    {
        if (this is ConcreteGenericMethodAnalysisContext)
        {
            throw new InvalidOperationException($"Attempted to make a {nameof(ConcreteGenericMethodAnalysisContext)} concrete: {this}");
        }
        else
        {
            return new ConcreteGenericMethodAnalysisContext(this, typeGenericParameters, methodGenericParameters);
        }
    }

    public override string ToString() => $"Method: {FullName}";

    #region StableNameDot implementation

    ITypeInfoProvider IMethodInfoProvider.ReturnType =>
        Definition!.RawReturnType!.ThisOrElementIsGenericParam()
            ? new GenericParameterTypeInfoProviderWrapper(Definition.RawReturnType!.GetGenericParamName())
            : TypeAnalysisContext.GetSndnProviderForType(AppContext, Definition!.RawReturnType);

    IEnumerable<IParameterInfoProvider> IMethodInfoProvider.ParameterInfoProviders => Parameters;

    string IMethodInfoProvider.MethodName => Name;

    MethodAttributes IMethodInfoProvider.MethodAttributes => Attributes;

    MethodSemantics IMethodInfoProvider.MethodSemantics
    {
        get
        {
            if (DeclaringType != null)
            {
                //This one is a bit trickier, as il2cpp doesn't use semantics.
                foreach (var prop in DeclaringType.Properties)
                {
                    if (prop.Getter == this)
                        return MethodSemantics.Getter;
                    if (prop.Setter == this)
                        return MethodSemantics.Setter;
                }

                foreach (var evt in DeclaringType.Events)
                {
                    if (evt.Adder == this)
                        return MethodSemantics.AddOn;
                    if (evt.Remover == this)
                        return MethodSemantics.RemoveOn;
                    if (evt.Invoker == this)
                        return MethodSemantics.Fire;
                }
            }

            return 0;
        }
    }

    #endregion
}
