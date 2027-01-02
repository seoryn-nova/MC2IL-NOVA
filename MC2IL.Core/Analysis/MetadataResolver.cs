using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Security.Cryptography;
using MC2IL.Core.Extensions;
using MC2IL.Core.Graphs;
using MC2IL.Core.Il2CppApiFunctions;
using MC2IL.Core.InstructionSets;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using LibMC2IL;

namespace MC2IL.Core.Analysis;

public static class MetadataResolver
{
    private static readonly ConcurrentDictionary<string, int> FfnovaFieldTraceCounts = new();

    private static bool IsFfnovaFieldTraceTarget(MethodAnalysisContext method)
        => method.AppContext.Binary.is32Bit && method.FullName is
            "COW.COWGameEntry::Awake"
            or "GCommon.GameEngine::LoadAndRun"
            or "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext"
            or "GCommon.ResourceManager::GetResource"
            or "GCommon.UIBaseController::CreateView"
            or "COW.COWGameEntry::RefreshConfigData"
            or "COW.RoomCreateRuleDataManager::GetFirstMapConfig"
            or "COW.RoomCreateRuleDataManager::GetCSShopWeaponList"
            or "COW.RoomCreateRuleDataManager::GetDropListConfigList"
            or "COW.RoomCreateRuleDataManager::LoadRoomCreateCSShop"
            or "COW.UIModelCustomRoom::InitDefaultCSSettingFromConfig"
            or "COW.CSSharedItemDataManager::FindBattleFlagConfigDataByID"
            or "COW.CSSharedItemDataManager::FindBattleFlagConfigDataByLinkID"
            or "COW.TDMLikeShopConfigDataManager::GetTDMLikeConfigName"
            or "COW.TDMLikeShopConfigDataManager::GetShopConfigRes"
            or "GCommon.UIPopupWindowController::AddTweenByConfig"
            or "GCommon.UIBaseModel::NotifyDataChanged"
            or "GCommon.UIEasyList::PrepareQuickChildControllers"
            or "GCommon.UIEasyList::PrepareChildControllers"
            or "COW.UILobbyNewController::OnUIInit"
            or "COW.UILobbyInventoryNewController::UpdateClothContents"
            || method.FullName.StartsWith("GCommon.ConfigDataManager::ParseCSV", StringComparison.Ordinal);

    private static void TraceFfnovaFieldResolution(MethodAnalysisContext method, string message)
    {
        if (!IsFfnovaFieldTraceTarget(method))
            return;

        // Keep metadata-slot discovery from consuming the entire trace budget before
        // ResolveFieldOffsets reaches the actual field-address operands.
        var separator = message.IndexOf(' ');
        var category = separator < 0 ? message : message[..separator];
        var traceKey = method.FullName + ":" + category;
        var count = FfnovaFieldTraceCounts.AddOrUpdate(traceKey, 1, (_, previous) => previous + 1);
        var limit = category switch
        {
            "METADATA_USAGE_SLOT" => 24,
            "METADATA_USAGE_DEREF" => 32,
            "CLASS_HEADER" => 16,
            "CLASS_SLOT" => 16,
            "ABSOLUTE_SLOT" => 32,
            "RELOCATION_RECORD" => 96,
            "METADATA_GLOBAL" => 96,
            "RESOLVED_METADATA_TYPE" => 48,
            _ => 1200,
        };
        if (count <= limit)
            Console.Error.WriteLine($"[FFNOVA_FIELD_TRACE] {method.FullName}: {message}");
    }

    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private const int MaxNativeStringByteLength = 1024 * 1024;

    // Resolve only uniquely-addressed ARMv7 managed calls before StackAnalyzer
    // rewrites stack-relative operands into SSA locals. This keeps the caller's real
    // outgoing stack slots available to the calling-convention resolver.
    internal static void ResolveDirectCallsBeforeStackAnalysis(MethodAnalysisContext method)
    {
        if (method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.AppContext.InstructionSet.CallingConventionResolver is not ArmV7CallingConventionResolver resolver)
            return;

        foreach (var instruction in method.ControlFlowGraph!.Instructions)
        {
            if (!instruction.IsCall || instruction.Operands[0] is not Immediate target)
                continue;

            var address = target.UnsignedValue;
            if (!method.AppContext.MethodsByAddress.TryGetValue(address, out var candidates)
                && !method.AppContext.MethodsByAddress.TryGetValue(address & ~1UL, out candidates))
                continue;

            if (candidates is not [{ } resolved]
                || (instruction.OpCode == OpCode.CallVoid) != resolved.IsVoid
                || !resolver.HasRawArgumentLayout(instruction, method.AppContext))
                continue;

            instruction.CaptureOriginalUnresolvedCall();
            instruction.SetOperand(0, resolved);
            resolver.RemapRawArguments(instruction, resolved, method);
        }
    }

    public static void ResolveAll(MethodAnalysisContext method)
    {
        ResolveStringLiteralAccessors(method);
        ResolveCalls(method);
        ResolveGetter(method);
        ResolveIndirectElfMetadataUsages(method);
        ResolveMetadataUsages(method);
        // Some string wrapper calls are identified by ResolveCalls as key functions first, and
        // their literal arguments only become obvious once metadata-usage loads are rewritten.
        ResolveStringLiteralAccessors(method);
        ResolveStaticAutoPropertyAccessors(method);
    }

    private static void ResolveStringLiteralAccessors(MethodAnalysisContext method)
    {
        var libContext = method.AppContext.LibMC2ILContext;
        var instructions = method.ControlFlowGraph!.Instructions;
        var keyFunctions = method.AppContext.GetOrCreateKeyFunctionAddresses();
        var stringAccessorAddresses = new HashSet<ulong>
        {
            keyFunctions.il2cpp_string_new_wrapper,
            keyFunctions.il2cpp_vm_string_newWrapper,
            keyFunctions.il2cpp_codegen_string_new_wrapper,
        };
        stringAccessorAddresses.Remove(0);
        var stringAccessorNames = new HashSet<string>
        {
            nameof(keyFunctions.il2cpp_string_new_wrapper),
            nameof(keyFunctions.il2cpp_vm_string_newWrapper),
            nameof(keyFunctions.il2cpp_codegen_string_new_wrapper),
        };

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.Call, Operands: [var targetOperand, LocalVariable result, ..] }
                || !IsStringAccessor(targetOperand))
                continue;

            for (var i = 2; i < instruction.Operands.Count; i++)
            {
                if (ResolveStringLiteral(instruction.Operands[i], definitions, new HashSet<LocalVariable>()) is not { } literal)
                    continue;

                instruction.OpCode = OpCode.Move;
                instruction.SetOperands(result, new StringLiteral(literal));
                break;
            }
        }

        bool IsStringAccessor(IOperand target) => target switch
        {
            Immediate address => stringAccessorAddresses.Contains(address.UnsignedValue),
            StringLiteral name => stringAccessorNames.Contains(name.Value),
            _ => false,
        };

        string? ResolveStringLiteral(IOperand operand, Dictionary<LocalVariable, Instruction> localDefinitions,
            HashSet<LocalVariable> visited) => operand switch
        {
            StringLiteral literal => literal.Value,
            Immediate address => ResolveStringAtAddress(libContext, address.UnsignedValue),
            MemoryOperand { Base: null, Index: null, Scale: 0 } memory
                => ResolveStringAtAddress(libContext, unchecked((ulong)memory.Addend)),
            LocalVariable local when visited.Add(local)
                && localDefinitions.TryGetValue(local, out var definition)
                && definition is { OpCode: OpCode.Move, Operands: [_, var source] }
                => ResolveStringLiteral(source, localDefinitions, visited),
            _ => null,
        };

    }

    private static string? ResolveStringAtAddress(LibMC2ILContext libContext, ulong address)
        => ResolveMetadataGlobalAtAddress(libContext, address) is { Type: MetadataUsageType.StringLiteral, IsValid: true } literal
            ? literal.AsLiteral()
            : ReadNativeUtf8String(libContext, address);

    private static string? ReadNativeUtf8String(LibMC2ILContext libContext, ulong address)
    {
        var binary = libContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(address, out var rawAddress) || rawAddress < 0 || rawAddress >= binary.RawLength)
            return null;

        var rawBinary = binary.GetRawBinaryContent();
        if (rawAddress >= rawBinary.Length)
            return null;

        var remainingLength = rawBinary.Length - (int)rawAddress;
        var scanLength = Math.Min(remainingLength, MaxNativeStringByteLength + 1);
        var bytes = rawBinary.Slice((int)rawAddress, scanLength);
        var terminator = bytes.IndexOf((byte)0);
        if (terminator < 0 || terminator > MaxNativeStringByteLength)
            return null;

        try
        {
            return StrictUtf8.GetString(bytes.Slice(0, terminator).ToArray());
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>
    /// Resolves <c>Move local, [absoluteAddress]</c> loads, direct string call arguments, and
    /// delegate method-pointer arguments that refer to IL2CPP metadata-usage globals into typed operands: a
    /// string literal, a <see cref="TypeAnalysisContext"/> (an Il2CppType*/
    /// Il2CppClass* usage) or, for a MethodInfo* usage, a <see cref="RuntimeMethodInfoAnalysisContext"/>
    /// naming the method it refers to (also used to type the local - see <see cref="LocalVariables"/>),
    /// or likewise a <see cref="RuntimeFieldInfoAnalysisContext"/> for a FieldInfo* usage.
    /// </summary>
    private static void ResolveMetadataUsages(MethodAnalysisContext method)
    {
        var libContext = method.AppContext.LibMC2ILContext;
        var instructions = method.ControlFlowGraph!.Instructions;
        var delegateMethodPointerLocals = new HashSet<LocalVariable>();
        var stringArgumentLocals = FindStringArgumentLocals(instructions);
        // Unity 2018.4 / metadata 24.1 ARMv7 may load a pointer to a read-only
        // table of XOR-encoded Type indices, then dereference that table in a
        // second Move. Track only tables whose first four entries independently
        // resolve to real class/value types in the loaded Il2CppType registry.
        var ffnovaTypeTableBases = FindFfnovaEncodedTypeTableBases(method, instructions);
        // For pre-v27 metadata, GOT entries can hold the address of a BSS metadata
        // usage slot. The following Move dereferences that BSS slot to obtain its
        // TypeInfo / MethodInfo / FieldInfo value; preserve that provenance.
        var ffnovaMetadataUsageSlotLocals = FindFfnovaMetadataUsageSlotLocals(
            method, instructions, out var ffnovaMetadataUsageSlotAddressLoads);

        foreach (var instruction in instructions)
        {
            for (var i = 0; i < instruction.Operands.Count; i++)
                if (IsDelegateMethodPointerArgument(instruction, i)
                    && instruction.Operands[i] is LocalVariable local)
                    delegateMethodPointerLocals.Add(local);
        }

        foreach (var instruction in instructions)
        {
            // A PC-relative indexed GOT load has already been resolved against the exact
            // loaded game image and replaced with its proven BSS metadata-slot address.
            // Keep it as an integer address here; the following pointer-sized dereference
            // is the operation that materializes the symbolic Type/MethodInfo/FieldInfo.
            if (ffnovaMetadataUsageSlotAddressLoads.Contains(instruction))
                continue;

            for (var i = 0; i < instruction.Operands.Count; i++)
            {
                // The operand-zero slot of a Move is its destination, not a memory load.
                if (instruction.OpCode == OpCode.Move && i == 0)
                    continue;

                var isLocalMoveSource = instruction.OpCode == OpCode.Move
                    && i == 1
                    && instruction.Operands[0] is LocalVariable;
                var isDelegateMethodPointer = IsDelegateMethodPointerArgument(instruction, i)
                    || isLocalMoveSource
                    && instruction.Operands[0] is LocalVariable destination
                    && delegateMethodPointerLocals.Contains(destination);
                if (!isLocalMoveSource && !isDelegateMethodPointer)
                    continue;

                var operand = instruction.Operands[i];

                // A GOT load may only produce the address of an IL2CPP metadata
                // usage slot. Resolve its value at the next pointer-sized dereference.
                if (isLocalMoveSource
                    && instruction.MemoryAccessSize == method.AppContext.Binary.PointerSizeBytes
                    && operand is MemoryOperand
                    {
                        Base: LocalVariable usageSlotLocal,
                        Index: null,
                        Scale: 0,
                        Addend: 0
                    }
                    && ffnovaMetadataUsageSlotLocals.TryGetValue(usageSlotLocal, out var slotUsage)
                    && TryResolveFfnovaMetadataUsageSlotValue(method, slotUsage, out var usageSlotValue))
                {
                    instruction.SetOperand(i, usageSlotValue);
                    TraceFfnovaFieldResolution(method,
                        $"METADATA_USAGE_DEREF local={usageSlotLocal.Name}; usageType={slotUsage.Type}; rawValue=0x{slotUsage.RawValue:X}; resolved={usageSlotValue}");
                    continue;
                }

                // Resolve the second dereference of a validated FFNOVA Type-index
                // table. The table pointer itself is not an Il2CppClass/Il2CppType
                // record; each 32-bit element is an XOR-encoded Type registry index.
                if (isLocalMoveSource
                    && TryResolveFfnovaEncodedTypeTableElement(method, operand, ffnovaTypeTableBases,
                        out var tableElementType))
                {
                    instruction.SetOperand(i, tableElementType);
                    continue;
                }

                var address = operand switch
                {
                    MemoryOperand { Base: null, Index: null, Scale: 0 } memory => (ulong)memory.Addend,
                    // An immediate metadata address is meaningful only as a Move source. Other
                    // immediates are ordinary numbers and must not be reinterpreted as pointers.
                    Immediate immediate when isLocalMoveSource || isDelegateMethodPointer => immediate.UnsignedValue,
                    _ => 0ul,
                };

                if (address == 0)
                    continue;

                // FFNOVA diagnostics: check whether an absolute static slot contains a
                // validated direct/XOR-encoded Il2CppType pointer before altering behavior.
                if (isLocalMoveSource && IsFfnovaFieldTraceTarget(method)
                    && operand is MemoryOperand { Base: null, Index: null, Scale: 0 }
                    && method.AppContext.Binary.TryMapVirtualAddressToRaw(address, out var typeSlotRaw)
                    && typeSlotRaw >= 0
                    && typeSlotRaw <= method.AppContext.Binary.RawLength - method.AppContext.Binary.PointerSizeBytes)
                {
                    var pointerValue = method.AppContext.Binary.ReadPointerAtVirtualAddress(address);
                    try
                    {
                        var nativeType = method.AppContext.Binary.GetIl2CppTypeFromPointer(pointerValue);
                        var managedType = method.AppContext.ResolveIl2CppType(nativeType);
                        TraceFfnovaFieldResolution(method,
                            $"ABSOLUTE_SLOT address=0x{address:X}; rawPointer=0x{pointerValue:X}; validatedType={managedType.FullName}; nativeType={nativeType}");
                    }
                    catch (Exception error)
                    {
                        TraceFfnovaFieldResolution(method,
                            $"ABSOLUTE_SLOT address=0x{address:X}; rawPointer=0x{pointerValue:X}; no validated Il2CppType ({error.GetType().Name})");
                    }
                }

                // Writing an immediate to Wn constructs a 32-bit value, often the first
                // fragment of a MOVZ/MOVK sequence. An incidental match in the binary must
                // not replace that fragment with a metadata handle before constant folding.
                // Explicit string and delegate pointer uses still have their own resolution.
                var isArm64WordLiteral = operand is Immediate && isLocalMoveSource
                    && instruction.OperandWidth == 32
                    && method.AppContext.InstructionSet is NewArmV8InstructionSet;

                // ARM64 ELF commonly reaches metadata usage slots through a GOT entry. Look
                // through exactly one pointer, and only accept it when the target independently
                // decodes as a valid metadata usage.
                var metadataGlobal = isArm64WordLiteral
                    ? null
                    : ResolveMetadataGlobalAtAddress(libContext, address, isLocalMoveSource, method);

                if (isLocalMoveSource && IsFfnovaFieldTraceTarget(method))
                    TraceFfnovaFieldResolution(method,
                        $"METADATA_GLOBAL address=0x{address:X}; operand={operand}; "
                        + (metadataGlobal == null
                            ? "resolved=false"
                            : $"resolved=true; kind={metadataGlobal.Type}; offset=0x{metadataGlobal.Offset:X}; rawValue=0x{metadataGlobal.RawValue:X}"));

                // String/type/field globals are handled for the established Move-local pattern.
                // A direct delegate pointer argument is only meaningful as a method metadata global.
                if (isLocalMoveSource)
                {
                    var stringLiteral = metadataGlobal is { Type: MetadataUsageType.StringLiteral, IsValid: true } stringUsage
                        ? stringUsage.AsLiteral()
                        : null;
                    if (stringLiteral == null
                        && instruction.Operands[0] is LocalVariable stringDestination
                        && stringArgumentLocals.Contains(stringDestination))
                        stringLiteral = ReadNativeUtf8String(libContext, address);

                    if (stringLiteral != null)
                    {
                        instruction.SetOperand(i, new StringLiteral(stringLiteral));
                        continue;
                    }

                    // Resolve a metadata type returned by direct, GOT, or ARMv7
                    // relocation-record indirection. Do not re-query the original outer
                    // slot here: for FF 1.62.2 it can point at a relocation record whose
                    // r_offset identifies a separate IL2CPP metadata-usage slot.
                    if (!isArm64WordLiteral
                        && metadataGlobal is
                        {
                            Type: MetadataUsageType.Type or MetadataUsageType.TypeInfo,
                            IsValid: true
                        } resolvedTypeUsage)
                    {
                        var resolvedType = method.AppContext.ResolveIl2CppType(resolvedTypeUsage.AsType());
                        instruction.SetOperand(i, resolvedType);
                        TraceFfnovaFieldResolution(method,
                            $"RESOLVED_METADATA_TYPE outer=0x{address:X}; usage=0x{resolvedTypeUsage.Offset:X}; "
                            + $"kind={resolvedTypeUsage.Type}; type={resolvedType.FullName}");
                        continue;
                    }

                    // Retain the direct pre-v27 lookup for callers that load the actual
                    // metadata-usage slot without an outer indirection.
                    if (!isArm64WordLiteral && libContext.GetTypeGlobalByAddress(address) is { } typeGlobal)
                    {
                        instruction.SetOperand(i, method.AppContext.ResolveIl2CppType(typeGlobal));
                        continue;
                    }
                    // On this Unity 2018.x ARMv7 build, some global slots contain
                    // Il2CppClass* values rather than Il2CppType* values. The class embeds
                    // its byval_arg Il2CppType at +0x10; accept it only after matching both
                    // native name strings against the recovered metadata definition.
                    if (!isArm64WordLiteral
                        && TryResolveFfnovaClassPointerAtAddress(method, address) is { } classType)
                    {
                        instruction.SetOperand(i, classType);
                        TraceFfnovaFieldResolution(method,
                            $"RESOLVED Il2CppClass slot=0x{address:X}; type={classType.FullName}");
                        continue;
                    }
                }

                // Method metadata usage (MethodInfo*). On metadata v27+ GetMethodGlobalByAddress can return
                // any global, so confirm it is actually a method before resolving - the resolver's switch
                // throws on other usage kinds.
                var methodUsage = metadataGlobal;
                if (methodUsage?.Type is MetadataUsageType.MethodDef or MetadataUsageType.MethodRef
                    && method.AppContext.ResolveContextForMethod(methodUsage) is { DeclaringType: { } methodDeclaringType } methodContext)
                {
                    instruction.SetOperand(i, new RuntimeMethodInfoAnalysisContext(methodContext, methodDeclaringType.DeclaringAssembly));
                    continue;
                }

                // Some IL2CPP versions pass a raw native method pointer to Delegate::.ctor instead
                // of a metadata-usage global. Resolve a direct pointer or one/two pointer indirections
                // only for the delegate's IntPtr argument, and accept it only when it maps uniquely
                // to a known managed method.
                if (isDelegateMethodPointer
                    && ResolveDelegateMethodPointer(method, address) is { DeclaringType: { } targetDeclaringType } targetMethod)
                {
                    instruction.SetOperand(i, new RuntimeMethodInfoAnalysisContext(targetMethod, targetDeclaringType.DeclaringAssembly));
                    continue;
                }

                // Field metadata usage (FieldInfo*), e.g. the RuntimeFieldHandle passed to InitializeArray.
                if (isLocalMoveSource
                    && metadataGlobal is { Type: MetadataUsageType.FieldInfo, IsValid: true } fieldUsage
                    && method.AppContext.ResolveContextForField(fieldUsage.AsField()) is { DeclaringType.DeclaringAssembly: { } fieldAssembly } fieldContext)
                    instruction.SetOperand(i, new RuntimeFieldInfoAnalysisContext(fieldContext, fieldAssembly));
            }
        }

        HashSet<LocalVariable> FindStringArgumentLocals(List<Instruction> allInstructions)
        {
            var definitions = new Dictionary<LocalVariable, Instruction>();
            foreach (var candidate in allInstructions)
                if (candidate.Destination is LocalVariable destination)
                    definitions[destination] = candidate;

            var stringLocals = new HashSet<LocalVariable>();
            var pending = new Queue<LocalVariable>();
            foreach (var candidate in allInstructions)
            {
                if (!candidate.IsCall || candidate.Operands[0] is not MethodAnalysisContext target)
                    continue;

                var parameterStart = candidate.OpCode == OpCode.Call
                    ? (target.IsStatic ? 2 : 3)
                    : (target.IsStatic ? 1 : 2);
                for (var parameterIndex = 0; parameterIndex < target.Parameters.Count; parameterIndex++)
                {
                    if (target.Parameters[parameterIndex].ParameterType.FullName != "System.String")
                        continue;

                    var operandIndex = parameterStart + parameterIndex;
                    if (operandIndex >= candidate.Operands.Count)
                        continue;

                    if (candidate.Operands[operandIndex] is LocalVariable argument)
                    {
                        if (stringLocals.Add(argument))
                            pending.Enqueue(argument);
                    }
                    else if (TryGetAbsoluteAddress(candidate.Operands[operandIndex], out var address)
                        && ResolveStringAtAddress(libContext, address) is { } literal)
                    {
                        candidate.SetOperand(operandIndex, new StringLiteral(literal));
                    }
                }
            }

            while (pending.Count > 0)
            {
                var local = pending.Dequeue();
                if (!definitions.TryGetValue(local, out var definition))
                    continue;

                if (definition.OpCode == OpCode.Move && definition.Operands.Count > 1
                    && definition.Operands[1] is LocalVariable moveSource && stringLocals.Add(moveSource))
                    pending.Enqueue(moveSource);

                if (definition.OpCode == OpCode.Phi)
                    foreach (var phiSource in definition.Operands.Skip(1).OfType<LocalVariable>())
                        if (stringLocals.Add(phiSource))
                            pending.Enqueue(phiSource);
            }

            return stringLocals;
        }

        static bool TryGetAbsoluteAddress(IOperand operand, out ulong address)
        {
            switch (operand)
            {
                case MemoryOperand { Base: null, Index: null, Scale: 0 } memory:
                    address = unchecked((ulong)memory.Addend);
                    return address != 0;
                case Immediate immediate when immediate.UnsignedValue != 0:
                    address = immediate.UnsignedValue;
                    return true;
                default:
                    address = 0;
                    return false;
            }
        }
    }

    private static MetadataUsage? ResolveMetadataGlobalAtAddress(
        LibMC2ILContext libContext, ulong address, bool followIndirection = true,
        MethodAnalysisContext? traceMethod = null)
    {
        var direct = libContext.GetAnyGlobalByAddress(address);
        if (direct != null && IsValidMetadataUsage(libContext, direct))
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"METADATA_GLOBAL address=0x{address:X}; kind={direct.Type}; "
                    + $"offset=0x{direct.Offset:X}; rawValue=0x{direct.RawValue:X}; path=direct");
            return direct;
        }

        if (!followIndirection)
            return null;

        // A GOT slot can contain the address of the actual metadata usage slot. Arbitrary native
        // pointers remain untouched because the pointed-to address must decode as a valid usage.
        var binary = libContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(address, out var rawAddress)
            || rawAddress < 0
            || rawAddress + binary.PointerSizeBytes > binary.RawLength)
            return null;

        var indirectAddress = binary.ReadPointerAtVirtualAddress(address);
        if (indirectAddress == 0 || indirectAddress == address)
            return null;

        var indirect = libContext.GetAnyGlobalByAddress(indirectAddress);
        if (indirect != null && IsValidMetadataUsage(libContext, indirect))
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"METADATA_GLOBAL address=0x{address:X}; indirect=0x{indirectAddress:X}; "
                    + $"kind={indirect.Type}; offset=0x{indirect.Offset:X}; rawValue=0x{indirect.RawValue:X}; path=direct-indirection");
            return indirect;
        }

        return ResolveMetadataUsageFromArmV7RelocationRecord(libContext, indirectAddress, traceMethod);
    }

    private static MetadataUsage? ResolveMetadataUsageFromArmV7RelocationRecord(
        LibMC2ILContext libContext, ulong recordPointer, MethodAnalysisContext? traceMethod = null)
    {
        if (libContext.Binary is not LibMC2IL.Elf.ElfFile elf)
            return null;

        if (!elf.TryResolveArmV7RelativeRelocationRecordPointer(recordPointer, out var targetSlotAddress))
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"RELOCATION_RECORD pointer=0x{recordPointer:X}; rejected=not-an-aligned-R_ARM_RELATIVE_record_word");
            return null;
        }

        if (traceMethod != null)
            TraceFfnovaFieldResolution(traceMethod,
                $"RELOCATION_RECORD pointer=0x{recordPointer:X}; targetSlot=0x{targetSlotAddress:X}");

        var targetUsage = libContext.GetAnyGlobalByAddress(targetSlotAddress);
        if (targetUsage != null && IsValidMetadataUsage(libContext, targetUsage))
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"METADATA_GLOBAL targetSlot=0x{targetSlotAddress:X}; "
                    + $"kind={targetUsage.Type}; offset=0x{targetUsage.Offset:X}; rawValue=0x{targetUsage.RawValue:X}; path=record-target");
            return targetUsage;
        }

        // Some IL2CPP metadata globals contain a pointer to a usage slot rather than
        // the usage itself. Follow one additional pointer only if it independently
        // resolves to a valid usage in the loaded metadata registry.
        var binary = libContext.Binary;
        if (!binary.TryMapVirtualAddressToRaw(targetSlotAddress, out var rawAddress)
            || rawAddress < 0
            || rawAddress > binary.RawLength - binary.PointerSizeBytes)
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"RELOCATION_RECORD targetSlot=0x{targetSlotAddress:X}; rejected=target-not-file-backed");
            return null;
        }

        var indirectTarget = binary.ReadPointerAtVirtualAddress(targetSlotAddress);
        if (indirectTarget == 0 || indirectTarget == targetSlotAddress)
            return null;

        var indirectUsage = libContext.GetAnyGlobalByAddress(indirectTarget);
        if (indirectUsage != null && IsValidMetadataUsage(libContext, indirectUsage))
        {
            if (traceMethod != null)
                TraceFfnovaFieldResolution(traceMethod,
                    $"METADATA_GLOBAL targetSlot=0x{targetSlotAddress:X}; indirect=0x{indirectTarget:X}; "
                    + $"kind={indirectUsage.Type}; offset=0x{indirectUsage.Offset:X}; rawValue=0x{indirectUsage.RawValue:X}; path=record-target-indirection");
            return indirectUsage;
        }

        if (traceMethod != null)
            TraceFfnovaFieldResolution(traceMethod,
                $"RELOCATION_RECORD targetSlot=0x{targetSlotAddress:X}; indirect=0x{indirectTarget:X}; "
                + "rejected=no-valid-metadata-usage");
        return null;
    }

    private static bool IsValidMetadataUsage(LibMC2ILContext libContext, MetadataUsage usage)
        => usage.IsValid
            || usage.Type == MetadataUsageType.MethodRef
            && usage.RawValue < libContext.Metadata.AllGenericMethodSpecs.Length;

    // Unity 2018.x ARMv7 Il2CppClass begins with image, gc_desc, name,
    // namespace, then the inline 8-byte Il2CppType byval_arg at byte offset 0x10.
    // Resolve only file-backed class records whose native name/namespace agree with
    // the embedded type's metadata definition. BSS-only runtime objects intentionally
    // remain unresolved because their bytes are not present in the ELF file.
    private static TypeAnalysisContext? TryResolveFfnovaClassPointerAtAddress(MethodAnalysisContext method, ulong slotAddress)
    {
        var app = method.AppContext;
        var binary = app.Binary;
        if (!binary.is32Bit || app.MetadataVersion != 24.1f)
            return null;

        void Reject(string reason)
            => TraceFfnovaFieldResolution(method, $"CLASS_SLOT 0x{slotAddress:X}: {reason}");

        if (!binary.TryMapVirtualAddressToRaw(slotAddress, out var slotRaw)
            || slotRaw < 0 || slotRaw > binary.RawLength - binary.PointerSizeBytes)
        {
            Reject("slot is not file-backed");
            return null;
        }

        var pointer = binary.ReadPointerAtVirtualAddress(slotAddress);
        if (pointer == 0 || (pointer & 3) != 0
            || !binary.TryMapVirtualAddressToRaw(pointer, out var candidateRaw)
            || candidateRaw < 0 || candidateRaw > binary.RawLength - 24)
        {
            Reject($"candidate pointer 0x{pointer:X} is null, unaligned, or not file-backed");
            return null;
        }

        // Some generated globals point directly to an Il2CppType record instead of
        // an Il2CppClass. Accept it only when the enum tag and metadata class index
        // both resolve through the real 24.1 metadata tables.
        try
        {
            var directType = binary.ReadReadableAtVirtualAddress<LibMC2IL.BinaryStructures.Il2CppType>(pointer);
            if (directType.Type is LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_CLASS
                or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE)
            {
                var definition = directType.AsClass();
                var resolved = app.ResolveIl2CppType(directType);
                TraceFfnovaFieldResolution(method,
                    $"RESOLVED direct Il2CppType slot=0x{slotAddress:X}; pointer=0x{pointer:X}; type={definition.FullName}");
                return resolved;
            }
        }
        catch (Exception error)
        {
            Reject($"direct Il2CppType candidate 0x{pointer:X} rejected ({error.GetType().Name}: {error.Message})");
        }

        // Unity 2018.x ARMv7 Il2CppClass begins with image, gc_desc, name,
        // namespace, then the inline 8-byte Il2CppType byval_arg at byte offset 0x10.
        var stage = "class header";
        try
        {
            var image = binary.ReadPointerAtVirtualAddress(pointer);
            var nameAddress = binary.ReadPointerAtVirtualAddress(pointer + 8);
            var namespaceAddress = binary.ReadPointerAtVirtualAddress(pointer + 12);
            TraceFfnovaFieldResolution(method,
                $"CLASS_HEADER slot=0x{slotAddress:X}; class=0x{pointer:X}; image=0x{image:X}; name=0x{nameAddress:X}; namespace=0x{namespaceAddress:X}");

            if (image == 0 || nameAddress == 0 || namespaceAddress == 0
                || !binary.TryMapVirtualAddressToRaw(image, out _)
                || !binary.TryMapVirtualAddressToRaw(nameAddress, out _)
                || !binary.TryMapVirtualAddressToRaw(namespaceAddress, out _))
            {
                Reject($"class header at 0x{pointer:X} has a null or non-file-backed image/name/namespace pointer");
                return null;
            }

            stage = "native names";
            var nativeName = ReadNativeUtf8String(app.LibMC2ILContext, nameAddress);
            var nativeNamespace = ReadNativeUtf8String(app.LibMC2ILContext, namespaceAddress);
            if (string.IsNullOrEmpty(nativeName) || nativeNamespace == null)
            {
                Reject($"class strings could not be read (name='{nativeName ?? "<null>"}', namespace='{nativeNamespace ?? "<null>"}')");
                return null;
            }

            stage = "embedded byval_arg";
            var byValType = binary.ReadReadableAtVirtualAddress<LibMC2IL.BinaryStructures.Il2CppType>(pointer + 16);
            if (byValType.Type is not (LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_CLASS
                or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE))
            {
                Reject($"class byval_arg has non-class type tag {byValType.Type} (name='{nativeName}', namespace='{nativeNamespace}')");
                return null;
            }

            stage = "metadata/name validation";
            var typeDefinition = byValType.AsClass();
            if (!string.Equals(typeDefinition.Name, nativeName, StringComparison.Ordinal)
                || !string.Equals(typeDefinition.Namespace ?? string.Empty, nativeNamespace, StringComparison.Ordinal))
            {
                Reject($"class identity mismatch: native='{nativeNamespace}.{nativeName}', metadata='{typeDefinition.FullName}'");
                return null;
            }

            var managed = app.ResolveIl2CppType(byValType);
            TraceFfnovaFieldResolution(method,
                $"RESOLVED Il2CppClass slot=0x{slotAddress:X}; class=0x{pointer:X}; type={managed.FullName}");
            return managed;
        }
        catch (Exception error)
        {
            Reject($"class pointer 0x{pointer:X} failed at {stage} ({error.GetType().Name}: {error.Message})");
            return null;
        }
    }

    private static void ResolveIndirectElfMetadataUsages(MethodAnalysisContext method)
    {
        if (method.AppContext.Binary is not LibMC2IL.Elf.ElfFile binary
            || method.AppContext.LibMC2ILContext is not { Metadata.MetadataVersion: >= 27 } libContext)
            return;

        // An ELF GOT load returns the address of the metadata slot. Resolve its second load
        // before the absolute-load pass, while the original slot address is still available.
        // This gives MethodInfo::klass the loaded MethodInfo, rather than the address of its slot.
        var instructions = method.ControlFlowGraph!.Instructions;
        var slots = new Dictionary<LocalVariable, ulong>();
        foreach (var instruction in instructions)
            if (instruction is { OpCode: OpCode.Move, Operands: [LocalVariable result,
                    MemoryOperand { IsConstant: true, Addend: > 0 } memory] })
                slots[result] = (ulong)memory.Addend;

        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.Move, Operands: [LocalVariable,
                    MemoryOperand { Base: LocalVariable slot, Index: null, Scale: 0, Addend: 0 }] }
                || !slots.TryGetValue(slot, out var address)
                || !IsReadablePointer(address))
                continue;

            var pointer = binary.ReadPointerAtVirtualAddress(address);
            if (pointer == 0 || !IsReadablePointer(pointer))
                continue;

            var usage = libContext.GetAnyGlobalByAddress(pointer);
            if (usage is { Type: MetadataUsageType.StringLiteral, IsValid: true })
                instruction.SetOperand(1, new StringLiteral(usage.AsLiteral()));
            else if (usage is { Type: MetadataUsageType.TypeInfo or MetadataUsageType.Type, IsValid: true })
                instruction.SetOperand(1, method.AppContext.ResolveIl2CppType(usage.AsType()));
            else if (usage is { Type: MetadataUsageType.MethodDef or MetadataUsageType.MethodRef }
                && IsValidMetadataUsage(libContext, usage)
                && instruction.MemoryAccessSize == binary.PointerSizeBytes
                && method.AppContext.ResolveContextForMethod(usage) is { DeclaringType: { } declaringType } target)
                instruction.SetOperand(1, new RuntimeMethodInfoAnalysisContext(target, declaringType.DeclaringAssembly));
        }

        bool IsReadablePointer(ulong address) => address % (ulong)binary.PointerSizeBytes == 0
            && binary.TryMapVirtualAddressToRaw(address, out var raw)
            && raw >= 0 && raw <= binary.RawLength - binary.PointerSizeBytes;
    }

    private static Dictionary<LocalVariable, MetadataUsage> FindFfnovaMetadataUsageSlotLocals(
        MethodAnalysisContext method,
        List<Instruction> instructions,
        out HashSet<Instruction> resolvedPcRelativeAddressLoads)
    {
        var slots = new Dictionary<LocalVariable, MetadataUsage>();
        resolvedPcRelativeAddressLoads = [];
        var app = method.AppContext;
        var libContext = app.LibMC2ILContext;
        var binary = app.Binary;
        if (!binary.is32Bit || app.MetadataVersion != 24.1f
            || app.InstructionSet is not ArmV7InstructionSet
            || binary.PointerSizeBytes != 4)
            return slots;

        var immediateDefinitions = BuildFieldAccessDefinitionMap(instructions);
        foreach (var instruction in instructions)
        {
            if (instruction is not
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable destination, var source]
                })
                continue;

            ulong gotAddress;
            var isPcRelativeIndexedLoad = false;
            if (source is MemoryOperand
                {
                    Base: null,
                    Index: null,
                    Scale: 0,
                    Addend: > 0
                } absoluteSlot)
            {
                gotAddress = unchecked((ulong)absoluteSlot.Addend);
            }
            else if (source is MemoryOperand pcRelativeSlot
                && TryResolveArmV7PcRelativeAddress(method, pcRelativeSlot, immediateDefinitions, out gotAddress))
            {
                isPcRelativeIndexedLoad = true;
            }
            else
            {
                continue;
            }

            // A direct metadata-usage address is already the value slot; only
            // record the pointer provenance when the GOT indirection is required.
            if (ResolveMetadataGlobalAtAddress(libContext, gotAddress, followIndirection: false, traceMethod: method) is not null
                || !binary.TryMapVirtualAddressToRaw(gotAddress, out var raw)
                || raw < 0
                || raw > binary.RawLength - binary.PointerSizeBytes)
                continue;

            var usageSlotAddress = binary.ReadPointerAtVirtualAddress(gotAddress);
            if (usageSlotAddress == 0 || usageSlotAddress == gotAddress
                || (usageSlotAddress % (ulong)binary.PointerSizeBytes) != 0)
                continue;

            var usage = libContext.GetAnyGlobalByAddress(usageSlotAddress);
            if (usage == null || !IsValidMetadataUsage(libContext, usage))
                usage = ResolveMetadataUsageFromArmV7RelocationRecord(libContext, usageSlotAddress, method);
            if (usage == null || !IsValidMetadataUsage(libContext, usage))
                continue;

            slots[destination] = usage;
            if (isPcRelativeIndexedLoad)
            {
                // Replace the load of the GOT pointer with its verified image value.
                // The next [destination] load is retained as the metadata dereference
                // and is converted below using the validated usage provenance.
                instruction.SetOperand(1, new Immediate(unchecked((long)usageSlotAddress)));
                resolvedPcRelativeAddressLoads.Add(instruction);
                TraceFfnovaFieldResolution(method,
                    $"PC_RELATIVE_METADATA_SLOT local={destination.Name}; got=0x{gotAddress:X}; "
                    + $"slot=0x{usageSlotAddress:X}; usageType={usage.Type}; rawValue=0x{usage.RawValue:X}");
            }
            else
            {
                TraceFfnovaFieldResolution(method,
                    $"METADATA_USAGE_SLOT local={destination.Name}; got=0x{gotAddress:X}; "
                    + $"slot=0x{usageSlotAddress:X}; usageType={usage.Type}; rawValue=0x{usage.RawValue:X}");
            }
        }

        // Preserve provenance through simple SSA copies.
        var changed = true;
        while (changed)
        {
            changed = false;
            foreach (var instruction in instructions)
            {
                if (instruction is not
                    {
                        OpCode: OpCode.Move,
                        Operands: [LocalVariable destination, LocalVariable source]
                    }
                    || slots.ContainsKey(destination)
                    || !slots.TryGetValue(source, out var usage))
                    continue;

                slots[destination] = usage;
                changed = true;
            }
        }

        return slots;
    }

    internal static bool TryResolveArmV7PcRelativeAddress(
        MethodAnalysisContext method,
        MemoryOperand memory,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out ulong effectiveAddress)
    {
        effectiveAddress = 0;
        if (memory.Base != null
            || memory.Index is not LocalVariable index
            || memory.Addend <= 0
            || memory.Scale is < 0 or > 1)
            return false;

        if (TryResolveImmediateOperand(index, definitions, out var indexValue))
            return TryResolveArmV7PcRelativeAddress(memory, definitions, out effectiveAddress);

        // Clang frequently materializes the PC-relative GOT index with a literal-pool
        // LDR rather than MOV immediate. Read that 32-bit literal from the original
        // ELF image, then let FindFfnovaMetadataUsageSlotLocals validate the computed
        // GOT entry against the actual metadata usage registry before accepting it.
        if (!TryResolveArmV7LiteralPoolWord(method, index, definitions, out indexValue)
            || indexValue < 0)
            return false;

        try
        {
            var address = checked(memory.Addend + indexValue);
            if (address <= 0 || address > uint.MaxValue)
                return false;

            effectiveAddress = (uint)address;
            TraceFfnovaFieldResolution(method,
                $"PC_RELATIVE_LITERAL_INDEX local={index.Name}; value=0x{indexValue:X}; "
                + $"base=0x{memory.Addend:X}; effective=0x{effectiveAddress:X}");
            return true;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private static bool TryResolveArmV7LiteralPoolWord(
        MethodAnalysisContext method,
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out long value)
    {
        value = 0;
        if (!definitions.TryGetValue(local, out var definition)
            || definition is not
            {
                OpCode: OpCode.Move,
                MemoryAccessSize: 4,
                Operands: [LocalVariable, MemoryOperand
                    { Base: null, Index: null, Scale: 0, Addend: > 0 } literal]
            })
            return false;

        var binary = method.AppContext.Binary;
        var literalAddress = unchecked((ulong)literal.Addend);
        if (!binary.TryMapVirtualAddressToRaw(literalAddress, out var raw)
            || raw < 0
            || raw > binary.RawLength - sizeof(uint))
            return false;

        var literalValue = binary.ReadPointerAtVirtualAddress(literalAddress);
        if (literalValue > uint.MaxValue)
            return false;

        value = (long)literalValue;
        return true;
    }

    internal static bool TryResolveArmV7PcRelativeAddress(
        MemoryOperand memory,
        IReadOnlyDictionary<LocalVariable, Instruction> immediateDefinitions,
        out ulong effectiveAddress)
    {
        effectiveAddress = 0;
        if (memory.Base != null
            || memory.Index is not LocalVariable index
            || memory.Addend <= 0
            || memory.Scale is < 0 or > 1
            || !TryResolveImmediateOperand(index, immediateDefinitions, out var indexValue)
            || indexValue < 0)
            return false;

        try
        {
            // With an index register and no LSL shift, ARM uses a scale of one.
            // Capstone/ISIL may represent the unshifted form as either 0 or 1.
            var address = checked(memory.Addend + indexValue);
            if (address <= 0 || address > uint.MaxValue)
                return false;

            effectiveAddress = (uint)address;
            return true;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private static bool TryResolveFfnovaMetadataUsageSlotValue(
        MethodAnalysisContext method, MetadataUsage usage, out IOperand resolvedOperand)
    {
        resolvedOperand = null!;
        var app = method.AppContext;
        if (!IsValidMetadataUsage(app.LibMC2ILContext, usage))
            return false;

        switch (usage.Type)
        {
            case MetadataUsageType.Type:
                // Type usage is an Il2CppType* and represents a managed type descriptor.
                resolvedOperand = app.ResolveIl2CppType(usage.AsType());
                return true;

            case MetadataUsageType.TypeInfo:
            {
                // TypeInfo usage is an Il2CppClass*, not an Il2CppType*. Keep that
                // distinction so ARMv7 cctor guards and interface-offset reads can
                // reason about the runtime class handle without treating it as an
                // ordinary managed object.
                var representedType = app.ResolveIl2CppType(usage.AsType());
                resolvedOperand = new RuntimeClassTypeAnalysisContext(
                    representedType, method.DeclaringType!.DeclaringAssembly);
                return true;
            }

            case MetadataUsageType.StringLiteral:
                resolvedOperand = new StringLiteral(usage.AsLiteral());
                return true;

            case MetadataUsageType.MethodDef:
            case MetadataUsageType.MethodRef:
                if (app.ResolveContextForMethod(usage) is
                    { DeclaringType: { } methodDeclaringType } methodContext)
                {
                    resolvedOperand = new RuntimeMethodInfoAnalysisContext(
                        methodContext, methodDeclaringType.DeclaringAssembly);
                    return true;
                }
                return false;

            case MetadataUsageType.FieldInfo:
                if (app.ResolveContextForField(usage.AsField()) is
                    { DeclaringType.DeclaringAssembly: { } fieldAssembly } fieldContext)
                {
                    resolvedOperand = new RuntimeFieldInfoAnalysisContext(fieldContext, fieldAssembly);
                    return true;
                }
                return false;

            default:
                return false;
        }
    }

    private static Dictionary<LocalVariable, ulong> FindFfnovaEncodedTypeTableBases(
        MethodAnalysisContext method, List<Instruction> instructions)
    {
        var bases = new Dictionary<LocalVariable, ulong>();
        var app = method.AppContext;
        var binary = app.Binary;
        if (!binary.is32Bit || app.MetadataVersion != 24.1f)
            return bases;

        foreach (var instruction in instructions)
        {
            if (instruction is not
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable destination,
                        MemoryOperand { Base: null, Index: null, Scale: 0, Addend: > 0 } slot]
                })
                continue;

            var slotAddress = unchecked((ulong)slot.Addend);
            if (!binary.TryMapVirtualAddressToRaw(slotAddress, out var slotRaw)
                || slotRaw < 0
                || slotRaw > binary.RawLength - binary.PointerSizeBytes)
                continue;

            var tableBase = binary.ReadPointerAtVirtualAddress(slotAddress);
            if (!IsValidatedFfnovaEncodedTypeTable(method, tableBase))
                continue;

            bases[destination] = tableBase;
            TraceFfnovaFieldResolution(method,
                $"TYPE_TABLE local={destination.Name}; slot=0x{slotAddress:X}; base=0x{tableBase:X}; entries=4 validated");
        }

        // Preserve table provenance through straightforward SSA copies.
        var changed = true;
        while (changed)
        {
            changed = false;
            foreach (var instruction in instructions)
            {
                if (instruction is not
                    {
                        OpCode: OpCode.Move,
                        Operands: [LocalVariable destination, LocalVariable source]
                    }
                    || bases.ContainsKey(destination)
                    || !bases.TryGetValue(source, out var tableBase))
                    continue;

                bases[destination] = tableBase;
                changed = true;
            }
        }

        return bases;
    }

    private static bool IsValidatedFfnovaEncodedTypeTable(MethodAnalysisContext method, ulong tableBase)
    {
        var app = method.AppContext;
        var binary = app.Binary;
        if (tableBase == 0 || (tableBase & 3) != 0
            || !binary.TryMapVirtualAddressToRaw(tableBase, out var tableRaw)
            || tableRaw < 0
            || tableRaw > binary.RawLength - 4 * binary.PointerSizeBytes)
            return false;

        // Four consecutive encoded entries must each decode through the real
        // 24.1 Type registry and identify a managed class or value type. This
        // prevents ordinary integer/string tables from being mistaken for types.
        for (var index = 0; index < 4; index++)
        {
            try
            {
                var encoded = binary.ReadPointerAtVirtualAddress(tableBase + (ulong)(index * binary.PointerSizeBytes));
                var nativeType = binary.GetIl2CppTypeFromPointer(encoded);
                if (nativeType.Type is not (LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_CLASS
                    or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE
                    or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST))
                    return false;

                var managedType = app.ResolveIl2CppType(nativeType);
                if (string.IsNullOrWhiteSpace(managedType.FullName))
                    return false;
            }
            catch
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryResolveFfnovaEncodedTypeTableElement(
        MethodAnalysisContext method, IOperand operand,
        Dictionary<LocalVariable, ulong> tableBases, out TypeAnalysisContext resolvedType)
    {
        resolvedType = null!;
        if (method.AppContext.Binary is not { is32Bit: true } binary
            || method.AppContext.MetadataVersion != 24.1f
            || operand is not MemoryOperand
            {
                Base: LocalVariable tableLocal,
                Index: null,
                Scale: 0,
                Addend: >= 0
            } memory
            || !tableBases.TryGetValue(tableLocal, out var tableBase)
            || memory.Addend % binary.PointerSizeBytes != 0
            || memory.Addend > binary.RawLength)
            return false;

        ulong elementAddress;
        try
        {
            elementAddress = checked(tableBase + (ulong)memory.Addend);
        }
        catch (OverflowException)
        {
            return false;
        }

        if (!binary.TryMapVirtualAddressToRaw(elementAddress, out var raw)
            || raw < 0
            || raw > binary.RawLength - binary.PointerSizeBytes)
            return false;

        try
        {
            var encoded = binary.ReadPointerAtVirtualAddress(elementAddress);
            var nativeType = binary.GetIl2CppTypeFromPointer(encoded);
            if (nativeType.Type is not (LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_CLASS
                or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE
                or LibMC2IL.BinaryStructures.Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST))
                return false;

            resolvedType = method.AppContext.ResolveIl2CppType(nativeType);
            if (string.IsNullOrWhiteSpace(resolvedType.FullName))
            {
                resolvedType = null!;
                return false;
            }

            TraceFfnovaFieldResolution(method,
                $"TYPE_TABLE_ENTRY local={tableLocal.Name}; address=0x{elementAddress:X}; encoded=0x{encoded:X}; type={resolvedType.FullName}");
            return true;
        }
        catch
        {
            resolvedType = null!;
            return false;
        }
    }

    private static bool IsDelegateMethodPointerArgument(Instruction instruction, int operandIndex)
    {
        if (instruction.OpCode is not (OpCode.Call or OpCode.CallVoid)
            || instruction.Operands[0] is not MethodAnalysisContext
            {
                Name: ".ctor",
                DeclaringType: { } delegateType
            } constructor
            || !(delegateType.IsDelegate || delegateType.BaseType?.FullName == "System.MulticastDelegate"))
            return false;

        var receiverIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
        var parameterIndex = operandIndex - receiverIndex - 1;
        return parameterIndex >= 0
            && parameterIndex < constructor.Parameters.Count
            && constructor.Parameters[parameterIndex].ParameterType.FullName == "System.IntPtr";
    }

    private static MethodAnalysisContext? ResolveDelegateMethodPointer(MethodAnalysisContext method, ulong address)
    {
        var appContext = method.AppContext;
        var binary = appContext.Binary;
        if (FindUniqueMethod(address) is { } directMethod)
            return directMethod;
        if (FindUniqueMethod(address & ~1ul) is { } thumbMethod)
            return thumbMethod;

        var pointerLocation = address;
        var visited = new HashSet<ulong>();
        for (var depth = 0; depth < 2; depth++)
        {
            if (!visited.Add(pointerLocation)
                || !binary.TryMapVirtualAddressToRaw(pointerLocation, out var rawAddress)
                || rawAddress < 0
                || rawAddress + binary.PointerSizeBytes > binary.RawLength)
                return null;

            var pointer = binary.ReadPointerAtVirtualAddress(pointerLocation);
            if (pointer == 0)
                return null;

            if (FindUniqueMethod(pointer) is { } resolvedMethod)
                return resolvedMethod;
            if (FindUniqueMethod(pointer & ~1ul) is { } resolvedThumbMethod)
                return resolvedThumbMethod;

            pointerLocation = pointer;
        }

        return null;

        MethodAnalysisContext? FindUniqueMethod(ulong pointer)
        {
            if (pointer == 0
                || !appContext.MethodsByAddress.TryGetValue(pointer, out var candidates))
                return null;

            var uniqueCandidates = candidates.Distinct().Take(2).ToList();
            return uniqueCandidates.Count == 1 ? uniqueCandidates[0] : null;
        }
    }

    /// <summary>
    /// Replaces every <c>[base + addend]</c> memory operand whose base is a typed local with a
    /// <see cref="FieldReference"/> to the field at that offset. Returns whether any operand was
    /// resolved this pass, so the type/field fixpoint can detect convergence: as more bases become
    /// typed (a field load types its result, which is the base of the next load), more offsets
    /// resolve, so this is re-run until it stops finding new fields.
    /// </summary>
    public static bool ResolveFieldOffsets(MethodAnalysisContext method)
        => ResolveFieldOffsets(method, method.ControlFlowGraph!.Instructions);

    internal static bool ResolveFieldOffsets(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var traceFfnova = IsFfnovaFieldTraceTarget(method);
        if (traceFfnova && method.FullName == "COW.COWGameEntry::RefreshConfigData")
            Console.Error.WriteLine($"[FFNOVA_FIELD_PASS_ENTER] method={method.FullName}; instructions={instructions.Count}; locals={method.Locals.Count}");
        if (traceFfnova)
        {
            var declaringType = method.DeclaringType;
            var fieldSummary = declaringType == null ? "<no declaring type>" : string.Join("; ",
                declaringType.Fields.Select(field =>
                    $"{field.Name}[static={field.IsStatic},offset={field.BackingData?.FieldOffset ?? -1}]"));
            TraceFfnovaFieldResolution(method,
                $"PASS begin; instructionSet={method.AppContext.InstructionSet.GetType().Name}; pointerSize={method.AppContext.Binary.PointerSizeBytes}; declaringFields={fieldSummary}");
        }

        var changed = ResolvePhiIndexedFieldLoads(method, instructions);
        if (method.AppContext.Binary.is32Bit
            && method.FullName == "COW.RoomCreateRuleDataManager::GetDropListConfigList")
            changed |= ResolveArmV7PhiFieldAddressLoads(method, instructions);

        Dictionary<LocalVariable, (LocalVariable Base, long Offset)>? fieldAddresses = null;
        Dictionary<LocalVariable, Instruction>? fieldAccessDefinitions = null;
        Dictionary<LocalVariable, Instruction>? uniqueFieldAccessDefinitions = null;
        Dictionary<LocalVariable, Instruction[]>? iteratorFieldAddressDefinitions = null;
        Dictionary<Instruction, (Block Block, int Index)>? iteratorInstructionLocations = null;

        // A loop/branch Phi can merge two valid addresses of different fields in
        // the same iterator type (for example this+0x20 and this+0x34, both
        // ResourceID[]). The per-use resolver below correctly refuses to call
        // that one unique address. Convert the load itself into a value Phi,
        // resolving each incoming address on its own predecessor edge.
        if (method.Name == "MoveNext"
            && method.DeclaringType is { } iteratorPhiOwner
            && IteratorFactoryRecovery.IsIteratorType(iteratorPhiOwner)
            && method.AppContext.InstructionSet is ArmV7InstructionSet
            && method.AppContext.Binary.is32Bit
            && method.AppContext.MetadataVersion == 24.1f)
        {
            changed |= ResolveArmV7IteratorPhiFieldLoads(
                method, instructions,
                iteratorFieldAddressDefinitions ??= BuildFieldAddressDefinitionMap(instructions),
                iteratorInstructionLocations ??= BuildInstructionLocationMap(method.ControlFlowGraph!));
        }

        // ARMv7 iterator state machines sometimes pass addresses of their own
        // fields directly as ref/out call arguments. Those are not MemoryOperands,
        // so the memory-field pass above cannot turn them into managed field refs.
        // Rewrite only when the callee's ByRef<T> signature, this-relative reaching
        // definition, unique metadata field offset, and unboxed field size all agree.
        if (method.Name == "MoveNext"
            && method.DeclaringType is { } iteratorDeclaringType
            && IteratorFactoryRecovery.IsIteratorType(iteratorDeclaringType)
            && method.AppContext.InstructionSet is ArmV7InstructionSet
            && method.AppContext.Binary.is32Bit
            && method.AppContext.MetadataVersion == 24.1f)
        {
            var addressDefinitions = BuildFieldAddressDefinitionMap(instructions);
            var instructionLocations = BuildInstructionLocationMap(method.ControlFlowGraph!);
            foreach (var call in instructions)
            {
                if (call.OpCode is not (OpCode.Call or OpCode.CallVoid)
                    || call.Operands.Count == 0
                    || call.Operands[0] is not MethodAnalysisContext targetMethod
                    || !instructionLocations.TryGetValue(call, out var callLocation))
                    continue;

                var firstArgumentIndex = call.OpCode == OpCode.Call
                    ? targetMethod.IsStatic ? 2 : 3
                    : targetMethod.IsStatic ? 1 : 2;

                for (var parameterIndex = 0;
                     parameterIndex < targetMethod.Parameters.Count
                        && firstArgumentIndex + parameterIndex < call.Operands.Count;
                     parameterIndex++)
                {
                    if (targetMethod.Parameters[parameterIndex].ParameterType
                            is not ByRefTypeAnalysisContext { ElementType: { } parameterElementType }
                        || call.Operands[firstArgumentIndex + parameterIndex]
                            is not LocalVariable addressLocal)
                        continue;

                    var carrierCompatible = IsCompatibleArmV7ByRefAddressCarrier(
                        addressLocal.Type, parameterElementType);
                    LocalVariable receiver = null!;
                    long fieldOffset = 0;
                    var addressResolved = carrierCompatible && TryResolveArmV7ThisAddressAtUse(
                        addressLocal, callLocation.Block, callLocation.Index,
                        instructionLocations, addressDefinitions, iteratorDeclaringType,
                        new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                        0, out receiver, out fieldOffset);

                    FieldAnalysisContext? field = null;
                    if (addressResolved && receiver != null && fieldOffset is >= 0 and <= int.MaxValue)
                        field = FindUniqueInstanceFieldAtOffset(iteratorDeclaringType, (int)fieldOffset);

                    var fieldTypeMatches = field != null
                        && IsSameType(field.FieldType, parameterElementType);
                    if (method.ShouldTraceFfnovaSemantic
                        && iteratorDeclaringType.FullName.Contains("<LoadGameProcess>c__Iterator3", StringComparison.Ordinal)
                        && targetMethod.Name == "IsResourceUseAB")
                    {
                        var reason = !carrierCompatible ? "byref-carrier-type-mismatch"
                            : !addressResolved ? "this-relative-address-unresolved"
                            : receiver == null ? "receiver-null"
                            : fieldOffset is < 0 or > int.MaxValue ? "field-offset-out-of-range"
                            : field == null ? "no-unique-field-at-offset"
                            : !fieldTypeMatches ? "field-type-mismatch"
                            : "field-type-and-address-proven";
                        Console.Error.WriteLine(
                            $"[FFNOVA_LOADGAMEPROCESS_BYREF_DIAG] method={method.FullName}; call={call.Index}; "
                            + $"callee={targetMethod.FullName}; parameter={parameterIndex}; "
                            + $"operand={addressLocal.Name}; register={addressLocal.Register.Name}; "
                            + $"carrierType={addressLocal.Type?.FullName ?? "<unknown>"}; "
                            + $"expectedElement={parameterElementType.FullName}; compatible={carrierCompatible}; "
                            + $"addressResolved={addressResolved}; receiver={receiver?.Name ?? "<none>"}; "
                            + $"fieldOffset=0x{fieldOffset:X}; field={field?.DeclaringType.FullName + "::" + field?.Name ?? "<none>"}; "
                            + $"fieldType={field?.FieldType.FullName ?? "<none>"}; reason={reason}");
                    }

                    if (!addressResolved || receiver == null || field == null || !fieldTypeMatches)
                        continue;

                    long fieldSize;
                    long expectedSize;
                    try
                    {
                        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
                        fieldSize = GetArmV7ByRefFieldStorageSize(field.FieldType, pointerSize);
                        expectedSize = GetArmV7ByRefFieldStorageSize(parameterElementType, pointerSize);
                    }
                    catch (Exception exception)
                    {
                        if (method.ShouldTraceFfnovaSemantic
                            && iteratorDeclaringType.FullName.Contains("<LoadGameProcess>c__Iterator3", StringComparison.Ordinal)
                            && targetMethod.Name == "IsResourceUseAB")
                            Console.Error.WriteLine(
                                $"[FFNOVA_LOADGAMEPROCESS_BYREF_SIZE_ERROR] method={method.FullName}; "
                                + $"call={call.Index}; field={field.Name}; type={field.FieldType.FullName}; "
                                + $"error={exception.GetType().Name}:{exception.Message}");
                        continue;
                    }

                    if (fieldSize <= 0 || fieldSize != expectedSize)
                    {
                        if (method.ShouldTraceFfnovaSemantic
                            && iteratorDeclaringType.FullName.Contains("<LoadGameProcess>c__Iterator3", StringComparison.Ordinal)
                            && targetMethod.Name == "IsResourceUseAB")
                            Console.Error.WriteLine(
                                $"[FFNOVA_LOADGAMEPROCESS_BYREF_SIZE_MISMATCH] method={method.FullName}; "
                                + $"call={call.Index}; field={field.Name}; fieldSize={fieldSize}; expectedSize={expectedSize}");
                        continue;
                    }

                    call.SetOperand(
                        firstArgumentIndex + parameterIndex,
                        new AddressOf(new FieldReference(field, receiver, field.Offset)));
                    if (method.ShouldTraceFfnovaSemantic)
                        Console.Error.WriteLine(
                            $"[FFNOVA_ITERATOR_BYREF_FIELD_ARGUMENT] method={method.FullName}; "
                            + $"call={call.Index}; callee={targetMethod.FullName}; parameter={parameterIndex}; "
                            + $"receiver={receiver.Name}; field={field.DeclaringType.FullName}::{field.Name}; "
                            + $"offset=0x{fieldOffset:X}; elementType={field.FieldType.FullName}; size={fieldSize}");
                }
            }
        }

        foreach (var instruction in instructions)
        {
            for (var i = 0; i < instruction.Operands.Count; i++)
            {
                var operand = instruction.Operands[i];

                if (operand is not MemoryOperand memory)
                    continue;

                // FFNOVA ARMv7 diagnostics: preserve the exact address shape before
                // deciding whether this access can be represented as a managed field.
                if (traceFfnova)
                    TraceFfnovaFieldResolution(method,
                        $"MEM operand={i}; instruction={instruction}; native={(instruction.NativeAddress is { } memoryOperandNativeAddress ? $"0x{memoryOperandNativeAddress:X8}" : "<none>")}; base={memory.Base?.ToString() ?? "<absolute>"}; baseType={(memory.Base as LocalVariable)?.Type?.FullName ?? "<unknown>"}; baseContext={(memory.Base as LocalVariable)?.Type?.GetType().Name ?? "<none>"}; addend=0x{memory.Addend:X}; index={memory.Index?.ToString() ?? "<none>"}; scale={memory.Scale}; accessSize={instruction.MemoryAccessSize?.ToString() ?? "<unknown>"}; operandWidth={instruction.OperandWidth?.ToString() ?? "<unknown>"}; destinationType={(instruction.Destination as LocalVariable)?.Type?.FullName ?? "<unknown>"}; destinationContext={(instruction.Destination as LocalVariable)?.Type?.GetType().Name ?? "<none>"}");
                    if (method.FullName == "GCommon.GameEngine::LoadAndRun"
                        && method.UnderlyingPointer == 0x01F639E8
                        && memory.Addend == 0
                        && memory.Base is LocalVariable { Register.Name: "r6" or "r6_v8" } headerReceiver)
                    {
                        var headerMatches = IsArmV7ManagedObjectHeaderRead(
                            instruction, method.AppContext.Binary.PointerSizeBytes);
                        TraceFfnovaFieldResolution(method,
                            $"OBJECT_HEADER_PROBE native={(instruction.NativeAddress is { } native ? $"0x{native:X8}" : "<none>")}; "
                            + $"instruction={instruction}; base={headerReceiver.Name}; baseType={headerReceiver.Type?.FullName ?? "<unknown>"}; "
                            + $"baseContext={headerReceiver.Type?.GetType().Name ?? "<none>"}; "
                            + $"accessSize={instruction.MemoryAccessSize?.ToString() ?? "<unknown>"}; "
                            + $"operandWidth={instruction.OperandWidth?.ToString() ?? "<unknown>"}; "
                            + $"destinationType={(instruction.Destination as LocalVariable)?.Type?.FullName ?? "<unknown>"}; "
                            + $"headerShapeMatches={headerMatches}; isManagedReference={headerReceiver.Type != null && IlGenerator.IsManagedReference(headerReceiver.Type)}");
                    }

                // ARMv7 IL2CPP static fields are often addressed as
                // [Il2CppClass::static_fields + constantRegister]. Fold that register
                // only when the base has already been proven to be a static-field storage
                // block and the index has one unambiguous immediate definition.
                if (memory.Index != null || memory.Scale != 0)
                {
                    if (traceFfnova && method.FullName == "COW.COWGameEntry::RefreshConfigData")
                        TraceFfnovaFieldResolution(method,
                            $"STATIC_INDEX_CANDIDATE instruction={instruction}; base={memory.Base}; addend=0x{memory.Addend:X}; index={memory.Index}; scale={memory.Scale}");
                    fieldAccessDefinitions ??= BuildFieldAccessDefinitionMap(instructions);
                    if (TryFoldStaticFieldStorageIndex(memory, fieldAccessDefinitions, out var foldedMemory))
                    {
                        if (traceFfnova)
                            TraceFfnovaFieldResolution(method,
                                $"STATIC_FIELD_INDEX_FOLD before={memory}; after={foldedMemory}; baseType={((LocalVariable)memory.Base!).Type!.FullName}");
                        memory = foldedMemory;
                        instruction.SetOperand(i, memory);
                    }
                    else
                    {
                        TraceFfnovaFieldResolution(method, "SKIP indexed/scaled memory operand");
                        continue;
                    }
                }

                if (memory.Base is not LocalVariable local)
                {
                    TraceFfnovaFieldResolution(method, "SKIP base is not a LocalVariable");
                    continue;
                }

                if (traceFfnova)
                    TraceFfnovaFieldResolution(method,
                        $"BASE local={local.Name}; type={local.Type?.FullName ?? "<unknown>"}; typeContext={local.Type?.GetType().Name ?? "<null>"}");

                // ARMv7 IL2CPP frequently lowers an instance-field address to
                // this + constant through one or more SSA moves/Add/Phi nodes.
                // Resolve it generically only when every reaching path proves the
                // same this-relative offset, the metadata field at that offset is
                // unique, and the exact native access width equals that field's
                // storage width. This avoids the old per-method whitelist while
                // keeping arbitrary pointer arithmetic blocked.
                if (method.AppContext.InstructionSet is ArmV7InstructionSet
                    && method.AppContext.Binary is { is32Bit: true, PointerSizeBytes: 4 }
                    && method.AppContext.MetadataVersion == 24.1f
                    && TryResolveArmV7ThisRelativeFieldAtUse(
                        method, instruction, local, memory,
                        out var armV7Receiver, out var armV7Field, out var armV7FieldOffset))
                {
                    instruction.SetOperand(i,
                        new FieldReference(armV7Field, armV7Receiver, armV7Field.Offset));
                    if (instruction.OpCode == OpCode.Move
                        && instruction.Destination is LocalVariable armV7FieldValue)
                        LocalVariables.PropagateProducedType(armV7FieldValue, armV7Field.FieldType);

                    changed = true;
                    if (traceFfnova)
                        TraceFfnovaFieldResolution(method,
                            $"ARMV7_THIS_FIELD_RESOLVED use={instruction.Index}; receiver={armV7Receiver.Name}; "
                            + $"field={armV7Field.DeclaringType.FullName}::{armV7Field.Name}; "
                            + $"offset=0x{armV7FieldOffset:X}; accessSize={instruction.MemoryAccessSize}; "
                            + $"type={armV7Field.FieldType.FullName}");
                    continue;
                }

                // In Free Fire 1.62.2 LoadAndRun(Type) and
                // LoadGameProcess::MoveNext, IL2CPP reads the first pointer-sized
                // word of a managed receiver to obtain its actual Il2CppClass*.
                // Resolve the following vtable method/MethodInfo pair against the
                // receiver's static type only; concrete runtime subtypes can vary,
                // so the managed call must preserve virtual dispatch.
                var isFfnovaLoadAndRunType = method.UnderlyingPointer == 0x01F639E8
                    && method.FullName == "GCommon.GameEngine::LoadAndRun"
                    && method.Parameters.Count == 4
                    && method.Parameters[0].ParameterType.FullName == "System.Type";
                var isFfnovaLoadGameProcessMoveNext = method.UnderlyingPointer == 0x01F64B20
                    && method.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext";
                var pendingTypeAddressDefinitions = instructions
                    .Where(candidate => ReferenceEquals(candidate.Destination, local))
                    .ToArray();
                var pendingTypeAddressIsProven = pendingTypeAddressDefinitions.Length > 0
                    && pendingTypeAddressDefinitions.All(candidate =>
                        candidate is { OpCode: OpCode.Add, Operands: [LocalVariable destination,
                            LocalVariable candidateReceiver, Immediate addressOffset] }
                        && ReferenceEquals(destination, local)
                        && candidateReceiver.IsThis
                        && candidateReceiver.Type?.FullName == method.DeclaringType!.FullName
                        && addressOffset.Value == 0x18);
                if (traceFfnova && isFfnovaLoadAndRunType && instruction.Index == 310)
                    TraceFfnovaFieldResolution(method,
                        $"PENDING_TYPE_FOLD_PROBE use={instruction}; base={local.Name}; "
                        + $"definitions={pendingTypeAddressDefinitions.Length}; "
                        + $"allThisPlus18={pendingTypeAddressIsProven}; "
                        + $"defs={string.Join(" || ", pendingTypeAddressDefinitions.Select(candidate => candidate.ToString()))}; "
                        + $"receiverFacts={string.Join(" || ", pendingTypeAddressDefinitions.Select(candidate => string.Join(",", candidate.Operands.OfType<LocalVariable>().Skip(1).Select(receiver => $"{receiver.Name}:isThis={receiver.IsThis}:type={receiver.Type?.FullName ?? "<null>"}"))))}");
                if (traceFfnova && isFfnovaLoadAndRunType && instruction.Index == 310)
                {
                    var tracedLocals = new HashSet<LocalVariable>();
                    void TracePendingTypeDefinitions(LocalVariable current, int depth)
                    {
                        if (depth > 5 || !tracedLocals.Add(current))
                            return;
                        var definitions = instructions
                            .Where(candidate => ReferenceEquals(candidate.Destination, current))
                            .ToArray();
                        TraceFfnovaFieldResolution(method,
                            $"PENDING_TYPE_DEF_TREE depth={depth}; local={current.Name}; "
                            + $"register={current.Register}; type={current.Type?.FullName ?? "<null>"}; "
                            + $"isThis={current.IsThis}; count={definitions.Length}");
                        foreach (var definition in definitions)
                        {
                            TraceFfnovaFieldResolution(method,
                                $"PENDING_TYPE_DEF_TREE_INSTRUCTION depth={depth}; local={current.Name}; "
                                + $"index={definition.Index}; opcode={definition.OpCode}; "
                                + $"operandWidth={definition.OperandWidth?.ToString() ?? "<null>"}; "
                                + $"access={definition.MemoryAccessSize?.ToString() ?? "<null>"}; "
                                + $"instruction={definition}");
                            foreach (var source in definition.Sources.OfType<LocalVariable>())
                                TracePendingTypeDefinitions(source, depth + 1);
                            foreach (var source in definition.Operands.OfType<MemoryOperand>()
                                         .SelectMany(operand => new[] { operand.Base, operand.Index })
                                         .OfType<LocalVariable>())
                                TracePendingTypeDefinitions(source, depth + 1);
                        }
                    }
                    TracePendingTypeDefinitions(local, 0);
                    var phiLocations = BuildInstructionLocationMap(method.ControlFlowGraph!);
                    var pendingNodes = new HashSet<LocalVariable>();
                    void TracePendingPhiEdges(LocalVariable current, int depth)
                    {
                        if (depth > 5 || !pendingNodes.Add(current))
                            return;
                        foreach (var definition in instructions.Where(candidate =>
                                     ReferenceEquals(candidate.Destination, current)))
                        {
                            if (definition.OpCode == OpCode.Phi
                                && phiLocations.TryGetValue(definition, out var phiLocation))
                            {
                                var block = phiLocation.Block;
                                TraceFfnovaFieldResolution(method,
                                    $"PENDING_TYPE_PHI_BLOCK local={current.Name}; phiIndex={phiLocation.Index}; "
                                    + $"block=B{block.ID}; predecessors=[{string.Join(",", block.Predecessors.Select(p => p.ID))}]; "
                                    + $"successors=[{string.Join(",", block.Successors.Select(p => p.ID))}]; "
                                    + $"operandCount={definition.Operands.Count}");
                                for (var predecessorIndex = 0;
                                     predecessorIndex < block.Predecessors.Count;
                                     predecessorIndex++)
                                {
                                    var predecessor = block.Predecessors[predecessorIndex];
                                    var incoming = predecessorIndex + 1 < definition.Operands.Count
                                        ? definition.Operands[predecessorIndex + 1] : null;
                                    TraceFfnovaFieldResolution(method,
                                        $"PENDING_TYPE_PHI_EDGE phiLocal={current.Name}; slot={predecessorIndex}; "
                                        + $"pred=B{predecessor.ID}; succ=[{string.Join(",", predecessor.Successors.Select(p => p.ID))}]; "
                                        + $"terminator={predecessor.Instructions.LastOrDefault()}; incoming={incoming}; "
                                        + $"recent=[{string.Join(" || ", predecessor.Instructions.Skip(Math.Max(0, predecessor.Instructions.Count - 5)).Select(x => x.ToString()))}]");
                                    if (incoming is LocalVariable incomingLocal)
                                        TracePendingPhiEdges(incomingLocal, depth + 1);
                                }
                            }
                            else
                            {
                                foreach (var source in definition.Sources.OfType<LocalVariable>())
                                    TracePendingPhiEdges(source, depth + 1);
                            }
                        }
                    }
                    TracePendingPhiEdges(local, 0);
                    foreach (var blockId in new[] { 9, 10, 21, 23, 62, 79, 80, 85 })
                    {
                        var block = method.ControlFlowGraph!.Blocks.FirstOrDefault(candidate => candidate.ID == blockId);
                        if (block == null)
                            continue;
                        TraceFfnovaFieldResolution(method,
                            $"PENDING_TYPE_CFG_BLOCK id=B{block.ID}; predecessors=[{string.Join(",", block.Predecessors.Select(p => p.ID))}]; "
                            + $"successors=[{string.Join(",", block.Successors.Select(p => p.ID))}]; "
                            + $"instructionCount={block.Instructions.Count}");
                        foreach (var blockInstruction in block.Instructions)
                            TraceFfnovaFieldResolution(method,
                                $"PENDING_TYPE_CFG_INSTRUCTION block=B{block.ID}; index={block.Instructions.IndexOf(blockInstruction)}; "
                                + $"instruction={blockInstruction}");
                    }
                    var pendingUseBlock = phiLocations.TryGetValue(instruction, out var pendingUseLocation)
                        ? pendingUseLocation.Block : null;
                    var earlyReturnBlock = method.ControlFlowGraph!.Blocks.FirstOrDefault(candidate => candidate.ID == 62);
                    if (earlyReturnBlock != null && pendingUseBlock != null)
                    {
                        var pendingQueue = new Queue<Block>();
                        var pendingPrevious = new Dictionary<Block, Block?>();
                        pendingQueue.Enqueue(earlyReturnBlock);
                        pendingPrevious[earlyReturnBlock] = null;
                        while (pendingQueue.Count > 0 && pendingPrevious.Count < 96)
                        {
                            var currentBlock = pendingQueue.Dequeue();
                            foreach (var successor in currentBlock.Successors)
                            {
                                if (pendingPrevious.ContainsKey(successor))
                                    continue;
                                pendingPrevious[successor] = currentBlock;
                                pendingQueue.Enqueue(successor);
                            }
                        }

                        var targetReachableFromEarlyReturn = pendingPrevious.ContainsKey(pendingUseBlock);
                        var path = new List<int>();
                        if (targetReachableFromEarlyReturn)
                        {
                            for (Block? current = pendingUseBlock; current != null; current = pendingPrevious[current])
                                path.Add(current.ID);
                            path.Reverse();
                        }
                        TraceFfnovaFieldResolution(method,
                            $"PENDING_TYPE_EARLY_RETURN_REACHABILITY start=B{earlyReturnBlock.ID}; "
                            + $"target=B{pendingUseBlock.ID}; reachable={targetReachableFromEarlyReturn}; "
                            + $"visited={pendingPrevious.Count}; path={(path.Count == 0 ? "<none>" : string.Join("->", path))}");
                        foreach (var block in pendingPrevious.Keys.OrderBy(candidate => candidate.ID))
                        {
                            TraceFfnovaFieldResolution(method,
                                $"PENDING_TYPE_EARLY_RETURN_BLOCK id=B{block.ID}; "
                                + $"predecessors=[{string.Join(",", block.Predecessors.Select(p => p.ID))}]; "
                                + $"successors=[{string.Join(",", block.Successors.Select(p => p.ID))}]; "
                                + $"last={block.Instructions.LastOrDefault()}");
                        }
                    }
                }
                // The SceneChange branch materializes the same stack local from
                // this + 0x18 in mutually exclusive paths, then loads it at ISIL 310.
                // Fold only if every definition of that local proves the same field address.
                if (isFfnovaLoadAndRunType
                    && method.AppContext.InstructionSet is ArmV7InstructionSet
                    && method.AppContext.MetadataVersion == 24.1f
                    && method.AppContext.Binary.PointerSizeBytes == 4
                    && instruction.Index == 310
                    && instruction.MemoryAccessSize == 4
                    && instruction.OperandWidth == 32
                    && pendingTypeAddressIsProven
                    && instruction is { OpCode: OpCode.Move, Operands: [LocalVariable _, MemoryOperand
                        { Index: null, Scale: 0, Addend: 0 }] }
                    && FindUniqueInstanceFieldAtOffset(method.DeclaringType!, 0x18) is
                        { Name: "m_PendingGameType", IsStatic: false, FieldType.FullName: "System.Type" } pendingTypeValueField)
                {
                    var addressDefinition = pendingTypeAddressDefinitions[0];
                    var fieldOwner = (LocalVariable)addressDefinition.Operands[1];
                    memory.Base = fieldOwner;
                    memory.Addend = 0x18;
                    instruction.SetOperand(i, memory);
                    local = fieldOwner;
                    if (method.ShouldTraceFfnovaSemantic)
                        Console.Error.WriteLine(
                            $"[FFNOVA_LOAD_AND_RUN_PENDING_TYPE_VALUE_FOLD] method={method.FullName}; "
                            + $"addressIndex=86; loadIndex={instruction.Index}; receiver={fieldOwner.Name}; "
                            + $"field={pendingTypeValueField.DeclaringType.FullName}::{pendingTypeValueField.Name}@0x{pendingTypeValueField.Offset:X}; "
                            + $"type={pendingTypeValueField.FieldType.FullName}");
                }

                // The Free Fire 1.62.2 LoadAndRun(Type) path reads the header of
                // m_PendingGameType at this exact ARM address. The preceding native
                // sequence loads r6 from this+0x18 only on the non-null branch;
                // the SSA register alias at the header read is not reliably typed.
                // Use the field metadata and exact ISIL/native instruction pair to
                // type only this use, rather than globally typing every r6 alias.
                if (method.FullName == "GCommon.GameEngine::LoadAndRun"
                    && method.UnderlyingPointer == 0x01F639E8
                    && method.AppContext.InstructionSet is ArmV7InstructionSet
                    && method.AppContext.MetadataVersion == 24.1f
                    && method.AppContext.Binary.PointerSizeBytes == 4
                    // The ISIL instruction does not retain NativeAddress, so the exact
                    // 1.62.2 ARM mapping is guarded by its stable instruction index (108)
                    // and the matching r6 field load at index 85 instead.
                    && instruction.Index == 108
                    && instruction is { OpCode: OpCode.Move, Operands: [LocalVariable pendingTypeClassPointer, MemoryOperand
                        { Base: LocalVariable receiver, Index: null, Scale: 0, Addend: 0 }] }
                    && receiver.Register.Name.StartsWith("r6", StringComparison.Ordinal)
                    && (instruction.MemoryAccessSize == 4 || instruction.OperandWidth == 32)
                    && FindUniqueInstanceFieldAtOffset(method.DeclaringType!, 0x18) is
                        { Name: "m_PendingGameType", IsStatic: false, FieldType.FullName: "System.Type" } pendingTypeField
                    && instructions.Any(candidate => candidate.Index == 85
                        && candidate is { OpCode: OpCode.Move, Operands: [LocalVariable fieldValue, MemoryOperand
                            { Index: null, Scale: 0, Addend: 0x18 }] }
                        && fieldValue.Register.Name.StartsWith("r6", StringComparison.Ordinal)))
                {
                    if (receiver.Type == null
                        || receiver.Type is RuntimeClassTypeAnalysisContext
                        || receiver.Type.FullName is "System.IntPtr" or "System.UIntPtr" or "System.Object")
                    {
                        receiver.Type = pendingTypeField.FieldType;
                        changed = true;
                    }

                    if (pendingTypeClassPointer.Type is not RuntimeClassTypeAnalysisContext runtimeClass
                        || !runtimeClass.IsVirtualDispatchOnly
                        || !ReferenceEquals(runtimeClass.RepresentedType, pendingTypeField.FieldType))
                    {
                        pendingTypeClassPointer.Type = new RuntimeClassTypeAnalysisContext(
                            pendingTypeField.FieldType, method.DeclaringType!.DeclaringAssembly,
                            isVirtualDispatchOnly: true);
                        changed = true;
                    }

                    if (method.ShouldTraceFfnovaSemantic)
                        Console.Error.WriteLine(
                            $"[FFNOVA_PENDING_GAME_TYPE_HEADER_PROVEN] method={method.FullName}; "
                            + $"native=0x01F63AA0; isilIndex={instruction.Index}; receiver={receiver.Name}; "
                            + $"field={pendingTypeField.DeclaringType.FullName}::{pendingTypeField.Name}@0x{pendingTypeField.Offset:X}; "
                            + $"classPointer={pendingTypeClassPointer.Name}; type={pendingTypeField.FieldType.FullName}");
                }

                if (method.AppContext.InstructionSet is ArmV7InstructionSet
                    && method.AppContext.Binary is { is32Bit: true, PointerSizeBytes: 4 }
                    && method.AppContext.MetadataVersion == 24.1f
                    && instruction.Destination is LocalVariable objectHeaderClassPointer
                    && TryCreateArmV7ManagedObjectHeaderClassType(
                        method, instruction, local, 4, out var objectHeaderClassType))
                {
                    if (objectHeaderClassPointer.Type is not RuntimeClassTypeAnalysisContext currentRuntimeClass
                        || !currentRuntimeClass.IsVirtualDispatchOnly
                        || !ReferenceEquals(currentRuntimeClass.RepresentedType, objectHeaderClassType.RepresentedType))
                    {
                        objectHeaderClassPointer.Type = objectHeaderClassType;
                        // ResolveTypesAndFields runs virtual dispatch before field offsets.
                        // Mark this type change so its fixpoint performs another dispatch pass.
                        changed = true;
                        if (method.ShouldTraceFfnovaSemantic)
                            Console.WriteLine(
                                $"[FFNOVA_OBJECT_HEADER_VTABLE_TYPE] method={method.FullName}; "
                                + $"classPointer={objectHeaderClassPointer.Name}; receiverType={objectHeaderClassType.RepresentedType.FullName}; "
                                + $"native=0x{(instruction.NativeAddress ?? method.UnderlyingPointer):X8}");
                    }
                    continue;
                }

                // ARM64 often computes the base of an inline struct once, then loads
                // several fields through it. Recover the original object and byte offset.
                if ((local.Type == null || local.Type.FullName is "System.IntPtr" or "System.UIntPtr" or "System.Int64" or "System.UInt64")
                    && method.AppContext.InstructionSet is NewArmV8InstructionSet)
                {
                    fieldAddresses ??= FindFieldAddresses(instructions);
                    if (fieldAddresses.TryGetValue(local, out var fieldAddress))
                    {
                        local = fieldAddress.Base;
                        memory.Addend = unchecked(memory.Addend + fieldAddress.Offset);
                    }
                }

                // ARMv7 IL2CPP sometimes materializes a static-field address with
                // ADD (static_fields_base, constant_register) before the load/store.
                // Recover only a proven constant ADD/copy chain rooted in static_fields.
                if (method.AppContext.InstructionSet is ArmV7InstructionSet
                    && method.AppContext.Binary.PointerSizeBytes == 4
                    && method.AppContext.MetadataVersion == 24.1f)
                {
                    fieldAccessDefinitions ??= BuildFieldAccessDefinitionMap(instructions);

                    if (TryResolveArmV7StaticFieldAddress(local, fieldAccessDefinitions,
                            out var staticStorageBase, out var staticStorageOffset))
                    {
                        try
                        {
                            memory.Base = staticStorageBase;
                            memory.Addend = checked(memory.Addend + staticStorageOffset);
                            instruction.SetOperand(i, memory);
                            local = staticStorageBase;
                            if (traceFfnova)
                                TraceFfnovaFieldResolution(method,
                                    $"ARMV7_STATIC_ADDRESS_FOLD base={staticStorageBase.Name}; offset=0x{staticStorageOffset:X}; memory={memory}");
                        }
                        catch (OverflowException)
                        {
                            TraceFfnovaFieldResolution(method, "SKIP ARMv7 static address fold due to offset overflow");
                        }
                    }
                    else if (TryResolveArmV7IteratorFieldAddress(
                                 method, instruction, local, memory.Addend, instruction.MemoryAccessSize,
                                 iteratorFieldAddressDefinitions ??= BuildFieldAddressDefinitionMap(instructions),
                                 iteratorInstructionLocations ??= BuildInstructionLocationMap(method.ControlFlowGraph!),
                                 out var iteratorReceiver, out var iteratorFieldOffset))
                    {
                        try
                        {
                            memory.Base = iteratorReceiver;
                            memory.Addend = checked(memory.Addend + iteratorFieldOffset);
                            instruction.SetOperand(i, memory);
                            local = iteratorReceiver;
                            if (traceFfnova)
                                TraceFfnovaFieldResolution(method,
                                    $"ARMV7_ITERATOR_FIELD_FOLD receiver={iteratorReceiver.Name}; "
                                    + $"offset=0x{iteratorFieldOffset:X}; memory={memory}");
                        }
                        catch (OverflowException)
                        {
                            TraceFfnovaFieldResolution(method,
                                "SKIP ARMv7 iterator field-address fold due to offset overflow");
                        }
                    }
                    else if (TryResolveArmV7LoadGameProcessFieldAddress(
                                 method, local,
                                 uniqueFieldAccessDefinitions ??= BuildUniqueFieldAccessDefinitionMap(instructions),
                                 out var sceneListReceiver, out var sceneListOffset))
                    {
                        try
                        {
                            memory.Base = sceneListReceiver;
                            memory.Addend = checked(memory.Addend + sceneListOffset);
                            instruction.SetOperand(i, memory);
                            local = sceneListReceiver;
                            if (traceFfnova)
                                TraceFfnovaFieldResolution(method,
                                    $"ARMV7_ITERATOR_SCENE_LIST_FOLD receiver={sceneListReceiver.Name}; "
                                    + $"offset=0x{sceneListOffset:X}; memory={memory}");
                        }
                        catch (OverflowException)
                        {
                            TraceFfnovaFieldResolution(method,
                                "SKIP ARMv7 legacy scene-list address fold due to offset overflow");
                        }
                    }
                    else if (TryResolveArmV7LoadAndRunFieldAddress(
                                 method, instruction, local,
                                 iteratorFieldAddressDefinitions ??= BuildFieldAddressDefinitionMap(instructions),
                                 iteratorInstructionLocations ??= BuildInstructionLocationMap(method.ControlFlowGraph!),
                                 out var gameEngineReceiver, out var gameEngineOffset))
                    {
                        try
                        {
                            memory.Base = gameEngineReceiver;
                            memory.Addend = checked(memory.Addend + gameEngineOffset);
                            instruction.SetOperand(i, memory);
                            local = gameEngineReceiver;
                            changed = true;
                            if (traceFfnova)
                                TraceFfnovaFieldResolution(method,
                                    $"ARMV7_LOAD_AND_RUN_PENDING_TYPE_FOLD receiver={gameEngineReceiver.Name}; "
                                    + $"offset=0x{gameEngineOffset:X}; memory={memory}");
                        }
                        catch (OverflowException)
                        {
                            TraceFfnovaFieldResolution(method,
                                "SKIP ARMv7 LoadAndRun pending-type address fold due to offset overflow");
                        }
                    }
                }

                    if (local.Type == null
                        && method.AppContext.InstructionSet is ArmV7InstructionSet
                        && method.AppContext.MetadataVersion == 24.1f
                        && method.Name == "MoveNext"
                        && method.DeclaringType is { } valueOwnerIteratorType
                        && IteratorFactoryRecovery.IsIteratorType(valueOwnerIteratorType)
                        && TryInferArmV7IteratorFieldValueType(
                            local, instruction,
                            iteratorFieldAddressDefinitions ??= BuildFieldAddressDefinitionMap(instructions),
                            iteratorInstructionLocations ??= BuildInstructionLocationMap(method.ControlFlowGraph!),
                            out var inferredFieldValueType))
                    {
                        local.Type = inferredFieldValueType;
                        if (method.ShouldTraceFfnovaSemantic)
                            Console.WriteLine(
                                $"[FFNOVA_ITERATOR_FIELD_VALUE_TYPE] method={method.FullName}; "
                                + $"local={local.Name}; type={inferredFieldValueType.FullName}; use={instruction.Index}");
                    }

                if (local.Type == null)
                {
                    TraceFfnovaFieldResolution(method, $"UNRESOLVED base type; addend=0x{memory.Addend:X}; local={local.Name}; register={local.Register}");
                    if (traceFfnova && memory.Addend == 0x5C)
                    {
                        var pending = new Queue<(LocalVariable Local, int Depth)>();
                        var visited = new HashSet<LocalVariable>();
                        pending.Enqueue((local, 0));
                        while (pending.Count != 0)
                        {
                            var (current, depth) = pending.Dequeue();
                            if (!visited.Add(current) || depth > 3)
                                continue;

                            var producers = instructions
                                .Where(candidate => ReferenceEquals(candidate.Destination, current))
                                .ToArray();
                            TraceFfnovaFieldResolution(method,
                                $"STATIC_BASE_PRODUCER local={current.Name}; type={current.Type?.FullName ?? "<unknown>"}; depth={depth}; definitions={producers.Length}");
                            foreach (var producer in producers)
                            {
                                TraceFfnovaFieldResolution(method, $"STATIC_BASE_DEF {producer}");
                                if (depth == 3)
                                    continue;
                                foreach (var source in producer.Sources.OfType<LocalVariable>())
                                    pending.Enqueue((source, depth + 1));
                                foreach (var source in producer.Operands.OfType<MemoryOperand>().SelectMany(memoryOperand =>
                                    new[] { memoryOperand.Base, memoryOperand.Index }).OfType<LocalVariable>())
                                    pending.Enqueue((source, depth + 1));
                            }
                        }
                    }
                    continue;
                }

                // check if static field access
                var staticOwner = (local.Type as StaticFieldStorageTypeAnalysisContext)?.OwnerType;
                var owner = staticOwner ?? local.Type;
                var pointerSize = method.AppContext.Binary.PointerSizeBytes;
                var lookupOffset = memory.Addend;
                var valueTypeBase = staticOwner == null && owner.IsValueType;

                // A by-ref value-type parameter points at the struct's first data byte; its
                // metadata offsets still describe fields on the value type itself. A by-ref
                // reference-type parameter points at a reference slot, so do not treat it as an
                // object base here.
                if (staticOwner == null && owner is ByRefTypeAnalysisContext byRefOwner)
                {
                    if (!byRefOwner.ElementType.IsValueType)
                        continue;

                    owner = byRefOwner.ElementType;
                    valueTypeBase = true;
                }

                if (traceFfnova)
                {
                    var ownerFields = string.Join("; ", owner.Fields.Select(candidate =>
                        $"{candidate.Name}[static={candidate.IsStatic},literal={(candidate.Attributes & FieldAttributes.Literal) != 0},offset={candidate.BackingData?.FieldOffset ?? -1}]"));
                    TraceFfnovaFieldResolution(method,
                        $"OWNER type={owner.FullName}; staticStorage={staticOwner != null}; lookupOffset=0x{lookupOffset:X}; valueTypeBase={valueTypeBase}; ownerFields={ownerFields}");
                }

                var genericOwner = owner as GenericInstanceTypeAnalysisContext;
                // The reflection layer already unboxes metadata offsets of value-type
                // instance fields. Only the reconstructed generic layout uses boxed offsets.
                var genericLookupOffset = valueTypeBase ? lookupOffset + 2L * pointerSize : lookupOffset;

                FieldAnalysisContext? field;
                var offsetWithinField = 0L;
                if (genericOwner != null && staticOwner == null)
                {
                    // Metadata has all-0 offsets for generic definitions, so recompute layout
                    // using the closed instance where the generic arguments are known.
                    field = instruction.MemoryAccessSize != null
                        ? GenericInstanceFieldLayout.FindContainingField(genericOwner, genericLookupOffset, out offsetWithinField)
                        : GenericInstanceFieldLayout.FindFieldAtOffset(genericOwner, genericLookupOffset);
                }
                else if (staticOwner == null && owner.GenericParameters.Count > 0)
                {
                    field = GenericInstanceFieldLayout.FindFieldAtOffset(owner, genericLookupOffset);
                }
                else
                {
                    // an inherited field exists on the base type but sits at the same offset in the
                    // derived layout, so the whole chain is searched
                    field = null;
                    for (var candidateOwner = genericOwner?.GenericType ?? owner; candidateOwner != null && field == null; candidateOwner = candidateOwner.BaseType)
                    {
                        if (staticOwner == null && candidateOwner is GenericInstanceTypeAnalysisContext genericBase)
                        {
                            // A derived non-generic type can inherit fields from a closed generic
                            // base. Its generic definition has erased field offsets, so resolve the
                            // access using the concrete base layout instead of scanning that definition.
                            field = GenericInstanceFieldLayout.FindFieldAtOffset(genericBase, lookupOffset);
                        }
                        else
                        {
                            field = candidateOwner.Fields.FirstOrDefault(f => f.IsStatic == (staticOwner != null)
                                && (f.Attributes & FieldAttributes.Literal) == 0 // consts have no storage but their metadata offset is 0, which would match
                                && f.BackingData?.FieldOffset == lookupOffset);
                        }
                    }
                }

                List<FieldAnalysisContext>? fieldPath;
                if (field != null)
                {
                    fieldPath = [field];
                    if (instruction.MemoryAccessSize is { } accessSize
                        && field.FieldType.IsValueType
                        && accessSize < TypeSizes.UnboxedSize(field.FieldType, pointerSize)
                        && FindInlineValueFieldPath(field.FieldType, offsetWithinField, pointerSize,
                            new HashSet<TypeAnalysisContext>()) is { } nestedPath
                        && TypeSizes.UnboxedSize(nestedPath[^1].FieldType, pointerSize) == accessSize)
                    {
                        fieldPath.AddRange(nestedPath);
                    }
                    else if (offsetWithinField != 0)
                        continue;
                }
                else if (staticOwner != null
                         && instruction.MemoryAccessSize is { } staticAccessSize
                         && FindNestedStaticFieldPath(owner, lookupOffset, staticAccessSize, pointerSize) is { } staticPath)
                {
                    fieldPath = staticPath;
                }
                else
                {
                    fieldPath = staticOwner == null && genericOwner == null
                        ? FindNestedFieldPath(owner, lookupOffset, pointerSize)
                        : null;
                }

                if (fieldPath == null)
                {
                    TraceFfnovaFieldResolution(method,
                        $"NO FIELD PATH; owner={owner.FullName}; lookupOffset=0x{lookupOffset:X}; staticStorage={staticOwner != null}; genericOwner={genericOwner != null}");
                    continue;
                }
                if (traceFfnova)
                    TraceFfnovaFieldResolution(method,
                        $"RESOLVED path={string.Join(" -> ", fieldPath.Select(candidate => candidate.DeclaringType.FullName + "::" + candidate.Name + "@0x" + candidate.Offset.ToString("X")))}");

                // Make sure we have a full GIT for field access. Open generic fields are not valid
                // descriptors. Generic value-type layouts remain unresolved because their field
                // offsets cannot be reconstructed safely from metadata alone.
                if (genericOwner != null
                    && fieldPath[0] is not ConcreteGenericFieldAnalysisContext
                    && ReferenceEquals(fieldPath[0].DeclaringType, genericOwner.GenericType))
                    fieldPath[0] = new ConcreteGenericFieldAnalysisContext(fieldPath[0], genericOwner);

                FieldReference? resolved = null;
                for (var pathIndex = 0; pathIndex < fieldPath.Count; pathIndex++)
                {
                    var pathField = fieldPath[pathIndex];
                    var pathOffset = pathIndex == fieldPath.Count - 1 ? (int)memory.Addend : pathField.Offset;
                    resolved = new FieldReference(pathField, local, pathOffset, resolved);
                }

                instruction.SetOperand(i, resolved!);

                // Once the exact metadata field path, byte offset and access width
                // have been proven, its terminal field type is also authoritative
                // for a Move result. Propagate only through the existing monotonic
                // type-join helper: unknown locals are filled, compatible base
                // references can be refined, and unrelated proven numeric/pointer
                // categories remain untouched.
                if (instruction.OpCode == OpCode.Move
                    && instruction.Destination is LocalVariable fieldDestination
                    && LocalVariables.PropagateProducedType(fieldDestination, fieldPath[^1].FieldType))
                {
                    if (traceFfnova)
                        TraceFfnovaFieldResolution(method,
                            $"METADATA_FIELD_VALUE_TYPE local={fieldDestination.Name}; "
                            + $"field={fieldPath[^1].DeclaringType.FullName}::{fieldPath[^1].Name}; "
                            + $"type={fieldPath[^1].FieldType.FullName}");
                }

                // Retain the original iterator-specific trace for the two fields
                // that feed the ResourceID[] element-address chain.
                if (method.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext"
                    && instruction.OpCode == OpCode.Move
                    && instruction.Destination is LocalVariable iteratorFieldDestination
                    && fieldPath.Count == 1
                    && (fieldPath[0].Name is "<sceneList>__0" or "<i>__1")
                    && (fieldPath[0].Name == "<sceneList>__0"
                        ? fieldPath[0].FieldType is SzArrayTypeAnalysisContext
                            { ElementType.FullName: "GCommon.ResourceID" }
                        : fieldPath[0].FieldType.FullName == "System.Int32"))
                {
                    if (traceFfnova)
                        TraceFfnovaFieldResolution(method,
                            $"ARMV7_ITERATOR_FIELD_TYPE local={iteratorFieldDestination.Name}; "
                            + $"field={fieldPath[0].Name}; type={fieldPath[0].FieldType.FullName}");
                }

                changed = true;
            }
        }

        return changed;
    }

    // ARM64 can select between two field offsets with CSEL and then load through [this + offset].
    // Keep that as a normal managed field selection: resolving only constant offsets leaves an
    // unrepresentable managed-pointer read in the C# output and loses the selected value.
    private static bool ResolvePhiIndexedFieldLoads(MethodAnalysisContext method, List<Instruction> instructions)
    {
        if (method.AppContext.InstructionSet is not NewArmV8InstructionSet)
            return false;

        var phiDefinitions = new Dictionary<LocalVariable, (Instruction Phi, Block Block)>();
        foreach (var block in method.ControlFlowGraph!.Blocks)
            foreach (var instruction in block.Instructions)
                if (instruction is { OpCode: OpCode.Phi, Operands: [LocalVariable destination, ..] })
                    phiDefinitions[destination] = (instruction, block);

        if (phiDefinitions.Count == 0)
            return false;

        var usedNumbers = new HashSet<int>(method.Locals.Select(local => local.Register.Number));
        var nextNumber = 0;
        bool changed = false;

        foreach (var load in instructions.ToArray())
        {
            if (load is not { OpCode: OpCode.Move, MemoryAccessSize: { } accessSize,
                    Operands: [LocalVariable destination, MemoryOperand { Base: LocalVariable receiver,
                        Index: LocalVariable index, Scale: > 0 } memory] }
                || receiver.Type is not { IsValueType: false } owner
                || owner is GenericInstanceTypeAnalysisContext || owner.GenericParameters.Count != 0
                || !phiDefinitions.TryGetValue(index, out var selection)
                || !ReferenceEquals(selection.Block, method.ControlFlowGraph.Blocks.FirstOrDefault(block => block.Instructions.Contains(load)))
                || selection.Phi.Operands.Count != selection.Block.Predecessors.Count + 1)
                continue;

            var selectedFields = new List<FieldAnalysisContext>(selection.Block.Predecessors.Count);
            var compatibleType = (TypeAnalysisContext?)null;
            var safe = true;
            for (var input = 1; input < selection.Phi.Operands.Count; input++)
            {
                if (selection.Phi.Operands[input] is not Immediate { Value: >= 0 and <= int.MaxValue } fieldIndex)
                {
                    safe = false;
                    break;
                }

                long offset;
                try
                {
                    offset = checked(memory.Addend + checked(fieldIndex.Value * memory.Scale));
                }
                catch (OverflowException)
                {
                    safe = false;
                    break;
                }

                if (offset is < 0 or > int.MaxValue
                    || FindUniqueInstanceFieldAtOffset(owner, (int)offset) is not { } field
                    || compatibleType != null && !IsSameType(compatibleType, field.FieldType))
                {
                    safe = false;
                    break;
                }

                var pointerSize = method.AppContext.Binary.PointerSizeBytes;
                var fieldSize = field.FieldType.IsValueType
                    ? TypeSizes.UnboxedSize(field.FieldType, pointerSize)
                    : pointerSize;
                if (fieldSize != accessSize)
                {
                    safe = false;
                    break;
                }

                compatibleType ??= field.FieldType;
                selectedFields.Add(field);
            }

            var destinationTypeMatches = compatibleType != null
                && (destination.Type == null || IsSameType(destination.Type, compatibleType));

            if (!safe || compatibleType == null || selectedFields.Count != selection.Block.Predecessors.Count
                || !destinationTypeMatches)
                continue;

            while (!usedNumbers.Add(nextNumber))
                nextNumber++;
            var selectedValue = new LocalVariable($"phiField{nextNumber}",
                new Register(nextNumber, $"phiField{nextNumber}"), compatibleType);
            method.Locals.Add(selectedValue);

            var fieldReads = selectedFields
                .Select(field => (IOperand)new FieldReference(field, receiver, field.Offset))
                .ToList();
            var valuePhi = new Instruction(-1, OpCode.Phi, [selectedValue, .. fieldReads]);
            var insertAt = selection.Block.Instructions.FindIndex(instruction => instruction.OpCode != OpCode.Phi);
            selection.Block.Instructions.Insert(insertAt < 0 ? selection.Block.Instructions.Count : insertAt, valuePhi);

            load.SetOperands(destination, selectedValue);
            load.MemoryAccessSize = null;
            load.OperandWidth = null;
            changed = true;
        }

        return changed;
    }

    // Free Fire 1.62.2 GetDropListConfigList keeps the address of one of two
    // List<T> instance fields (this + 0x20 / this + 0x24), merges those addresses
    // through a native register phi, and finally loads the selected field value.
    // Do not model every 32-bit Add as a pointer: accept only this exact method,
    // a proven RoomCreateRuleDataManager receiver, and offsets backed by unique
    // instance-field metadata. Emit a value phi of FieldReference operands instead.
    internal static bool ResolveArmV7PhiFieldAddressLoads(
        MethodAnalysisContext method, List<Instruction> instructions)
    {
        if (method.FullName != "COW.RoomCreateRuleDataManager::GetDropListConfigList"
            || method.DeclaringType == null
            || method.ControlFlowGraph == null)
            return false;

        var phiDefinitions = new Dictionary<LocalVariable, (Instruction Phi, Block Block)>();
        var instructionBlocks = new Dictionary<Instruction, Block>();
        foreach (var block in method.ControlFlowGraph.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                instructionBlocks[instruction] = block;
                if (instruction is { OpCode: OpCode.Phi, Operands: [LocalVariable destination, ..] })
                    phiDefinitions[destination] = (instruction, block);
            }
        }

        if (phiDefinitions.Count == 0)
            return false;

        var definitions = new Dictionary<LocalVariable, Instruction>();
        var multiplyDefined = new HashSet<LocalVariable>();
        foreach (var instruction in instructions)
        {
            if (instruction.Destination is not LocalVariable destination)
                continue;
            if (!definitions.TryAdd(destination, instruction))
                multiplyDefined.Add(destination);
        }
        foreach (var destination in multiplyDefined)
            definitions.Remove(destination);

        var usedNumbers = new HashSet<int>(method.Locals.Select(local => local.Register.Number));
        var nextNumber = 0;
        var changed = false;

        foreach (var load in instructions.ToArray())
        {
            if (load is not
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: { } accessSize,
                    Operands: [LocalVariable destination,
                        MemoryOperand { Base: LocalVariable address, Index: null, Scale: 0, Addend: 0 }]
                }
                || !phiDefinitions.TryGetValue(address, out var selection)
                || !instructionBlocks.TryGetValue(load, out var loadBlock)
                || !ReferenceEquals(selection.Block, loadBlock)
                || selection.Phi.Operands.Count != selection.Block.Predecessors.Count + 1)
                continue;

            LocalVariable? commonBase = null;
            TypeAnalysisContext? commonFieldType = null;
            var selectedFields = new List<FieldAnalysisContext>(selection.Block.Predecessors.Count);
            var safe = true;

            for (var input = 1; input < selection.Phi.Operands.Count; input++)
            {
                if (selection.Phi.Operands[input] is not LocalVariable incoming
                    || !TryResolveArmV7FieldAddress(incoming, definitions, method.ControlFlowGraph!,
                        method.DeclaringType, new HashSet<LocalVariable>(), out var baseLocal, out var field))
                {
                    safe = false;
                    break;
                }

                if (commonBase != null && !ReferenceEquals(commonBase, baseLocal)
                    || commonFieldType != null && !IsSameType(commonFieldType, field.FieldType))
                {
                    safe = false;
                    break;
                }

                commonBase ??= baseLocal;
                commonFieldType ??= field.FieldType;
                selectedFields.Add(field);
            }

            var pointerSize = method.AppContext.Binary.PointerSizeBytes;
            var fieldSizeMatches = commonFieldType != null
                && (commonFieldType.IsValueType
                    ? TypeSizes.UnboxedSize(commonFieldType, pointerSize) == accessSize
                    : pointerSize == accessSize);
            var destinationTypeMatches = commonFieldType != null
                && (destination.Type == null || IsSameType(destination.Type, commonFieldType));

            if (!safe || commonBase == null || commonFieldType == null
                || selectedFields.Count != selection.Block.Predecessors.Count
                || !fieldSizeMatches || !destinationTypeMatches)
                continue;

            while (!usedNumbers.Add(nextNumber))
                nextNumber++;
            var selectedValue = new LocalVariable($"phiField{nextNumber}",
                new Register(nextNumber, $"phiField{nextNumber}"), commonFieldType);
            method.Locals.Add(selectedValue);

            var fieldReads = selectedFields
                .Select(field => (IOperand)new FieldReference(field, commonBase, field.Offset))
                .ToList();
            var valuePhi = new Instruction(-1, OpCode.Phi, [selectedValue, .. fieldReads]);
            var insertAt = selection.Block.Instructions.FindIndex(instruction => instruction.OpCode != OpCode.Phi);
            selection.Block.Instructions.Insert(
                insertAt < 0 ? selection.Block.Instructions.Count : insertAt, valuePhi);

            load.SetOperands(destination, selectedValue);
            load.MemoryAccessSize = null;
            load.OperandWidth = null;
            changed = true;
        }

        return changed;
    }

    private static bool TryResolveArmV7FieldAddress(
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        ISILControlFlowGraph controlFlowGraph,
        TypeAnalysisContext declaringType,
        HashSet<LocalVariable> visiting,
        out LocalVariable baseLocal,
        out FieldAnalysisContext field)
    {
        baseLocal = null!;
        field = null!;

        if (!visiting.Add(local))
            return false;

        try
        {
            // A bare object reference is a receiver, not an address of one of its
            // fields. Field addresses must be proven through an explicit 32-bit Add.
            if (local.Type != null && IlGenerator.IsManagedReference(local.Type))
                return false;

            if (!definitions.TryGetValue(local, out var definition))
                return false;

            if (definition is { OpCode: OpCode.Add, OperandWidth: 32,
                    Operands: [_, LocalVariable source, Immediate offset] }
                && offset.Value is >= 0 and <= int.MaxValue
                && TryResolveArmV7Receiver(source, definitions, declaringType,
                    new HashSet<LocalVariable>(), out var receiver)
                && FindUniqueInstanceFieldAtOffset(declaringType, (int)offset.Value) is { } resolvedField
                && ReferenceEquals(resolvedField.DeclaringType, declaringType)
                && resolvedField.Name is "m_DropListConfigList" or "m_DropListConfigListCS")
            {
                baseLocal = receiver;
                field = resolvedField;
                return true;
            }

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable sourceLocal] })
                return TryResolveArmV7FieldAddress(sourceLocal, definitions, controlFlowGraph, declaringType,
                    visiting, out baseLocal, out field);

            if (definition.OpCode == OpCode.Phi)
            {
                var block = controlFlowGraph.Blocks.FirstOrDefault(candidate =>
                    candidate.Instructions.Contains(definition));
                if (block == null || definition.Operands.Count != block.Predecessors.Count + 1)
                    return false;

                LocalVariable? mergedBase = null;
                FieldAnalysisContext? mergedField = null;
                for (var input = 1; input < definition.Operands.Count; input++)
                {
                    if (definition.Operands[input] is not LocalVariable incoming
                        || !TryResolveArmV7FieldAddress(incoming, definitions, controlFlowGraph, declaringType,
                            visiting, out var incomingBase, out var incomingField)
                        || mergedBase != null && !ReferenceEquals(mergedBase, incomingBase)
                        || mergedField != null && !ReferenceEquals(mergedField, incomingField))
                        return false;

                    mergedBase ??= incomingBase;
                    mergedField ??= incomingField;
                }

                if (mergedBase == null || mergedField == null)
                    return false;

                baseLocal = mergedBase;
                field = mergedField;
                return true;
            }

            return false;
        }
        finally
        {
            visiting.Remove(local);
        }
    }

    private static bool TryResolveArmV7Receiver(
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        TypeAnalysisContext declaringType,
        HashSet<LocalVariable> visiting,
        out LocalVariable receiver)
    {
        receiver = null!;
        if (!visiting.Add(local))
            return false;

        try
        {
            if (local.IsThis && ReferenceEquals(local.Type, declaringType)
                && IlGenerator.IsManagedReference(local.Type))
            {
                receiver = local;
                return true;
            }

            if (!definitions.TryGetValue(local, out var definition))
                return false;

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                return TryResolveArmV7Receiver(source, definitions, declaringType, visiting, out receiver);

            // This targeted rewrite deliberately does not follow arithmetic or phis for
            // the object base. Only a direct copy of the current manager instance qualifies.
            return false;
        }
        finally
        {
            visiting.Remove(local);
        }
    }

    internal static long GetArmV7ByRefFieldStorageSize(TypeAnalysisContext type, int pointerSize)
    {
        // A reference-typed field stores one object reference, not the size of the
        // referenced object's instance layout. In particular, System.String has a
        // larger object header/body size than its 4-byte ARMv7 field slot.
        return type.IsValueType ? TypeSizes.UnboxedSize(type, pointerSize) : pointerSize;
    }

    internal static bool IsCompatibleArmV7ByRefAddressCarrier(
        TypeAnalysisContext? addressType,
        TypeAnalysisContext parameterElementType)
    {
        // Keep the pre-existing exact ByRef<T> proof. A raw 32-bit integer or an
        // untyped register is not enough to rewrite an iterator's storage into a managed
        // ref/out field address: that speculative rewrite previously erased the inferred
        // UnityEngine.Object& / Boolean& types from LoadPreloadResource.MoveNext.
        return addressType is ByRefTypeAnalysisContext { ElementType: { } localElementType }
            && IsSameType(parameterElementType, localElementType);
    }

    private static FieldAnalysisContext? FindUniqueInstanceFieldAtOffset(TypeAnalysisContext owner, int offset)
    {
        FieldAnalysisContext? match = null;
        for (var type = owner; type != null; type = type.BaseType)
        {
            foreach (var field in type.Fields)
            {
                if (field.IsStatic || (field.Attributes & FieldAttributes.Literal) != 0
                    || field.Offset != offset)
                    continue;

                if (match != null)
                    return null;
                match = field;
            }
        }
        return match;
    }

    internal static bool TryResolveArmV7ThisRelativeField(
        TypeAnalysisContext declaringType,
        long baseOffset,
        long memoryAddend,
        int accessSize,
        int pointerSize,
        out FieldAnalysisContext field,
        out long fieldOffset)
    {
        field = null!;
        fieldOffset = 0;

        if (declaringType.IsValueType
            || declaringType is GenericInstanceTypeAnalysisContext
            || declaringType.GenericParameters.Count != 0
            || accessSize <= 0
            || pointerSize != 4)
            return false;

        long effectiveOffset;
        try
        {
            effectiveOffset = checked(baseOffset + memoryAddend);
        }
        catch (OverflowException)
        {
            return false;
        }

        if (effectiveOffset is < 0 or > int.MaxValue
            || FindUniqueInstanceFieldAtOffset(declaringType, (int)effectiveOffset) is not { } candidate)
            return false;

        long expectedSize;
        try
        {
            expectedSize = GetArmV7ByRefFieldStorageSize(candidate.FieldType, pointerSize);
        }
        catch
        {
            return false;
        }

        if (expectedSize != accessSize)
            return false;

        field = candidate;
        fieldOffset = effectiveOffset;
        return true;
    }

    internal static bool TryResolveArmV7ThisRelativeFieldAtUse(
        MethodAnalysisContext method,
        Instruction useInstruction,
        LocalVariable addressBase,
        MemoryOperand memory,
        out LocalVariable receiver,
        out FieldAnalysisContext field,
        out long fieldOffset)
    {
        receiver = null!;
        field = null!;
        fieldOffset = 0;

        if (method.ControlFlowGraph == null
            || memory.Index != null
            || memory.Scale != 0
            || useInstruction.MemoryAccessSize is not { } accessSize)
            return false;

        var definitions = BuildFieldAddressDefinitionMap(method.ControlFlowGraph.Instructions);
        LocalVariable? resolvedReceiver = null;
        TypeAnalysisContext? receiverType = null;
        long baseOffset = 0;
        var addressResolved = false;
        var locations = BuildInstructionLocationMap(method.ControlFlowGraph);

        // A memory operand may already be based on a typed managed object reference
        // that is not the current method receiver (for example, this.mScroll).
        // Accept it only when the local is proven to hold a managed reference value
        // on every reaching path; its exact field offset and access width are checked
        // below against the receiver's own metadata hierarchy.
        if (locations.TryGetValue(useInstruction, out var directLocation)
            && TryResolveArmV7ManagedReferenceRootAtUse(
                addressBase, directLocation.Block, directLocation.Index, out var directType)
            && TryResolveArmV7ThisRelativeField(
                directType, 0, memory.Addend, accessSize, 4, out field, out fieldOffset))
        {
            receiver = addressBase;
            return true;
        }

        if (method.DeclaringType is { IsValueType: false } declaringType
            && locations.TryGetValue(useInstruction, out var location)
            && TryResolveArmV7ThisAddressAtUse(
                addressBase,
                location.Block,
                location.Index,
                locations,
                definitions,
                declaringType,
                new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                0,
                out var cfgReceiver,
                out var cfgOffset))
        {
            resolvedReceiver = cfgReceiver;
            receiverType = cfgReceiver.Type;
            baseOffset = cfgOffset;
            addressResolved = true;
        }

        // For a unique SSA definition chain, use the CFG-independent proof as a
        // second path. It rejects cycles/ambiguous PHIs and accepts only one
        // convergent managed-reference address; it never picks an arbitrary branch.
        if (!addressResolved
            && method.DeclaringType is { IsValueType: false } uniqueDeclaringType
            && TryResolveArmV7ThisAddressFromUniqueDefinitions(
                addressBase, definitions, uniqueDeclaringType, out var uniqueReceiver, out var uniqueOffset))
        {
            resolvedReceiver = uniqueReceiver;
            receiverType = uniqueReceiver.Type;
            baseOffset = uniqueOffset;
            addressResolved = true;
        }

        if (!addressResolved
            || resolvedReceiver == null
            || receiverType == null
            || !TryResolveArmV7ThisRelativeField(
                receiverType, baseOffset, memory.Addend, accessSize, 4,
                out field, out fieldOffset))
            return false;

        receiver = resolvedReceiver;
        return true;
    }

    private static bool TryResolveArmV7ManagedReferenceRootAtUse(
        LocalVariable candidate,
        Block useBlock,
        int beforeIndex,
        out TypeAnalysisContext receiverType)
    {
        receiverType = null!;
        if (candidate.Type is not { } type
            || type.IsValueType
            || !IlGenerator.IsManagedReference(type)
            || !TryFindReachingDefinitions(candidate, useBlock, beforeIndex, out var reachingDefinitions)
            || reachingDefinitions.Length == 0
            || reachingDefinitions.Any(definition => !IsArmV7ManagedReferenceRootDefinition(definition)))
            return false;

        receiverType = type;
        return true;
    }

    private static bool IsArmV7ManagedReferenceRootDefinition(Instruction definition)
    {
        if (definition is { OpCode: OpCode.Move, Operands: [_, MemoryOperand] or [_, FieldReference] })
            return true;

        if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
            return !source.IsThis
                && source.Type is { } sourceType
                && !sourceType.IsValueType
                && IlGenerator.IsManagedReference(sourceType);

        if (definition.OpCode == OpCode.Phi)
            return definition.Operands.Count > 1
                && definition.Operands.Skip(1).All(operand =>
                    operand is LocalVariable source
                    && !source.IsThis
                    && source.Type is { } sourceType
                    && !sourceType.IsValueType
                    && IlGenerator.IsManagedReference(sourceType));

        return definition.OpCode is OpCode.Call or OpCode.Newobj or OpCode.NewArr or OpCode.IsInstance
            && definition.Destination is LocalVariable;
    }


    private static Dictionary<LocalVariable, (LocalVariable Base, long Offset)> FindFieldAddresses(List<Instruction> instructions)
    {
        var addresses = new Dictionary<LocalVariable, (LocalVariable, long)>();
        var definitions = new Dictionary<LocalVariable, Instruction>();
        var seen = new HashSet<LocalVariable>();
        foreach (var instruction in instructions)
        {
            if (instruction.Destination is not LocalVariable destination)
                continue;
            if (!seen.Add(destination))
                definitions.Remove(destination);
            else
                definitions[destination] = instruction;
        }

        var visited = new HashSet<LocalVariable>();
        var unresolved = new HashSet<LocalVariable>();
        foreach (var local in definitions.Keys)
            if (definitions[local].OpCode is OpCode.Add or OpCode.Phi)
                Resolve(local);
        return addresses;

        (LocalVariable Base, long Offset)? Resolve(LocalVariable local)
        {
            if (addresses.TryGetValue(local, out var known))
                return known;
            if (unresolved.Contains(local) || visited.Count >= 16 || !visited.Add(local))
                return null;

            (LocalVariable Base, long Offset)? address = null;
            if (definitions.TryGetValue(local, out var definition) && definition.OperandWidth != 32)
            {
                if (definition is { OpCode: OpCode.Add, Operands: [_, LocalVariable baseLocal, Immediate offset] }
                    && offset.Value >= 0 && Resolve(baseLocal) is { } parent
                    && parent.Offset <= int.MaxValue - offset.Value)
                    address = (parent.Base, parent.Offset + offset.Value);
                else if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                    address = Resolve(source);
                else if (definition.OpCode == OpCode.Phi)
                {
                    for (var i = 1; i < definition.Operands.Count; i++)
                    {
                        if (definition.Operands[i] is not LocalVariable incoming || Resolve(incoming) is not { } resolved
                            || address != null && address != resolved)
                        {
                            address = null;
                            break;
                        }
                        address = resolved;
                    }
                }
            }

            if (address == null && local.Type is { } type && IlGenerator.IsManagedReference(type))
                address = (local, 0);

            visited.Remove(local);
            if (address is { } found)
                addresses.Add(local, found);
            else
                unresolved.Add(local);
            return address;
        }
    }

    /// <summary>
    /// Finds a field inside an inline value-type field, returning the complete path from the
    /// original reference type to the innermost field. BackingData.FieldOffset is already
    /// relative to the unboxed data for value-type instance fields.
    /// </summary>
    private static List<FieldAnalysisContext>? FindNestedFieldPath(TypeAnalysisContext owner, long targetOffset, int pointerSize)
    {
        List<FieldAnalysisContext>? match = null;

        for (var candidateOwner = owner; candidateOwner != null; candidateOwner = candidateOwner.BaseType)
        {
            foreach (var field in candidateOwner.Fields)
            {
                if (field.IsStatic || (field.Attributes & FieldAttributes.Literal) != 0
                    || field.BackingData?.FieldOffset is not { } fieldOffset
                    || !field.FieldType.IsValueType
                    || targetOffset <= fieldOffset)
                    continue;

                var nestedOffset = targetOffset - fieldOffset;
                if (FindInlineValueFieldPath(field.FieldType, nestedOffset, pointerSize,
                        new HashSet<TypeAnalysisContext>()) is not { } nestedPath)
                    continue;

                nestedPath.Insert(0, field);

                // An explicit-layout union may overlap inline structs too. Keep the access
                // unresolved when more than one source-level path fits the same byte offset.
                if (match != null)
                    return null;

                match = nestedPath;
            }
        }

        return match;
    }

    private static List<FieldAnalysisContext>? FindNestedStaticFieldPath(TypeAnalysisContext owner,
        long targetOffset, int accessSize, int pointerSize)
    {
        List<FieldAnalysisContext>? match = null;
        foreach (var candidateOwner in EnumerateTypeHierarchy(owner))
        foreach (var field in candidateOwner.Fields)
        {
            if (!field.IsStatic || (field.Attributes & FieldAttributes.Literal) != 0
                || field.BackingData?.FieldOffset is not { } fieldOffset
                || !field.FieldType.IsValueType || targetOffset < fieldOffset)
                continue;

            var nestedOffset = targetOffset - fieldOffset;
            if (FindInlineValueFieldPath(field.FieldType, nestedOffset, pointerSize,
                    new HashSet<TypeAnalysisContext>()) is not { } nestedPath
                || TypeSizes.UnboxedSize(nestedPath[^1].FieldType, pointerSize) != accessSize)
                continue;

            nestedPath.Insert(0, field);
            if (match != null)
                return null;
            match = nestedPath;
        }

        return match;
    }

    private static IEnumerable<TypeAnalysisContext> EnumerateTypeHierarchy(TypeAnalysisContext owner)
    {
        for (var current = owner; current != null; current = current.BaseType)
            yield return current;
    }

    private static List<FieldAnalysisContext>? FindInlineValueFieldPath(TypeAnalysisContext valueType, long targetOffset,
        int pointerSize, HashSet<TypeAnalysisContext> visited)
    {
        var valueSize = TypeSizes.UnboxedSize(valueType, pointerSize);
        if (!visited.Add(valueType) || valueSize <= 0 || targetOffset < 0 || targetOffset >= valueSize)
            return null;

        List<FieldAnalysisContext>? match = null;

        for (var candidateOwner = valueType; candidateOwner != null; candidateOwner = candidateOwner.BaseType)
        {
            foreach (var field in candidateOwner.Fields)
            {
                if (field.IsStatic || (field.Attributes & FieldAttributes.Literal) != 0
                    || field.BackingData?.FieldOffset is not { } fieldOffset)
                    continue;

                if (fieldOffset < 0 || targetOffset < fieldOffset)
                    continue;

                List<FieldAnalysisContext>? candidatePath;
                if (targetOffset == fieldOffset)
                {
                    candidatePath = [field];
                }
                else if (field.FieldType.IsValueType
                         && FindInlineValueFieldPath(field.FieldType, targetOffset - fieldOffset, pointerSize,
                             new HashSet<TypeAnalysisContext>(visited)) is { } nestedPath)
                {
                    nestedPath.Insert(0, field);
                    candidatePath = nestedPath;
                }
                else
                {
                    continue;
                }

                // Explicit-layout unions can have multiple fields at the same offset. Leave those
                // ambiguous rather than choosing a misleading source-level field.
                if (match != null)
                    return null;

                match = candidatePath;
            }
        }

        return match;
    }

    private static void ResolveCalls(MethodAnalysisContext method)
    {
        var cfg = method.ControlFlowGraph!;
        List<Instruction>? instructions = null;
        var throwTopologyChanged = false;
        var rewrittenGenericClassInitCalls = new List<Instruction>();

        foreach (var block in cfg.Blocks)
        {
            if (block.BlockType != BlockType.Call && block.BlockType != BlockType.TailCall)
                continue;

            var callInstruction = block.Instructions[^1];
            if (callInstruction.Operands[0] is not Immediate dest)
                continue;

            var target = dest.UnsignedValue;

            var keyFunctionAddresses = method.AppContext.GetOrCreateKeyFunctionAddresses();

            if (method.FullName == "COW.RoomCreateRuleDataManager::GetCSShopWeaponList" && target == 0x78F71C)
            {
                try
                {
                    var thrownType = ThrowHelperRecovery.GetThrownException(method.AppContext, target);
                    var isExceptionRaiser = ThrowHelperRecovery.IsExceptionRaiser(method.AppContext, target);
                    var inspected = method.AppContext.InstructionSet.InspectPotentialThrowHelper(method.AppContext, target);
                    Console.Error.WriteLine(
                        $"[FFNOVA_THROW_HELPER_PROBE] method={method.FullName}; target=0x{target:X8}; "
                        + $"exception={thrownType?.FullName ?? "<none>"}; isExceptionRaiser={isExceptionRaiser}; "
                        + $"vmExceptionRaise=0x{keyFunctionAddresses.il2cpp_vm_exception_raise:X8}; "
                        + $"dataRefs={string.Join(",", inspected.DataReferences.Select(address => $"0x{address:X8}"))}; "
                        + $"calls={string.Join(",", inspected.CallTargets.Select(address => $"0x{address:X8}"))}; "
                        + $"operands={string.Join(" | ", callInstruction.Operands)}");
                }
                catch (System.Exception ex)
                {
                    Console.Error.WriteLine($"[FFNOVA_THROW_HELPER_PROBE] target=0x{target:X8}; probe-error={ex.GetType().Name}: {ex.Message}");
                }
            }

            if (keyFunctionAddresses.IsKeyFunctionAddress(target))
            {
                // Exported ARMv7 class-init thunks have the same managed semantics as the
                // fingerprinted local helper, but are recognized through the exact key-function
                // table rather than the FF 1.62.2 private helper fingerprint.
                if (keyFunctionAddresses is ArmV7KeyFunctionAddresses mappedArmV7
                    && mappedArmV7.IsClassInitThunk(target))
                {
                    if (!TryRewriteArmV7ClassInitCall(callInstruction, method))
                        method.AddWarning(
                            $"ARMV7_CLASS_INIT_MANAGED_REWRITE_UNAVAILABLE Method={method.FullName} "
                            + $"Target=0x{target:X8}; Call={callInstruction}");
                    else if (target == 0x0075B2C8)
                        rewrittenGenericClassInitCalls.Add(callInstruction);
                    continue;
                }

                HandleKeyFunction(method.AppContext, callInstruction, target, keyFunctionAddresses);

                if (target == keyFunctionAddresses.il2cpp_codegen_initialize_runtime_metadata_inline
                    && callInstruction is { OpCode: OpCode.Call, Operands: [_, var initResult, var handle, ..] })
                {
                    callInstruction.OpCode = OpCode.Move;
                    callInstruction.SetOperands(initResult, handle);
                }

                continue;
            }

            //Non-key function call. Try to find a single match
            if (!method.AppContext.MethodsByAddress.TryGetValue(target, out var targetMethods))
            {
                if (keyFunctionAddresses is ArmV7KeyFunctionAddresses armV7 && armV7.IsClassInitThunk(target))
                {
                    if (!TryRewriteArmV7ClassInitCall(callInstruction, method))
                        method.AddWarning(
                            $"ARMV7_CLASS_INIT_MANAGED_REWRITE_UNAVAILABLE Method={method.FullName} "
                            + $"Target=0x{target:X8}; Call={callInstruction}");
                    else if (target == 0x0075B2C8)
                        rewrittenGenericClassInitCalls.Add(callInstruction);
                    continue;
                }

                // Free Fire 1.62.2 uses one opaque ARMv7 helper for the exact
                // value-type-to-object boxing pattern. Rewrite only this helper
                // when its original 148-byte function fingerprint and the
                // callsite's Type/byref/destination contract all match.
                if (ArmV7BoxHelperRecovery.TryRewrite(method, callInstruction))
                    continue;

                // Some IL2CPP ARMv7 builds lower a null instance receiver check to a
                // native helper with a zero first argument. Resolve it only when the
                // incoming CFG edge proves that the checked managed reference is zero.
                // This is deliberately call-site/CFG based; no native address or method
                // name is hard-coded.
                if (TryResolveProvenNullReceiverThrow(method, block, callInstruction, out var nullReferenceException))
                {
                    callInstruction.OpCode = OpCode.Throw;
                    callInstruction.SetOperands(nullReferenceException);
                    cfg.MarkThrowAsTerminator(callInstruction);
                    throwTopologyChanged = true;
                    continue;
                }

                // These exact Free Fire 1.62.2 cast-failure bodies call the native
                // raiser and then release the temporary message buffer. Rewriting the
                // raiser to a terminal Throw here hides the cleanup from the later
                // four-helper matcher. Defer only the two fingerprinted method bodies.
                if (ThrowHelperRecovery.ShouldDeferFreeFire1622CastRaiser(
                        method.AppContext.MetadataVersion,
                        method.AppContext.InstructionSet is ArmV7InstructionSet,
                        method.UnderlyingPointer,
                        target))
                    continue;

                // Not a managed method at all. Exception-name strings are only a hint: native helpers
                // can reference exception types without throwing them, so require either a proven
                // exception-raiser call graph or a returned exception object that is actually thrown.
                if (ThrowHelperRecovery.GetThrownException(method.AppContext, target) is { } thrown)
                {
                    // IL2CPP emits the null and bounds stubs next to one another. An apparent
                    // use of X0 by the next stub is a fallthrough artefact if the first itself
                    // reaches the exception raiser.
                    if (thrown.FullName is "System.NullReferenceException" or "System.IndexOutOfRangeException"
                        && ThrowHelperRecovery.IsExceptionRaiser(method.AppContext, target))
                    {
                        callInstruction.OpCode = OpCode.Throw;
                        callInstruction.SetOperands(thrown);
                        cfg.MarkThrowAsTerminator(callInstruction);
                        throwTopologyChanged = true;
                        continue;
                    }

                    var produced = callInstruction.Destination as LocalVariable;
                    var hasUsedResult = produced != null
                        && (instructions ??= cfg.Instructions).Any(i => i.Sources.Any(s => ReferenceEquals(s, produced)));

                    if (hasUsedResult
                        && IsUsedAsThrownException(method.AppContext, produced!, instructions!, []))
                    {
                        callInstruction.OpCode = OpCode.Newobj;
                        callInstruction.SetOperands(produced!, thrown);
                        continue;
                    }

                    if (!hasUsedResult && ThrowHelperRecovery.IsExceptionRaiser(method.AppContext, target))
                    {
                        callInstruction.OpCode = OpCode.Throw;
                        callInstruction.SetOperands(thrown);
                        cfg.MarkThrowAsTerminator(callInstruction);
                        throwTopologyChanged = true;
                        continue;
                    }
                }

                // Otherwise it may be one of the raisers, which throw the exception they are given
                var raisedIndex = callInstruction.OpCode == OpCode.CallVoid ? 1 : 2;

                if (callInstruction.Operands.Count > raisedIndex && ThrowHelperRecovery.IsExceptionRaiser(method.AppContext, target))
                {
                    var raised = callInstruction.Operands[raisedIndex];

                    callInstruction.OpCode = OpCode.Throw;
                    callInstruction.SetOperands(raised);
                    cfg.MarkThrowAsTerminator(callInstruction);
                    throwTopologyChanged = true;
                }

                continue;
            }

            // Duplicated/Shared method bodies are resolved later in ResolveCallsViaMethodInfo/ResolveAmbiguousCalls.
            if (targetMethods is not [{ } singleTargetMethod])
                continue;

            callInstruction.CaptureOriginalUnresolvedCall();
            callInstruction.SetOperand(0, singleTargetMethod);
            singleTargetMethod.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(callInstruction, singleTargetMethod, method);
        }

        // The exact generic Class::Init thunk may be rewritten here, before
        // ResolveVerifiedArmV7ClassInitCalls can see its native address. Defer CFG
        // surgery until this block traversal is complete, then remove only the
        // fingerprint-backed initialized-state byte guard surrounding that call.
        foreach (var classInitCall in rewrittenGenericClassInitCalls)
        {
            var removedGuard = TryRemoveVerifiedArmV7InitializedFlagGuard(
                cfg, classInitCall, method);
            if (method.ShouldTraceFfnovaSemantic)
                Console.WriteLine(
                    $"[ARMV7_INITIALIZED_FLAG_GUARD] method={method.FullName}; "
                    + $"removed={removedGuard}; call={classInitCall}");
        }

        if (throwTopologyChanged)
            cfg.RemoveUnreachableBlocks();
        cfg.MergeCallBlocks();
    }

    internal static int ResolveArmV7IsInstanceHelpers(MethodAnalysisContext method)
    {
        if (method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit)
            return 0;

        var recovered = 0;
        foreach (var instruction in method.ControlFlowGraph!.Instructions)
        {
            if (ArmV7IsInstanceHelperRecovery.TryRewrite(method, instruction))
            {
                recovered++;
                if (method.ShouldTraceFfnovaSemantic)
                    Console.WriteLine(
                        $"[ARMV7_ISINSTANCE_HELPER_RECOVERED] method={method.FullNameWithSignature}; "
                        + $"instruction={instruction.Index}; target=il2cpp_vm_object_is_inst");
            }
        }

        return recovered;
    }

    internal static bool ResolveVerifiedArmV7ClassInitCalls(MethodAnalysisContext method)
    {
        if (!method.AppContext.Binary.is32Bit || method.AppContext.MetadataVersion != 24.1f
            || method.ControlFlowGraph == null)
            return false;

        var changed = false;
        var rewrittenGenericClassInitCalls = new List<Instruction>();
        foreach (var instruction in method.ControlFlowGraph.Instructions.ToArray())
        {
            // ResolveCalls may already have converted the exact fingerprinted
            // 0x75B2C8 generic-class helper into this managed external reference.
            // It no longer carries an Immediate ARM target, so collect it here too;
            // otherwise the verified +0xBE has_cctor guard remains even though
            // its only slow-path call has already been safely lowered.
            if (instruction is
                {
                    OpCode: OpCode.CallVoid,
                    Operands:
                    [
                        RuntimeHelpersRunClassConstructorReference,
                        TypeAnalysisContext
                    ]
                })
            {
                rewrittenGenericClassInitCalls.Add(instruction);
                continue;
            }
            if (instruction.OpCode is not (OpCode.Call or OpCode.CallVoid)
                || instruction.Operands.Count == 0
                || instruction.Operands[0] is not Immediate target
                || !MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperTarget(
                    method.AppContext, target.UnsignedValue))
                continue;

            // The generic-class wrapper returns a native success flag. It is
            // equivalent to RunClassConstructor only when that flag is dead;
            // never discard a live native return value.
            if (target.UnsignedValue == 0x0075B2C8
                && instruction.OpCode == OpCode.Call
                && instruction.Operands.Count > 1
                && instruction.Operands[1] is LocalVariable classInitResult
                && method.ControlFlowGraph!.Instructions.Any(candidate => candidate != instruction
                    && DeadCodeEliminator.UsedLocals(candidate)
                        .Any(used => ReferenceEquals(used, classInitResult))))
            {
                method.AddWarning(
                    $"ARMV7_GENERIC_CLASS_INIT_RESULT_USED Method={method.FullName} "
                    + $"Target=0x{target.UnsignedValue:X8}; native success result is live.");
                continue;
            }

            if (TryRewriteArmV7ClassInitCall(instruction, method))
            {
                changed = true;
                if (target.UnsignedValue == 0x0075B2C8)
                    rewrittenGenericClassInitCalls.Add(instruction);
                continue;
            }

            if (TryElideArmV7ClassInitCallBeforeStaticField(
                    instruction, method.ControlFlowGraph.Instructions))
            {
                changed = true;
                if (method.ShouldTraceFfnovaSemantic)
                    Console.WriteLine(
                        $"[ARMV7_CLASS_INIT_ELIDED_BEFORE_STATIC_FIELD] method={method.FullName}; "
                        + $"target=0x{target.UnsignedValue:X8}; following static field initializes the exact represented type");
                continue;
            }

            var firstArgument = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
            var argumentType = instruction.Operands.Count > firstArgument
                ? (instruction.Operands[firstArgument] as LocalVariable)?.Type?.FullName ?? "<unresolved>"
                : "<missing>";
            method.AddWarning(
                $"ARMV7_CLASS_INIT_MANAGED_REWRITE_UNAVAILABLE Method={method.FullName} "
                + $"Target=0x{target.UnsignedValue:X8}; ArgumentType={argumentType}; "
                + $"Call={instruction}; expected RuntimeHelpers.RunClassConstructor(RuntimeTypeHandle)");
        }

        // Unity 2018 / Free Fire 1.62.2 may put an initialized-state byte
        // test immediately before the fingerprinted generic Class::Init helper.
        // The fast edge skips the helper; the slow edge contains only the helper
        // and rejoins the fast edge. Once the helper is lowered to the idempotent
        // CLR RunClassConstructor call, executing it on both edges preserves
        // class-init semantics and removes the unverified native class-field read.
        foreach (var call in rewrittenGenericClassInitCalls)
            if (TryRemoveVerifiedArmV7InitializedFlagGuard(method.ControlFlowGraph!, call, method))
                changed = true;

        return changed;
    }

    internal static bool TryRemoveVerifiedArmV7InitializedFlagGuard(
        ISILControlFlowGraph cfg,
        Instruction classInitCall,
        MethodAnalysisContext? method = null)
    {
        var trace = method != null
            && (method.FullName.Contains("GCommon.UIBaseController::CreateView", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.UIBaseScene::CreateUI", StringComparison.Ordinal)
                || method.FullName.Contains("COW.GameStartup::StartGame", StringComparison.Ordinal)
                || method.FullName.Contains("COW.GameStartup::StartLauncher", StringComparison.Ordinal)
                || method.FullName.Contains("COW.GameStartup::LaunchGame", StringComparison.Ordinal)
                || method.FullName.Contains("COW.COWGameEntry::Awake", StringComparison.Ordinal)
                || method.FullName.Contains("COW.COWGameEntry::RefreshConfigData", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::GetData", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::LoadScriptObject", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::LoadCSV", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::ReloadCachedConfigs", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::LoadCsvText", StringComparison.Ordinal)
                || method.FullName.Contains("GCommon.ConfigDataManager::ParseCSV", StringComparison.Ordinal));

        bool Reject(string reason)
        {
            if (trace)
                Console.WriteLine($"[ARMV7_HAS_CCTOR_GUARD_REJECT] method={method!.FullName}; reason={reason}; call={classInitCall}");
            return false;
        }

        if (classInitCall is not
            {
                OpCode: OpCode.CallVoid,
                Operands:
                [
                    RuntimeHelpersRunClassConstructorReference,
                    TypeAnalysisContext representedType
                ]
            })
            return Reject($"call-not-lowered-to-managed-runtime-helper; opcode={classInitCall.OpCode}; operands={string.Join(" | ", classInitCall.Operands)}");

        if (representedType is RuntimeClassTypeAnalysisContext runtimeClass && runtimeClass.IsVirtualDispatchOnly)
            return Reject("represented-type-is-virtual-dispatch-upper-bound");

        var slow = cfg.Blocks.FirstOrDefault(block => block.Instructions.Contains(classInitCall));
        if (slow == null)
            return Reject("slow-block-not-found");
        if (slow.Predecessors is not [var guard])
            return Reject($"slow-block-predecessors={slow.Predecessors.Count}");
        if (slow.Successors is not [var continuation])
            return Reject($"slow-block-successors={slow.Successors.Count}");
        if (guard.Successors.Count != 2
            || !guard.Successors.Contains(slow)
            || !guard.Successors.Contains(continuation))
            return Reject($"guard-successors={guard.Successors.Count}; slow={guard.Successors.Contains(slow)}; continuation={guard.Successors.Contains(continuation)}");
        if (guard.Instructions.LastOrDefault() is not
                {
                    OpCode: OpCode.ConditionalJump,
                    Operands: [Block branchTarget, LocalVariable predicate]
                })
            return Reject("guard-does-not-end-in-conditional-branch");
        if (!ReferenceEquals(branchTarget, continuation))
            return Reject($"branch-target-is-not-slow-continuation; target={branchTarget.ID}; continuation={continuation.ID}");

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in cfg.Instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        var predicateLocal = ResolveLocalCopy(predicate, definitions);
        if (!definitions.TryGetValue(predicateLocal, out var predicateDefinition))
            return Reject($"predicate-definition-not-found; predicate={predicate}; resolved={predicateLocal}");

        var inverted = false;
        if (predicateDefinition is
            {
                OpCode: OpCode.Not,
                Operands: [_, LocalVariable notSource]
            })
        {
            inverted = true;
            var notSourceLocal = ResolveLocalCopy(notSource, definitions);
            if (!definitions.TryGetValue(notSourceLocal, out predicateDefinition))
                return Reject($"inverted-predicate-source-not-found; source={notSource}");
        }

        if (predicateDefinition is not
                {
                    OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                    Operands: [_, LocalVariable masked, Immediate { Value: 0 }]
                } comparison)
            return Reject($"predicate-is-not-equality-against-zero; definition={predicateDefinition}");

        var takenMeansBitSet = comparison.OpCode == OpCode.CheckNotEqual;
        if (inverted)
            takenMeansBitSet = !takenMeansBitSet;
        if (!takenMeansBitSet)
            return Reject($"branch-taken-does-not-mean-has-cctor-bit-set; comparison={comparison.OpCode}; inverted={inverted}");
        if (!definitions.TryGetValue(ResolveLocalCopy(masked, definitions), out var and)
            || and is not
                {
                    OpCode: OpCode.And,
                    Operands: [_, LocalVariable flag, Immediate { Value: 1 }]
                })
            return Reject($"predicate-mask-is-not-bit-zero; masked={masked}");

        var flagLocal = ResolveLocalCopy(flag, definitions);
        if (!definitions.TryGetValue(flagLocal, out var flagLoad)
            || flagLoad is not
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: 1,
                    Operands:
                    [
                        LocalVariable,
                        MemoryOperand
                        {
                            Base: LocalVariable classPointer,
                            Index: null,
                            Scale: 0,
                            Addend: 0xBE
                        }
                    ]
                })
            return Reject($"flag-load-is-not-one-byte-Il2CppClass-plus-0xBE; definition={flagLoad}");

        // The original native helper takes Il2CppClass* in r0. Call resolution
        // replaces that helper with RunClassConstructor(typeof(T)), leaving the
        // native argument-staging move (mov r0, classPointer) as a now-dead local
        // copy in the slow block. Permit and remove that one move only when it
        // copies the exact class pointer tested at +0xBE into r0 and has no other
        // uses anywhere in the graph. Any load, store, second move, or live value
        // still rejects the proof.
        var extraSlowInstructions = slow.Instructions
            .Where(instruction => instruction != classInitCall && instruction.OpCode != OpCode.Nop)
            .ToArray();
        Instruction? deadNativeArgumentMove = null;
        if (extraSlowInstructions.Length != 0)
        {
            if (extraSlowInstructions.Length != 1
                || extraSlowInstructions[0] is not
                    {
                        OpCode: OpCode.Move,
                        Operands: [LocalVariable destination, LocalVariable source]
                    }
                || !string.Equals(destination.Register.Name, "r0", StringComparison.OrdinalIgnoreCase)
                || !ReferenceEquals(
                    ResolveLocalCopy(source, definitions),
                    ResolveLocalCopy(classPointer, definitions)))
                return Reject($"slow-block-has-unverified-setup={string.Join(" | ", extraSlowInstructions.Select(x => x.ToString()))}");

            if (cfg.Instructions.Any(candidate => candidate != extraSlowInstructions[0]
                && candidate != classInitCall
                && DeadCodeEliminator.UsedLocals(candidate)
                    .Any(used => ReferenceEquals(used, destination))))
                return Reject($"native-class-argument-copy-has-live-use destination={destination}");

            deadNativeArgumentMove = extraSlowInstructions[0];
        }

        // The native has_cctor flag controls only whether the class initializer
        // should be invoked. A managed RunClassConstructor call is idempotent, so
        // once the exact type and 0xBE bit test are proven, route both states through
        // the managed call and eliminate the native Il2CppClass field read.
        var branch = guard.Instructions[^1];
        branch.OpCode = OpCode.Jump;
        branch.SetOperands(slow);
        if (deadNativeArgumentMove != null)
            slow.Instructions.Remove(deadNativeArgumentMove);
        guard.CalculateBlockType();
        cfg.RemoveEdge(guard, continuation);
        cfg.RemoveUnreachableBlocks();

        // The verified branch rewrite can leave the old +0xBE flag load,
        // mask and comparison in the guard block as dead instructions. They
        // no longer control execution, but would still be emitted as unsafe
        // native-pointer reads by the recovered C# and would keep the audit
        // blocked. This exact base-relative load is discardable only after the
        // class pointer, offset, bit mask, branch polarity and managed
        // RunClassConstructor target have all passed the proof above. The
        // liveness pass still keeps the load if any observable use remains.
        DeadCodeEliminator.Run(cfg, new HashSet<Instruction> { flagLoad });

        if (trace)
            Console.WriteLine($"[ARMV7_HAS_CCTOR_GUARD_REMOVED] method={method!.FullName}; type={representedType.FullName}; " +
                $"removedNativeArgumentMove={(deadNativeArgumentMove != null)}; call={classInitCall}");
        return true;

        static LocalVariable ResolveLocalCopy(
            LocalVariable local,
            IReadOnlyDictionary<LocalVariable, Instruction> definitions)
        {
            var visited = new HashSet<LocalVariable>();
            while (visited.Add(local)
                && definitions.TryGetValue(local, out var definition)
                && definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                local = source;
            return local;
        }
    }

    internal static bool TryElideArmV7ClassInitCallBeforeStaticField(
        Instruction call, IReadOnlyList<Instruction> instructions)
    {
        if (call.OpCode is not (OpCode.Call or OpCode.CallVoid))
            return false;

        var firstArgument = call.OpCode == OpCode.CallVoid ? 1 : 2;
        if (call.Operands.Count <= firstArgument
            || call.Operands[firstArgument] is not LocalVariable
                { Type: RuntimeClassTypeAnalysisContext runtimeClass }
            || runtimeClass.IsVirtualDispatchOnly)
            return false;

        // A Call result is only an artefact of the native register lift. It must
        // be dead before this void Class::Init helper can be replaced with Nop.
        if (call.OpCode == OpCode.Call
            && call.Destination is LocalVariable result
            && instructions.Any(instruction => !ReferenceEquals(instruction, call)
                && DeadCodeEliminator.UsedLocals(instruction)
                    .Any(used => ReferenceEquals(used, result))))
            return false;

        var callIndex = -1;
        for (var i = 0; i < instructions.Count; i++)
        {
            if (ReferenceEquals(instructions[i], call))
            {
                callIndex = i;
                break;
            }
        }
        if (callIndex < 0)
            return false;

        // CLI guarantees that a static field access runs the declaring type's
        // initializer before the field is read. We may therefore elide this
        // explicit native Class::Init only when the first observable instruction
        // after it is a static field read from that exact represented type.
        // Permit only Nops and ldtoken-like type moves between the helper and
        // that read; never skip a call, branch, memory effect, or another type.
        for (var i = callIndex + 1; i < instructions.Count; i++)
        {
            var candidate = instructions[i];
            if (candidate.OpCode == OpCode.Nop)
                continue;

            if (candidate is
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable, TypeAnalysisContext typeToken]
                }
                && IsSameType(typeToken, runtimeClass.RepresentedType))
                continue;

            if (candidate is
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable, FieldReference fieldReference]
                }
                && fieldReference.Field.IsStatic
                && IsSameType(fieldReference.Field.DeclaringType, runtimeClass.RepresentedType))
            {
                call.OpCode = OpCode.Nop;
                call.SetOperands();
                call.ImplicitDefinition = null;
                return true;
            }

            return false;
        }

        return false;
    }

    internal static bool TryRewriteArmV7ClassInitCall(
        Instruction call, ApplicationAnalysisContext appContext)
    {
        if (call.OpCode is not (OpCode.Call or OpCode.CallVoid))
            return false;

        var firstArgument = call.OpCode == OpCode.CallVoid ? 1 : 2;
        if (call.Operands.Count <= firstArgument)
            return false;

        var representedType = call.Operands[firstArgument] switch
        {
            RuntimeClassTypeAnalysisContext runtimeClass
                => ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(runtimeClass),
            LocalVariable { Type: RuntimeClassTypeAnalysisContext runtimeLocal }
                => ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(runtimeLocal),
            TypeAnalysisContext type
                => ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(type),
            _ => null
        };

        return TryRewriteArmV7ClassInitCall(call, appContext, representedType);
    }

    internal static bool TryRewriteArmV7ClassInitCall(
        Instruction call, MethodAnalysisContext method)
    {
        if (call.OpCode is not (OpCode.Call or OpCode.CallVoid))
            return false;

        var firstArgument = call.OpCode == OpCode.CallVoid ? 1 : 2;
        if (call.Operands.Count <= firstArgument)
            return false;

        var classArgument = call.Operands[firstArgument];
        if (classArgument is RuntimeClassTypeAnalysisContext { IsVirtualDispatchOnly: true }
            || classArgument is LocalVariable
                { Type: RuntimeClassTypeAnalysisContext { IsVirtualDispatchOnly: true } })
            return false;

        // Direct typeof operands and locals copied from those operands both carry
        // an Il2CppClass<T>* handle. Resolve only the represented managed Type; the
        // original native class pointer must never become a managed argument.
        var representedType = ArmV7BoxHelperRecovery.ResolveBoxedType(method, classArgument);
        representedType ??= TryResolveOriginalLoadScriptObjectGenericClassInitType(method, call);
        return TryRewriteArmV7ClassInitCall(call, method.AppContext, representedType, method);
    }

    // LoadScriptObject<T> contains a second 0x75B2C8 generic class-init
    // call where the R0 Il2CppClass pointer is reconstructed from the same
    // shared-buffer slot as the earlier successful isinst(T). The IL lifter
    // leaves that R0 local untyped, although R1 still carries Il2CppClass<T>.
    // Resolve this one exact call only when the original 476-byte ARM body,
    // helper fingerprint, +0xBE flag read, and the preceding isinst(T) all
    // agree. Never infer a managed type from an untyped pointer alone.
    private const ulong ArmV7LoadScriptObjectNativePointer = 0x01F13A18;
    private const int ArmV7LoadScriptObjectNativeLength = 476;
    private const string ArmV7LoadScriptObjectNativeSha256 =
        "23A0740A00A7C1EA381DD2FF590EFF59F45E63B1AAEE39C3475A312E83B50F08";

    private static TypeAnalysisContext? TryResolveOriginalLoadScriptObjectGenericClassInitType(
        MethodAnalysisContext method, Instruction call)
    {
        const ulong genericHelper = 0x0075B2C8;
        if ((method.UnderlyingPointer & ~1UL) != ArmV7LoadScriptObjectNativePointer
            || method.DeclaringType?.FullName != "GCommon.ConfigDataManager"
            || method.Name != "LoadScriptObject"
            || method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit
            || call is not
            {
                OpCode: OpCode.Call,
                Operands: [Immediate { Value: var target }, LocalVariable,
                    LocalVariable classPointer, var classMetadata, ..]
            }
            || target != (long)genericHelper
            || classPointer.Type != null
            || classMetadata is not LocalVariable metadataLocal
            || metadataLocal.Type is not RuntimeClassTypeAnalysisContext)
            return null;

        method.EnsureRawBytes();
        if (method.RawBytes.Length != ArmV7LoadScriptObjectNativeLength)
            return null;

        using (var sha256 = SHA256.Create())
        {
            var digest = BitConverter.ToString(sha256.ComputeHash(method.RawBytes.ToArray()))
                .Replace("-", string.Empty);
            if (!string.Equals(digest, ArmV7LoadScriptObjectNativeSha256, StringComparison.Ordinal))
                return null;
        }

        if (!MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperTarget(
                method.AppContext, genericHelper))
            return null;

        if (method.GenericParameters is not [var genericParameter]
            || genericParameter.Name != "T")
            return null;

        var metadataType = ArmV7BoxHelperRecovery.UnwrapRuntimeClassType(metadataLocal.Type);
        if (metadataType == null
            || !IsSameType(metadataType, genericParameter))
            return null;

        // The second native vm_object_is_inst call in this exact body uses
        // the same class pointer and returns a managed object reference. Recover
        // it as isinst T only when both the R0 class pointer and the stale R1
        // class metadata operand have been tied to the same generic T above.
        var matchingInstanceCalls = method.ControlFlowGraph.Instructions.Where(instruction =>
            instruction.IsCall
            && instruction.Operands.Count > 3
            && instruction.Operands[0] is StringLiteral { Value: "il2cpp_vm_object_is_inst" }
            && instruction.Operands[1] is LocalVariable
            && instruction.Operands[2] is LocalVariable receiver
            && receiver.Type != null
            && IsSameType(receiver.Type, genericParameter)
            && instruction.Operands[3] is LocalVariable instanceClass
            && ReferenceEquals(instanceClass, classPointer)).ToArray();
        if (matchingInstanceCalls is [var instanceCall]
            && instanceCall.Operands[1] is LocalVariable instanceResult
            && method.ControlFlowGraph.Instructions.Any(instruction =>
                instruction is
                {
                    OpCode: OpCode.IsInstance,
                    Operands: [LocalVariable, LocalVariable objectReceiver, TypeAnalysisContext objectTarget]
                }
                && objectReceiver.Type?.FullName == "UnityEngine.Object"
                && IsSameType(objectTarget, genericParameter)))
        {
            var instanceReceiver = (LocalVariable)instanceCall.Operands[2];
            instanceCall.OpCode = OpCode.IsInstance;
            instanceCall.SetOperands(instanceResult, instanceReceiver, genericParameter);
            method.AnalysisWarnings.RemoveAll(warning =>
                warning.Contains("Target=\"il2cpp_vm_object_is_inst\"", StringComparison.Ordinal)
                && warning.Contains("OpCode=Call", StringComparison.Ordinal));
        }

        // Exact +0xBE byte flag read from the same R0 class pointer that is
        // passed to the generic helper. The helper itself is fingerprinted and
        // consumes this class pointer in R0; the extra stale R1 operand is
        // accepted only as matching Il2CppClass<T> metadata evidence.
        var hasExactInitializedFlag = method.ControlFlowGraph!.Instructions.Any(instruction =>
            instruction is
            {
                OpCode: OpCode.Move,
                MemoryAccessSize: 1,
                Operands: [LocalVariable,
                    MemoryOperand { Base: LocalVariable basePointer, Index: null, Scale: 0, Addend: 0xBE }]
            }
            && ReferenceEquals(basePointer, classPointer));
        if (!hasExactInitializedFlag)
            return null;

        // The native code uses this same generic class pointer for the prior
        // UnityEngine.Object isinst(T) success path. Requiring that operation
        // ties the opaque helper to the managed method type parameter.
        var hasMatchingIsInstance = method.ControlFlowGraph.Instructions.Any(instruction =>
            instruction is
            {
                OpCode: OpCode.IsInstance,
                Operands: [LocalVariable, LocalVariable receiver, TypeAnalysisContext checkedType]
            }
            && receiver.Type?.FullName == "UnityEngine.Object"
            && IsSameType(checkedType, genericParameter));
        if (!hasMatchingIsInstance)
            return null;

        return genericParameter;
    }

    private static bool TryRewriteArmV7ClassInitCall(
        Instruction call,
        ApplicationAnalysisContext appContext,
        TypeAnalysisContext? representedType,
        MethodAnalysisContext? method = null)
    {
        void Trace(string reason, string details)
        {
            if (method?.DeclaringType?.FullName == "GCommon.ConfigDataManager"
                && method.Name is "GetData" or "LoadScriptObject" or "LoadCSV" or "ReloadCachedConfigs"
                    or "LoadCsvText" or "ParseCSV" or "ParseCSVCapSize")
                Console.WriteLine(
                    $"[FFNOVA_CLASS_INIT_REWRITE] reason={reason}; represented={representedType?.GetType().Name}:{representedType?.FullName}; {details}");
        }

        if (call.OpCode is not (OpCode.Call or OpCode.CallVoid))
            return false;

        // The normal caller has already established the exact helper/thunk identity.
        // Keep this lower-level entry point version-safe too: lookalike addresses in
        // later Unity builds or non-ARMv7 metadata must not inherit FF 1.62.2 semantics.
        if (!appContext.Binary.is32Bit
            || !appContext.Binary.IsLittleEndian
            || appContext.InstructionSet is not ArmV7InstructionSet
            || appContext.MetadataVersion != 24.1f)
        {
            Trace("UNSUPPORTED_RUNTIME_LAYOUT",
                $"is32Bit={appContext.Binary.is32Bit}; littleEndian={appContext.Binary.IsLittleEndian}; "
                + $"instructionSet={appContext.InstructionSet.GetType().Name}; metadata={appContext.MetadataVersion}");
            return false;
        }

        var firstArgument = call.OpCode == OpCode.CallVoid ? 1 : 2;
        if (call.Operands.Count <= firstArgument)
        {
            Trace("ARGUMENT_MISSING", $"operands={call.Operands.Count}; firstArgument={firstArgument}");
            return false;
        }

        if (representedType == null)
        {
            Trace("TYPE_UNRESOLVED", $"argument={call.Operands[firstArgument]}; localType={(call.Operands[firstArgument] as LocalVariable)?.Type?.GetType().Name}:{(call.Operands[firstArgument] as LocalVariable)?.Type?.FullName}");
            return false;
        }

        if (representedType is RuntimeMethodInfoAnalysisContext
                or RuntimeFieldInfoAnalysisContext
                or StaticFieldStorageTypeAnalysisContext
            || representedType.FullName is "System.IntPtr" or "System.UIntPtr")
        {
            Trace("TYPE_NOT_MANAGED", $"resolvedType={representedType.GetType().Name}:{representedType.FullName}");
            return false;
        }

        // RuntimeHelpers.RunClassConstructor is not always present in stripped
        // IL2CPP metadata. Emit its real external MemberReference during CIL output
        // instead of requiring a metadata MethodDefinition or injecting a fake body.
        call.OpCode = OpCode.CallVoid;
        call.SetOperands(RuntimeHelpersRunClassConstructorReference.Instance, representedType);
        Trace("REWRITTEN_EXTERNAL_CLR_REFERENCE", "target=RuntimeHelpers.RunClassConstructor");
        return true;
    }

    internal static int ResolveArmV7BoxHelpers(MethodAnalysisContext method)
    {
        if (method.AppContext.InstructionSet is not ArmV7InstructionSet)
            return 0;

        var rewritten = 0;
        // This pass intentionally runs after stack, metadata, field, and byref
        // recovery. The opaque boxing helper's native typeof argument is first
        // represented as an Il2CppClass handle and its source address is only
        // restored to AddressOf(LocalVariable) after call-argument trimming.
        foreach (var instruction in method.ControlFlowGraph!.Instructions.ToArray())
            if (ArmV7BoxHelperRecovery.TryRewrite(method, instruction))
                rewritten++;

        return rewritten;
    }

    internal static void ResolveProvenNullReceiverThrows(MethodAnalysisContext method)
    {
        if (method.AppContext.InstructionSet is not ArmV7InstructionSet)
            return;

        var cfg = method.ControlFlowGraph!;
        var keyFunctions = method.AppContext.GetOrCreateKeyFunctionAddresses();
        var changed = false;

        // The early ResolveCalls pass runs before receiver types have converged. Optimized
        // ARMv7 null-check helpers can therefore be missed even though their incoming edge
        // proves null. Retry only after ResolveTypesAndFields has established object types.
        // The same exact per-call CFG proof is reused; this pass does not infer by address.
        foreach (var block in cfg.Blocks.ToArray())
        {
            if (block.BlockType is not (BlockType.Call or BlockType.TailCall))
                continue;

            // Call-block merging can place multiple native calls and ordinary instructions
            // in one block. Inspect calls in execution order: a proven null-throw helper may
            // precede stores and a second helper call. Rewriting only the final call leaves
            // those now-unreachable instructions alive (and can emit unsafe pointer writes).
            foreach (var call in block.Instructions.ToArray())
            {
                if (call is not { IsCall: true }
                    || call.Operands[0] is not Immediate target)
                    continue;

                var address = target.UnsignedValue;
                if (keyFunctions.IsKeyFunctionAddress(address)
                    || method.AppContext.MethodsByAddress.ContainsKey(address)
                    || method.AppContext.MethodsByAddress.ContainsKey(address & ~1UL))
                    continue;

                if (!TryResolveProvenNullReceiverThrow(method, block, call, out var exceptionType))
                    continue;

                call.OpCode = OpCode.Throw;
                call.SetOperands(exceptionType);
                cfg.MarkThrowAsTerminator(call);
                changed = true;

                // MarkThrowAsTerminator splits the remaining instructions into a
                // fall-through block; they are unreachable after the proven throw.
                break;
            }
        }

        if (changed)
        {
            cfg.RemoveUnreachableBlocks();
            cfg.MergeCallBlocks();
        }

        // The late Throw rewrite removes the final consumer of some register phis
        // that still carry the has_cctor byte loaded from Il2CppClass+0xBF. Prune
        // those phis first, then discard only an exact class-init byte load whose
        // result has no remaining consumer anywhere in the CFG.
        RemoveDeadArmV7ClassInitFlagLoads(method);
    }

    internal static void RemoveDeadArmV7ClassInitFlagLoads(MethodAnalysisContext method)
    {
        if (method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.AppContext.MetadataVersion != 24.1f)
            return;

        var cfg = method.ControlFlowGraph!;
        var discardable = FindDeadArmV7ClassInitFlagLoads(cfg);
        if (discardable.Count != 0)
            DeadCodeEliminator.Run(cfg, discardable);
    }

    internal static HashSet<Instruction> FindDeadArmV7ClassInitFlagLoads(ISILControlFlowGraph cfg)
    {
        // First remove now-unused phis/temporaries after late throw rewrites. A flag load
        // that only fed a phi on the removed null edge must not look live to this check.
        DeadCodeEliminator.Run(cfg);

        var discardable = new HashSet<Instruction>();
        foreach (var instruction in cfg.Instructions)
        {
            if (instruction is not
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: 1,
                    Operands: [LocalVariable result, MemoryOperand
                        { Base: LocalVariable classLocal, Index: null, Scale: 0, Addend: 0xBF }]
                }
                || classLocal.Type is not RuntimeClassTypeAnalysisContext)
                continue;

            var hasConsumer = cfg.Instructions.Any(consumer => consumer != instruction
                && DeadCodeEliminator.UsedLocals(consumer)
                    .Any(used => ReferenceEquals(used, result)));
            if (!hasConsumer)
                discardable.Add(instruction);
        }

        return discardable;
    }

    private static bool TryResolveProvenNullReceiverThrow(
        MethodAnalysisContext method,
        Block callBlock,
        Instruction callInstruction,
        out TypeAnalysisContext exceptionType)
    {
        exceptionType = null!;
        var trace = method.ShouldTraceFfnovaSemantic;
        void Trace(string message)
        {
            if (trace)
                Console.WriteLine($"[FFNOVA_NULL_CALL_TRACE] Method={method.FullName} Block={callBlock.ID} {message}");
        }

        if (method.AppContext.InstructionSet is not ArmV7InstructionSet)
        {
            Trace($"SKIP instructionSet={method.AppContext.InstructionSet.GetType().Name}");
            return false;
        }

        if (callInstruction.OpCode is not (OpCode.Call or OpCode.CallVoid))
        {
            Trace($"SKIP opcode={callInstruction.OpCode}");
            return false;
        }

        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in method.ControlFlowGraph!.Instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        var firstArgumentIndex = callInstruction.OpCode == OpCode.CallVoid ? 1 : 2;
        var firstArgument = callInstruction.Operands.Count > firstArgumentIndex
            ? callInstruction.Operands[firstArgumentIndex]
            : null;
        var nativeCallAddress = callInstruction.NativeAddress is { } nativeAddress
            ? $"0x{nativeAddress:X8}" : "<none>";
        Trace($"ENTER nativeAddress={nativeCallAddress}; opcode={callInstruction.OpCode}; operands={callInstruction.Operands.Count}; "
            + $"firstArgumentIndex={firstArgumentIndex}; firstArgument={firstArgument}; call={callInstruction}");
        if (!TryResolveImmediateOperand(firstArgument, definitions, out var firstArgumentValue)
            || firstArgumentValue != 0)
        {
            Trace($"SKIP first argument does not resolve to zero; resolved={(TryResolveImmediateOperand(firstArgument, definitions, out var resolvedArgument) ? resolvedArgument.ToString() : "<unknown>")}.");
            return false;
        }

        // Some optimized ARMv7 bodies materialize the zero argument in r0 and SSA
        // represents it as one or more local Move definitions. Accept that exact
        // constant-copy chain, but still require the incoming branch to prove that
        // a managed reference is null before rewriting this native helper to Throw.
        Trace($"ZERO_ARGUMENT_PROVEN value={firstArgumentValue}; source={firstArgument}");

        // A null-check helper is only accepted on a single incoming branch edge.
        // Ambiguous joins and calls without an explicit null test remain unresolved.
        var predecessors = callBlock.Predecessors;
        Trace($"PREDECESSORS count={predecessors.Count}; ids=[{string.Join(",", predecessors.Select(p => p.ID))}]");
        if (predecessors.Count != 1)
        {
            Trace("SKIP call block does not have exactly one predecessor.");
            return false;
        }

        var predecessor = predecessors[0];
        var branch = predecessor.Instructions.LastOrDefault();
        Trace($"PREDECESSOR id={predecessor.ID}; terminator={branch}; successors=[{string.Join(",", predecessor.Successors.Select(p => p.ID))}]");
        if (branch is not
            {
                OpCode: OpCode.ConditionalJump,
                Operands.Count: >= 2
            } || branch.Operands[0] is not Block branchTarget)
        {
            Trace("SKIP predecessor does not end in a ConditionalJump with a Block target.");
            return false;
        }

        bool conditionIsTrueOnCallEdge;
        if (ReferenceEquals(branchTarget, callBlock))
        {
            conditionIsTrueOnCallEdge = true;
        }
        else if (predecessor.Successors.Contains(callBlock)
            && predecessor.Successors.Contains(branchTarget))
        {
            conditionIsTrueOnCallEdge = false;
        }
        else
        {
            Trace($"SKIP branch edge cannot be mapped; branchTarget={branchTarget.ID}; "
                + $"callBlock={callBlock.ID}; predecessor={predecessor.ID}.");
            return false;
        }

        var conditionProved = TryProveReferenceIsZero(
            branch.Operands[1],
            conditionIsTrueOnCallEdge,
            definitions,
            [],
            out var checkedReference);
        var checkedType = conditionProved
            ? ResolveReferenceTypeThroughMoves(checkedReference, definitions)
            : null;
        Trace($"CONDITION={branch.Operands[1]}; conditionIsTrueOnCallEdge={conditionIsTrueOnCallEdge}; "
            + $"conditionProved={conditionProved}; checkedReference={(conditionProved ? checkedReference.Name : "<none>")}; "
            + $"checkedType={checkedType?.FullName ?? "<unknown>"}");
        if (!conditionProved)
            return false;

        var isExactNativeNullThrowHelper =
            callInstruction.Operands[0] is Immediate nativeTarget
            && nativeTarget.UnsignedValue == 0x0078F71CUL;

        // Free Fire 1.62.2 ARMv7 uses this exact native helper after explicit
        // null branches. Its callsites prove both the null branch and a zero
        // first argument, but some optimized iterator receivers have no
        // propagated TypeAnalysisContext. Do not relax type checks for any
        // other helper or for any call lacking the CFG/zero proof above.
        if (checkedType == null && isExactNativeNullThrowHelper)
        {
            Trace("ACCEPT exact 0x0078F71C null-throw helper with CFG-proven null receiver; receiver type unavailable.");
        }
        else if (checkedType is not { IsValueType: false })
        {
            Trace($"SKIP checked reference type is not a managed reference: {checkedType?.FullName ?? "<unknown>"}.");
            return false;
        }

        if (checkedType is ByRefTypeAnalysisContext
            or PointerTypeAnalysisContext
            or PinnedTypeAnalysisContext
            or RuntimeClassTypeAnalysisContext
            or StaticFieldStorageTypeAnalysisContext
            or RuntimeMethodInfoAnalysisContext
            or RuntimeFieldInfoAnalysisContext)
        {
            Trace($"SKIP checked reference has non-object analysis type {checkedType.GetType().Name}:{checkedType.FullName}.");
            return false;
        }

        var reflectionType = method.AppContext.LibMC2ILContext.ReflectionCache
            .GetType("NullReferenceException", "System");
        if (reflectionType == null)
        {
            Trace("SKIP System.NullReferenceException was not found in ReflectionCache.");
            return false;
        }

        exceptionType = method.AppContext.ResolveContextForType(reflectionType);
        Trace($"RESOLVED as throw {exceptionType.FullName} from the proven null-reference edge.");
        return true;
    }

    private static TypeAnalysisContext? ResolveReferenceTypeThroughMoves(
        LocalVariable reference,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        var current = reference;
        var visited = new HashSet<LocalVariable>();
        for (var depth = 0; depth < 16; depth++)
        {
            if (current.Type != null)
                return current.Type;

            if (!visited.Add(current)
                || !definitions.TryGetValue(current, out var definition)
                || definition is not { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                return null;

            current = source;
        }

        return current.Type;
    }

    private static Dictionary<LocalVariable, Instruction> BuildFieldAccessDefinitionMap(
        IReadOnlyList<Instruction> instructions)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var candidate in instructions)
            if (candidate.Destination is LocalVariable destination)
                definitions[destination] = candidate;
        return definitions;
    }

    internal static bool TryResolveArmV7StaticFieldAddress(
        LocalVariable address,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out LocalVariable staticStorageBase,
        out long offset)
    {
        staticStorageBase = null!;
        offset = 0;
        var current = address;
        var visited = new HashSet<LocalVariable>();

        for (var depth = 0; depth < 16; depth++)
        {
            if (current.Type is StaticFieldStorageTypeAnalysisContext)
            {
                staticStorageBase = current;
                return true;
            }

            if (!visited.Add(current)
                || !definitions.TryGetValue(current, out var definition)
                || definition.Destination is not LocalVariable destination
                || !ReferenceEquals(destination, current))
                return false;

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
            {
                current = source;
                continue;
            }

            if (definition is not { OpCode: OpCode.Add, OperandWidth: 32,
                    Operands: [_, LocalVariable baseAddress, var immediateOperand] }
                || !TryResolveImmediateOperand(immediateOperand, definitions, out var addend)
                || addend < 0)
                return false;

            try
            {
                offset = checked(offset + addend);
            }
            catch (OverflowException)
            {
                offset = 0;
                return false;
            }

            current = baseAddress;
        }

        offset = 0;
        return false;
    }

    private static Dictionary<LocalVariable, Instruction> BuildUniqueFieldAccessDefinitionMap(
        IReadOnlyList<Instruction> instructions)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        var ambiguous = new HashSet<LocalVariable>();
        foreach (var candidate in instructions)
        {
            if (candidate.Destination is not LocalVariable destination)
                continue;
            if (definitions.TryAdd(destination, candidate))
                continue;

            // A loop may materialize the same object-relative pointer once on the
            // entry edge and again on the latch. Keep a definition only when both
            // computations are structurally identical; all other multi-def locals
            // remain ambiguous and are rejected by the address resolver.
            if (!AreEquivalentArmV7AddressDefinitions(definitions[destination], candidate))
                ambiguous.Add(destination);
        }

        foreach (var destination in ambiguous)
            definitions.Remove(destination);

        return definitions;
    }

    private static bool AreEquivalentArmV7AddressDefinitions(
        Instruction first, Instruction second)
    {
        if (first.OpCode != second.OpCode || first.OperandWidth != second.OperandWidth
            || first.Operands.Count != second.Operands.Count
            || first.Destination is not LocalVariable firstDestination
            || second.Destination is not LocalVariable secondDestination
            || !ReferenceEquals(firstDestination, secondDestination))
            return false;

        return first switch
        {
            { OpCode: OpCode.Move, Operands: [_, LocalVariable firstSource] }
                when second is { OpCode: OpCode.Move, Operands: [_, LocalVariable secondSource] }
                => ReferenceEquals(firstSource, secondSource),
            { OpCode: OpCode.Add, OperandWidth: 32,
                Operands: [_, LocalVariable firstSource, Immediate firstOffset] }
                when second is { OpCode: OpCode.Add, OperandWidth: 32,
                    Operands: [_, LocalVariable secondSource, Immediate secondOffset] }
                => ReferenceEquals(firstSource, secondSource) && firstOffset.Value == secondOffset.Value,
            _ => false
        };
    }

    internal static bool ResolveArmV7IteratorPhiFieldLoads(
        MethodAnalysisContext method,
        List<Instruction> instructions,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations)
    {
        var graph = method.ControlFlowGraph!;
        var phiDefinitions = new Dictionary<LocalVariable, (Instruction Phi, Block Block)>();
        foreach (var block in graph.Blocks)
        {
            foreach (var instruction in block.Instructions)
            {
                if (instruction is { OpCode: OpCode.Phi, Operands: [LocalVariable destination, ..] })
                    phiDefinitions[destination] = (instruction, block);
            }
        }

        if (phiDefinitions.Count == 0)
            return false;

        var usedNumbers = new HashSet<int>(method.Locals.Select(local => local.Register.Number));
        foreach (var instruction in instructions)
            foreach (var operand in instruction.Operands)
                if (operand is LocalVariable local)
                    usedNumbers.Add(local.Register.Number);

        var nextNumber = 0;
        var changed = false;
        foreach (var load in instructions.ToArray())
        {
            if (load is not
                {
                    OpCode: OpCode.Move,
                    MemoryAccessSize: { } accessSize,
                    Operands: [LocalVariable destination,
                        MemoryOperand { Base: LocalVariable address, Index: null, Scale: 0, Addend: var memoryAddend }]
                }
                || !phiDefinitions.TryGetValue(address, out var selection)
                || !instructionLocations.TryGetValue(load, out var loadLocation)
                || !ReferenceEquals(selection.Block, loadLocation.Block)
                || selection.Phi.Operands.Count != selection.Block.Predecessors.Count + 1
                || selection.Block.Predecessors.Count == 0)
                continue;

            LocalVariable? commonReceiver = null;
            TypeAnalysisContext? commonFieldType = null;
            var selectedFields = new List<FieldAnalysisContext>(selection.Block.Predecessors.Count);
            var safe = true;

            for (var input = 1; input < selection.Phi.Operands.Count; input++)
            {
                if (selection.Phi.Operands[input] is not LocalVariable incoming)
                {
                    safe = false;
                    break;
                }

                var predecessor = selection.Block.Predecessors[input - 1];
                if (!TryResolveArmV7IteratorPhiInputAddress(
                        incoming, predecessor, predecessor.Instructions.Count,
                        instructionLocations, definitions, method.DeclaringType!,
                        out var receiver, out var addressOffset))
                {
                    if (method.ShouldTraceFfnovaSemantic)
                    {
                        var incomingDefinitions = definitions.TryGetValue(incoming, out var defs)
                            ? string.Join(" || ", defs.Select(definition => definition.ToString()))
                            : "<no definition>";
                        var predecessorInstructions = string.Join(" || ",
                            predecessor.Instructions.Select(instruction => instruction.ToString()));
                        var phiInputs = string.Join(" || ", selection.Phi.Operands.Skip(1)
                            .Select((operand, index) => $"{index}:B{selection.Block.Predecessors.ElementAtOrDefault(index)?.ID}={operand}"));
                        Console.Error.WriteLine(
                            $"[FFNOVA_ITERATOR_PHI_FIELD_REJECT_EDGE] method={method.FullName}; "
                            + $"load={load.Index}; phi={selection.Phi.Index}; edge={input - 1}; "
                            + $"pred=B{predecessor.ID}; incoming={incoming.Name}; incomingType={incoming.Type?.FullName ?? "<null>"}; "
                            + $"incomingDefinitions={incomingDefinitions}; predecessorInstructions={predecessorInstructions}; "
                            + $"phiInputs={phiInputs}; resolvedReceiver=<none>; resolvedOffset=<none>");
                    }
                    safe = false;
                    break;
                }

                long fieldOffset;
                try
                {
                    fieldOffset = checked(addressOffset + memoryAddend);
                }
                catch (OverflowException)
                {
                    safe = false;
                    break;
                }

                if (fieldOffset is < 0 or > int.MaxValue
                    || FindUniqueInstanceFieldAtOffset(method.DeclaringType!, (int)fieldOffset)
                        is not { } field)
                {
                    if (method.ShouldTraceFfnovaSemantic)
                        Console.Error.WriteLine(
                            $"[FFNOVA_ITERATOR_PHI_FIELD_REJECT_FIELD] method={method.FullName}; "
                            + $"load={load.Index}; edge={input - 1}; pred=B{predecessor.ID}; "
                            + $"incoming={incoming.Name}; receiver={receiver.Name}; "
                            + $"addressOffset=0x{addressOffset:X}; fieldOffset=0x{fieldOffset:X}; "
                            + $"memoryAddend=0x{memoryAddend:X}");
                    safe = false;
                    break;
                }

                if (commonReceiver != null && !ReferenceEquals(commonReceiver, receiver)
                    || commonFieldType != null && !IsSameType(commonFieldType, field.FieldType))
                {
                    safe = false;
                    break;
                }

                commonReceiver ??= receiver;
                commonFieldType ??= field.FieldType;
                selectedFields.Add(field);
            }

            var iteratorPointerSize = method.AppContext.Binary.PointerSizeBytes;
            var iteratorFieldSizeMatches = commonFieldType != null
                && (commonFieldType.IsValueType
                    ? TypeSizes.UnboxedSize(commonFieldType, iteratorPointerSize) == accessSize
                    : iteratorPointerSize == accessSize);
            var iteratorDestinationTypeMatches = commonFieldType != null
                && (destination.Type == null || IsSameType(destination.Type, commonFieldType));

            if (!safe || commonReceiver == null || commonFieldType == null
                || selectedFields.Count != selection.Block.Predecessors.Count
                || !iteratorFieldSizeMatches || !iteratorDestinationTypeMatches)
                continue;

            while (!usedNumbers.Add(nextNumber))
                nextNumber++;
            var selectedValue = new LocalVariable(
                $"iteratorPhiField{nextNumber}",
                new Register(nextNumber, $"iteratorPhiField{nextNumber}"),
                commonFieldType);
            method.Locals.Add(selectedValue);

            var fieldReads = selectedFields
                .Select(field => (IOperand)new FieldReference(field, commonReceiver, field.Offset))
                .ToList();
            var valuePhi = new Instruction(-1, OpCode.Phi, [selectedValue, .. fieldReads]);
            var insertAt = selection.Block.Instructions.FindIndex(instruction =>
                instruction.OpCode != OpCode.Phi);
            selection.Block.Instructions.Insert(
                insertAt < 0 ? selection.Block.Instructions.Count : insertAt,
                valuePhi);

            load.SetOperands(destination, selectedValue);
            load.MemoryAccessSize = null;
            load.OperandWidth = null;
            changed = true;

            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_ITERATOR_PHI_FIELD_RESOLVED] method={method.FullName}; "
                    + $"load={load.Index}; phi={selection.Phi.Index}; "
                    + $"fields={string.Join(",", selectedFields.Select(field => $"{field.Name}@0x{field.Offset:X}"))}; "
                    + $"type={commonFieldType.FullName}; receiver={commonReceiver.Name}; accessSize={accessSize}");
        }

        return changed;
    }

    internal static bool TryResolveArmV7IteratorPhiInputAddress(
        LocalVariable incoming,
        Block predecessor,
        int beforeIndex,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        TypeAnalysisContext declaringType,
        out LocalVariable receiver,
        out long offset)
    {
        if (TryResolveArmV7ThisAddressAtUse(
                incoming, predecessor, beforeIndex,
                instructionLocations, definitions, declaringType,
                new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                0, out receiver, out offset)
            && receiver != null)
            return true;

        // CFG simplification can leave a stale loop-carried Phi whose stack-slot
        // back-edge is no longer reachable from the surviving predecessor list.
        // In that case, accept only a complete whole-definition consensus: every
        // concrete path must resolve to the same this-relative offset, and repeated
        // Move/Add definitions must pass the strict structural-equivalence check.
        return TryResolveArmV7ThisAddressFromUniqueDefinitions(
                incoming, definitions, declaringType, out receiver, out offset)
            && receiver != null;
    }

    private static Dictionary<LocalVariable, Instruction[]> BuildFieldAddressDefinitionMap(
        List<Instruction> instructions) =>
        instructions
            .Where(instruction => instruction.Destination is LocalVariable)
            .GroupBy(instruction => (LocalVariable)instruction.Destination!)
            .ToDictionary(group => group.Key, group => group.ToArray());

    private static Dictionary<Instruction, (Block Block, int Index)> BuildInstructionLocationMap(
        ISILControlFlowGraph graph)
    {
        var result = new Dictionary<Instruction, (Block Block, int Index)>();
        foreach (var block in graph.Blocks)
            for (var index = 0; index < block.Instructions.Count; index++)
                result[block.Instructions[index]] = (block, index);
        return result;
    }

    private static bool TryInferArmV7IteratorFieldValueType(
        LocalVariable local,
        Instruction useInstruction,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        out TypeAnalysisContext valueType)
    {
        valueType = null!;
        if (!instructionLocations.TryGetValue(useInstruction, out var useLocation)
            || !TryFindReachingDefinitions(
                local, useLocation.Block, useLocation.Index, out var reachingDefinitions))
            return false;

        TypeAnalysisContext? commonType = null;
        foreach (var definition in reachingDefinitions)
        {
            TypeAnalysisContext? candidate = definition switch
            {
                { OpCode: OpCode.Move, Operands: [_, FieldReference field] }
                    => field.Field.FieldType,
                { OpCode: OpCode.Move, Operands: [_, TypeAnalysisContext type] }
                    => type,
                { OpCode: OpCode.Move, Operands: [_, LocalVariable source] }
                    => source.Type,
                { OpCode: OpCode.Phi, Operands.Count: > 1 }
                    => InferPhiType(definition, definitions, new HashSet<LocalVariable>()),
                _ => null
            };

            if (candidate == null
                || candidate is RuntimeClassTypeAnalysisContext
                    or RuntimeMethodInfoAnalysisContext
                    or RuntimeFieldInfoAnalysisContext
                    or StaticFieldStorageTypeAnalysisContext)
                return false;

            if (commonType != null && !IsSameType(commonType, candidate))
                return false;

            commonType ??= candidate;
        }

        if (commonType == null)
            return false;

        valueType = commonType;
        return true;

        TypeAnalysisContext? InferPhiType(
            Instruction phi,
            IReadOnlyDictionary<LocalVariable, Instruction[]> localDefinitions,
            HashSet<LocalVariable> visited)
        {
            if (phi.Destination is not LocalVariable destination
                || !visited.Add(destination)
                || phi.Operands.Count < 2)
                return null;

            TypeAnalysisContext? merged = null;
            for (var i = 1; i < phi.Operands.Count; i++)
            {
                if (phi.Operands[i] is not LocalVariable incoming)
                    return null;

                TypeAnalysisContext? incomingType = incoming.Type;
                if (incomingType == null
                    && localDefinitions.TryGetValue(incoming, out var incomingDefinitions)
                    && incomingDefinitions.Length == 1)
                {
                    var producer = incomingDefinitions[0];
                    incomingType = producer switch
                    {
                        { OpCode: OpCode.Move, Operands: [_, FieldReference field] }
                            => field.Field.FieldType,
                        { OpCode: OpCode.Move, Operands: [_, TypeAnalysisContext type] }
                            => type,
                        { OpCode: OpCode.Move, Operands: [_, LocalVariable source] }
                            => source.Type,
                        _ => null
                    };
                }

                if (incomingType == null
                    || merged != null && !IsSameType(merged, incomingType))
                    return null;

                merged ??= incomingType;
            }

            visited.Remove(destination);
            return merged;
        }
    }

    private static bool TryResolveArmV7IteratorFieldAddress(
        MethodAnalysisContext method,
        Instruction useInstruction,
        LocalVariable address,
        long memoryAddend,
        int? memoryAccessSize,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;

        if (method.Name != "MoveNext"
            || method.DeclaringType is not { } declaringType
            || !IteratorFactoryRecovery.IsIteratorType(declaringType)
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || !method.AppContext.Binary.is32Bit
            || method.AppContext.MetadataVersion != 24.1f
            || memoryAccessSize is not { } accessSize
            || !instructionLocations.TryGetValue(useInstruction, out var useLocation))
            return false;

        var addressResolved = TryResolveArmV7ThisAddressAtUse(
            address, useLocation.Block, useLocation.Index,
            instructionLocations, definitions, declaringType,
            new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
            0, out var resolvedReceiver, out var resolvedOffset);
        if (!addressResolved || resolvedReceiver == null)
        {
            if (method.ShouldTraceFfnovaSemantic)
            {
                var reachingSucceeded = TryFindReachingDefinitions(
                    address, useLocation.Block, useLocation.Index, out var reachingDefinitions);
                Console.Error.WriteLine(
                    $"[FFNOVA_ITERATOR_FIELD_ADDRESS_REJECT] method={method.FullName}; use={useInstruction.Index}; "
                    + $"local={address.Name}; register={address.Register.Name}; type={address.Type?.FullName ?? "<null>"}; "
                    + $"block=B{useLocation.Block.ID}; position={useLocation.Index}; addend=0x{memoryAddend:X}; "
                    + $"accessSize={accessSize}; reachingSucceeded={reachingSucceeded}; "
                    + $"reachingDefinitions={string.Join(" || ", reachingDefinitions.Select(item => item.ToString()))}");
                foreach (var definition in reachingDefinitions)
                {
                    if (!instructionLocations.TryGetValue(definition, out var definitionLocation))
                        continue;
                    var definitionResolved = TryResolveArmV7ThisAddressDefinitionAtUse(
                        definition, definitionLocation.Block, definitionLocation.Index,
                        instructionLocations, definitions, declaringType,
                        new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                        0, out var definitionReceiver, out var definitionOffset);
                    Console.Error.WriteLine(
                        $"[FFNOVA_ITERATOR_FIELD_ADDRESS_REJECT_DEF] use={useInstruction.Index}; "
                        + $"definition={definition}; resolved={definitionResolved}; "
                        + $"receiver={definitionReceiver?.Name ?? "<none>"}; offset=0x{definitionOffset:X}");
                }
            }
            return false;
        }

        long fieldOffset;
        try
        {
            fieldOffset = checked(resolvedOffset + memoryAddend);
        }
        catch (OverflowException)
        {
            return false;
        }

        if (fieldOffset is < 0 or > int.MaxValue
            || FindUniqueInstanceFieldAtOffset(declaringType, (int)fieldOffset) is not { } field)
        {
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_ITERATOR_FIELD_ADDRESS_REJECT_FIELD] method={method.FullName}; "
                    + $"use={useInstruction.Index}; local={address.Name}; receiver={resolvedReceiver.Name}; "
                    + $"addressOffset=0x{resolvedOffset:X}; memoryAddend=0x{memoryAddend:X}; "
                    + $"fieldOffset=0x{fieldOffset:X}; accessSize={accessSize}; "
                    + $"declaringFieldsAtOffset={string.Join(",", declaringType.Fields.Where(candidate => candidate.BackingData?.FieldOffset == (int)fieldOffset).Select(candidate => candidate.Name))}");
            return false;
        }

        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
        long fieldSize;
        try
        {
            fieldSize = field.FieldType.IsValueType
                ? TypeSizes.UnboxedSize(field.FieldType, pointerSize)
                : pointerSize;
        }
        catch
        {
            return false;
        }

        if (fieldSize != accessSize)
        {
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_ITERATOR_FIELD_ADDRESS_REJECT_SIZE] method={method.FullName}; "
                    + $"use={useInstruction.Index}; field={field.DeclaringType.FullName}::{field.Name}; "
                    + $"fieldSize={fieldSize}; accessSize={accessSize}; fieldType={field.FieldType.FullName}");
            return false;
        }

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        if (method.ShouldTraceFfnovaSemantic)
            Console.WriteLine(
                $"[FFNOVA_ITERATOR_FIELD_ADDRESS_RESOLVED] method={method.FullName}; local={address.Name}; "
                + $"receiver={receiver.Name}; addressOffset=0x{offset:X}; field={field.DeclaringType.FullName}::{field.Name}; "
                + $"fieldOffset=0x{fieldOffset:X}; fieldType={field.FieldType.FullName}; accessSize={accessSize}; use={useInstruction.Index}");
        return true;
    }

    private static bool TryResolveArmV7ThisAddressAtUse(
        LocalVariable current,
        Block useBlock,
        int beforeIndex,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        TypeAnalysisContext declaringType,
        HashSet<(LocalVariable Local, Block Block, int BeforeIndex)> visiting,
        int depth,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;
        if (depth >= 64)
            return false;

        if (current.IsThis
            && ReferenceEquals(current.Type, declaringType)
            && IlGenerator.IsManagedReference(current.Type))
        {
            receiver = current;
            return true;
        }

        if (TryResolveArmV7ManagedReferenceRootAtUse(
                current, useBlock, beforeIndex, out _))
        {
            receiver = current;
            return true;
        }

        var state = (current, useBlock, beforeIndex);
        if (!visiting.Add(state))
        {
            // A loop-back edge is neutral only when another concrete incoming
            // path establishes the same address. The caller still requires at
            // least one non-cyclic definition to resolve.
            return true;
        }

        try
        {
            if (!TryFindReachingDefinitions(current, useBlock, beforeIndex, out var reachingDefinitions))
            {
                TracePreloadIteratorAddressFailure(
                    declaringType, current, useBlock, beforeIndex, "no-reaching-definition", definitions);
                return false;
            }

            LocalVariable? mergedReceiver = null;
            long? mergedOffset = null;
            foreach (var definition in reachingDefinitions)
            {
                if (!instructionLocations.TryGetValue(definition, out var definitionLocation))
                {
                    TracePreloadIteratorAddressFailure(
                        declaringType, current, useBlock, beforeIndex,
                        $"definition-has-no-block:{definition}", definitions);
                    return false;
                }

                if (!TryResolveArmV7ThisAddressDefinitionAtUse(
                        definition, definitionLocation.Block, definitionLocation.Index,
                        instructionLocations, definitions, declaringType, visiting, depth + 1,
                        out var candidateReceiver, out var candidateOffset))
                {
                    TracePreloadIteratorAddressFailure(
                        declaringType, current, useBlock, beforeIndex,
                        $"unresolved-definition:{definition}", definitions);
                    return false;
                }

                if (candidateReceiver == null)
                {
                    TracePreloadIteratorAddressFailure(
                        declaringType, current, useBlock, beforeIndex,
                        $"neutral-loop-definition:{definition}", definitions);
                    continue;
                }

                if (mergedReceiver != null
                    && (!ReferenceEquals(mergedReceiver, candidateReceiver)
                        || mergedOffset != candidateOffset))
                {
                    TracePreloadIteratorAddressFailure(
                        declaringType, current, useBlock, beforeIndex,
                        $"conflicting-receiver-or-offset:{definition};candidate={candidateReceiver.Name}+0x{candidateOffset:X};"
                        + $"merged={mergedReceiver.Name}+0x{mergedOffset:X}", definitions);
                    return false;
                }

                mergedReceiver ??= candidateReceiver;
                mergedOffset ??= candidateOffset;
            }

            if (mergedReceiver == null || mergedOffset == null)
            {
                TracePreloadIteratorAddressFailure(
                    declaringType, current, useBlock, beforeIndex,
                    $"no-concrete-reaching-address;reaching={string.Join(" || ", reachingDefinitions.Select(definition => definition.ToString()))}", definitions);
                return false;
            }

            receiver = mergedReceiver;
            offset = mergedOffset.Value;
            return true;
        }
        finally
        {
            visiting.Remove(state);
        }
    }

    internal static bool TryResolveArmV7ThisAddressFromUniqueDefinitions(
        LocalVariable address,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        TypeAnalysisContext declaringType,
        out LocalVariable receiver,
        out long offset)
    {
        // Stack-slot normalization can leave a stale loop-back Phi whose self
        // reference is carried only through Move/Phi aliases. Treat that pure
        // cycle as neutral, but require every concrete incoming path to agree on
        // the same this-relative receiver and offset. A cycle containing Add is
        // never neutral, because the address could change on each loop iteration.
        var uniqueDefinitions = BuildUniqueFieldAccessDefinitionMap(
            definitions.Values.SelectMany(definitionsForLocal => definitionsForLocal).ToArray());
        var visiting = new HashSet<LocalVariable>();

        if (!TryResolve(address, 0, allowMovePhiLoop: false,
                out var resolvedReceiver, out var resolvedOffset)
            || resolvedReceiver == null)
        {
            receiver = null!;
            offset = 0;
            return false;
        }

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        return true;

        bool TryResolve(
            LocalVariable current,
            int depth,
            bool allowMovePhiLoop,
            out LocalVariable? resolvedReceiver,
            out long resolvedOffset)
        {
            resolvedReceiver = null;
            resolvedOffset = 0;
            if (depth >= 32)
                return false;

            if (!visiting.Add(current))
                return allowMovePhiLoop;

            try
            {
                if (current.IsThis
                    && ReferenceEquals(current.Type, declaringType)
                    && IlGenerator.IsManagedReference(current.Type))
                {
                    resolvedReceiver = current;
                    return true;
                }

                if (!current.IsThis
                    && current.Type is { } currentType
                    && !currentType.IsValueType
                    && IlGenerator.IsManagedReference(currentType)
                    && definitions.TryGetValue(current, out var rootDefinitions)
                    && rootDefinitions.Length > 0
                    && rootDefinitions.All(IsArmV7ManagedReferenceRootDefinition))
                {
                    resolvedReceiver = current;
                    return true;
                }

                if (!uniqueDefinitions.TryGetValue(current, out var definition))
                    return false;
                if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                {
                    if (!source.IsThis
                        && source.Type is { } sourceType
                        && !sourceType.IsValueType
                        && IlGenerator.IsManagedReference(sourceType)
                        && definitions.TryGetValue(source, out var sourceDefinitions)
                        && sourceDefinitions.Length > 0
                        && sourceDefinitions.All(IsArmV7ManagedReferenceRootDefinition))
                    {
                        resolvedReceiver = source;
                        resolvedOffset = 0;
                        return true;
                    }

                    return TryResolve(source, depth + 1, allowMovePhiLoop: true,
                        out resolvedReceiver, out resolvedOffset);
                }

                if (definition is { OpCode: OpCode.Phi, Operands.Count: > 1 })
                {
                    LocalVariable? commonReceiver = null;
                    long? commonOffset = null;
                    for (var i = 1; i < definition.Operands.Count; i++)
                    {
                        if (definition.Operands[i] is not LocalVariable incoming
                            || !TryResolve(incoming, depth + 1, allowMovePhiLoop: true,
                                out var incomingReceiver, out var incomingOffset))
                            return false;

                        // A repeated Move/Phi alias may be the loop-carried value
                        // itself. It is neutral only when other concrete inputs
                        // establish a unique address; unknown inputs are rejected.
                        if (incomingReceiver == null)
                            continue;

                        if (commonReceiver != null
                            && (!ReferenceEquals(commonReceiver, incomingReceiver)
                                || commonOffset != incomingOffset))
                            return false;

                        commonReceiver ??= incomingReceiver;
                        commonOffset ??= incomingOffset;
                    }

                    if (commonReceiver == null || commonOffset == null)
                        return true;

                    resolvedReceiver = commonReceiver;
                    resolvedOffset = commonOffset.Value;
                    return true;
                }

                if (definition is not
                        {
                            OpCode: OpCode.Add,
                            OperandWidth: 32,
                            Operands: [_, LocalVariable baseAddress, var immediateOperand]
                        }
                    || !TryResolveArmV7ImmediateOperand(immediateOperand, definitions, out var addend))
                    return false;

                LocalVariable? baseReceiver;
                long parentOffset;
                if (baseAddress.Type is { } baseType
                    && !baseType.IsValueType
                    && IlGenerator.IsManagedReference(baseType)
                    && definitions.TryGetValue(baseAddress, out var baseDefinitions)
                    && baseDefinitions.Length > 0
                    && baseDefinitions.All(IsArmV7ManagedReferenceRootDefinition))
                {
                    baseReceiver = baseAddress;
                    parentOffset = 0;
                }
                else if (!TryResolve(baseAddress, depth + 1, allowMovePhiLoop: false,
                             out baseReceiver, out parentOffset)
                         || baseReceiver == null)
                {
                    return false;
                }

                var totalOffset = checked(parentOffset + addend);
                if (totalOffset is < 0 or > int.MaxValue)
                    return false;

                resolvedReceiver = baseReceiver;
                resolvedOffset = totalOffset;
                return true;
            }
            catch (OverflowException)
            {
                return false;
            }
            finally
            {
                visiting.Remove(current);
            }
        }
    }

    private static void TracePreloadIteratorAddressFailure(
        TypeAnalysisContext declaringType,
        LocalVariable local,
        Block block,
        int beforeIndex,
        string reason,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions)
    {
        if (!string.Equals(
                Environment.GetEnvironmentVariable("MC2IL_FFNOVA_SEMANTIC_TRACE"),
                "1", StringComparison.Ordinal)
            || !declaringType.FullName.Contains("<LoadPreloadResource>c__Iterator2", StringComparison.Ordinal)
            || !(string.Equals(local.Register.Name, "r6", StringComparison.Ordinal)
                || local.Register.Name.StartsWith("r6_", StringComparison.Ordinal)
                || local.Register.Name.StartsWith("stack_-2C", StringComparison.Ordinal)))
            return;

        var allDefinitions = definitions.TryGetValue(local, out var found)
            ? string.Join(" || ", found.Select(definition =>
                $"{definition} [width={definition.OperandWidth?.ToString() ?? "<null>"}; access={definition.MemoryAccessSize?.ToString() ?? "<null>"}]"))
            : "<none>";
        var predecessorDetails = string.Join(" || ", block.Predecessors.Select(predecessor =>
            $"B{predecessor.ID}[succ={string.Join(",", predecessor.Successors.Select(successor => successor.ID))}]"
            + $"{{{string.Join(" || ", predecessor.Instructions.Select(instruction => instruction.ToString()))}}}"));
        Console.Error.WriteLine(
            $"[FFNOVA_PRELOAD_ADDRESS_RESOLUTION_TRACE] local={local.Name}; register={local.Register.Name}; "
            + $"type={local.Type?.FullName ?? "<null>"}; block=B{block.ID}; before={beforeIndex}; reason={reason}; "
            + $"pred=[{string.Join(",", block.Predecessors.Select(predecessor => predecessor.ID))}]; "
            + $"predecessorDetails={predecessorDetails}; allDefinitions={allDefinitions}");
    }

    private static bool TryFindReachingDefinitions(
        LocalVariable local,
        Block useBlock,
        int beforeIndex,
        out Instruction[] reachingDefinitions)
    {
        var found = new HashSet<Instruction>();
        var visited = new HashSet<(Block Block, int BeforeIndex)>();
        var pending = new Stack<(Block Block, int BeforeIndex)>();
        pending.Push((useBlock, beforeIndex));
        var unresolvedEntryPath = false;

        while (pending.Count > 0)
        {
            var (block, limit) = pending.Pop();
            if (!visited.Add((block, limit)))
                continue;

            Instruction? definition = null;
            for (var index = Math.Min(limit, block.Instructions.Count) - 1; index >= 0; index--)
            {
                var candidate = block.Instructions[index];
                if (ReferenceEquals(candidate.Destination, local))
                {
                    definition = candidate;
                    break;
                }
            }

            if (definition != null)
            {
                found.Add(definition);
                continue;
            }

            if (block.Predecessors.Count == 0)
            {
                unresolvedEntryPath = true;
                continue;
            }

            foreach (var predecessor in block.Predecessors)
                pending.Push((predecessor, predecessor.Instructions.Count));
        }

        reachingDefinitions = found.ToArray();
        return reachingDefinitions.Length > 0 && !unresolvedEntryPath;
    }

    private static bool TryResolveArmV7ThisAddressDefinitionAtUse(
        Instruction definition,
        Block definitionBlock,
        int definitionIndex,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        TypeAnalysisContext declaringType,
        HashSet<(LocalVariable Local, Block Block, int BeforeIndex)> visiting,
        int depth,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;

        if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
        {
            if (TryResolveArmV7ManagedReferenceRootAtUse(
                    source, definitionBlock, definitionIndex, out _))
            {
                receiver = source;
                offset = 0;
                return true;
            }

            return TryResolveArmV7ThisAddressAtUse(
                source, definitionBlock, definitionIndex, instructionLocations,
                definitions, declaringType, visiting, depth + 1, out receiver, out offset);
        }

        if (definition.OpCode == OpCode.Phi)
        {
            // Phi operands are ordered exactly like the predecessor list:
            // operand 0 is the destination and operand i+1 is the value
            // arriving from predecessor i. Resolve each value at the end
            // of its own predecessor, not at the Phi block, so stack slots
            // reused by different branches retain their true per-edge value.
            if (definition.Operands.Count < 2)
                return false;

            // Some ARMv7 iterator PHIs are retained after CFG simplification has
            // removed predecessor blocks. Their operand list is then longer than
            // the current predecessor list, so positional edge resolution is no
            // longer valid. In that case, accept the PHI only if every unique SSA
            // definition converges to the exact same this-relative field address.
            // This is deliberately stricter than choosing one surviving edge:
            // ambiguous, duplicated or conflicting definitions still reject.
            if (definition.Operands.Count != definitionBlock.Predecessors.Count + 1)
            {
                if (definition.Destination is not LocalVariable phiDestination
                    || !TryResolveArmV7ThisAddressFromUniqueDefinitions(
                        phiDestination, definitions, declaringType,
                        out var phiReceiver, out var phiOffset)
                    || phiReceiver == null)
                    return false;

                receiver = phiReceiver;
                offset = phiOffset;
                return true;
            }

            LocalVariable? mergedReceiver = null;
            long? mergedOffset = null;
            for (var operandIndex = 1; operandIndex < definition.Operands.Count; operandIndex++)
            {
                if (definition.Operands[operandIndex] is not LocalVariable incoming)
                    return false;

                var predecessor = definitionBlock.Predecessors[operandIndex - 1];
                if (!TryResolveArmV7ThisAddressAtUse(
                        incoming, predecessor, predecessor.Instructions.Count,
                        instructionLocations, definitions, declaringType, visiting,
                        depth + 1, out var incomingReceiver, out var incomingOffset))
                    return false;

                // Loop-carried self references are neutral. A concrete incoming
                // path must still establish a unique iterator receiver and offset.
                if (incomingReceiver == null)
                    continue;

                if (mergedReceiver != null
                    && (!ReferenceEquals(mergedReceiver, incomingReceiver)
                        || mergedOffset != incomingOffset))
                    return false;

                mergedReceiver ??= incomingReceiver;
                mergedOffset ??= incomingOffset;
            }

            if (mergedReceiver == null || mergedOffset == null)
                return false;

            receiver = mergedReceiver;
            offset = mergedOffset.Value;
            return true;
        }

        if (definition is not
                { OpCode: OpCode.Add, OperandWidth: 32,
                    Operands: [_, LocalVariable baseAddress, var immediateOperand] }
            || !TryResolveArmV7ImmediateOperand(immediateOperand, definitions, out var addend))
            return false;

        LocalVariable baseReceiver;
        long parentOffset;
        if (TryResolveArmV7ManagedReferenceRootAtUse(
                baseAddress, definitionBlock, definitionIndex, out _))
        {
            baseReceiver = baseAddress;
            parentOffset = 0;
        }
        else if (!TryResolveArmV7ThisAddressAtUse(
                     baseAddress, definitionBlock, definitionIndex, instructionLocations,
                     definitions, declaringType, visiting, depth + 1,
                     out baseReceiver, out parentOffset))
        {
            return false;
        }

        if (baseReceiver == null)
            return true;

        try
        {
            var resolvedOffset = checked(parentOffset + addend);
            if (resolvedOffset is < 0 or > int.MaxValue)
                return false;

            receiver = baseReceiver;
            offset = resolvedOffset;
            return true;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private static bool TryResolveArmV7ImmediateOperand(
        IOperand? operand,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        out long value)
    {
        var visited = new HashSet<LocalVariable>();
        for (var depth = 0; depth < 16; depth++)
        {
            if (operand is Immediate immediate)
            {
                value = immediate.Value;
                return true;
            }

            if (operand is not LocalVariable local
                || !visited.Add(local)
                || !definitions.TryGetValue(local, out var localDefinitions)
                || localDefinitions.Length != 1
                || localDefinitions[0] is not
                    { OpCode: OpCode.Move, Operands: [_, var source] })
                break;

            operand = source;
        }

        value = 0;
        return false;
    }

    internal static bool TryResolveArmV7ThisAddressWithEntryRegister(
        LocalVariable address,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        TypeAnalysisContext declaringType,
        string allowedEntryRegisterName,
        out LocalVariable receiver,
        out long offset,
        out bool usedEntryRegister)
    {
        receiver = null!;
        offset = 0;
        usedEntryRegister = false;
        var sawEntryRegister = false;
        var visiting = new HashSet<LocalVariable>();

        var resolvedSuccessfully = TryResolve(address, 0, out var resolvedReceiver, out var resolvedOffset);
        usedEntryRegister = sawEntryRegister;
        if (!resolvedSuccessfully || resolvedReceiver == null || !sawEntryRegister)
            return false;

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        return true;

        bool TryResolve(
            LocalVariable current,
            int depth,
            out LocalVariable? resolved,
            out long resolvedOffset)
        {
            resolved = null;
            resolvedOffset = 0;
            if (depth >= 32 || !visiting.Add(current))
                return false;

            try
            {
                if (current.IsThis
                    && ReferenceEquals(current.Type, declaringType)
                    && IlGenerator.IsManagedReference(current.Type))
                {
                    resolved = current;
                    return true;
                }

                // This is not a general unknown-value escape hatch. Only the
                // unversioned entry value of the caller-approved callee-saved
                // register can be neutral, and only inside a Phi whose other
                // concrete incoming values agree on one this-relative address.
                if (current.Register.Name == allowedEntryRegisterName
                    && current.Register.Version == -1
                    && !definitions.ContainsKey(current))
                {
                    sawEntryRegister = true;
                    return true;
                }

                if (!definitions.TryGetValue(current, out var localDefinitions)
                    || localDefinitions.Length != 1)
                    return false;

                var definition = localDefinitions[0];
                if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                    return TryResolve(source, depth + 1, out resolved, out resolvedOffset);

                if (definition.OpCode == OpCode.Phi && definition.Operands.Count > 1)
                {
                    LocalVariable? mergedReceiver = null;
                    long? mergedOffset = null;
                    for (var i = 1; i < definition.Operands.Count; i++)
                    {
                        if (definition.Operands[i] is not LocalVariable incoming
                            || !TryResolve(incoming, depth + 1, out var incomingReceiver, out var incomingOffset))
                            return false;

                        if (incomingReceiver == null)
                            continue;

                        if (mergedReceiver != null
                            && (!ReferenceEquals(mergedReceiver, incomingReceiver)
                                || mergedOffset != incomingOffset))
                            return false;

                        mergedReceiver ??= incomingReceiver;
                        mergedOffset ??= incomingOffset;
                    }

                    if (mergedReceiver == null || mergedOffset == null)
                        return false;

                    resolved = mergedReceiver;
                    resolvedOffset = mergedOffset.Value;
                    return true;
                }

                if (definition is not
                        {
                            OpCode: OpCode.Add,
                            OperandWidth: 32,
                            Operands: [_, LocalVariable baseAddress, var immediateOperand]
                        }
                    || !TryResolve(baseAddress, depth + 1, out var baseReceiver, out var parentOffset)
                    || baseReceiver == null
                    || !TryResolveArmV7ImmediateOperand(immediateOperand, definitions, out var addend))
                    return false;

                var totalOffset = checked(parentOffset + addend);
                if (totalOffset is < 0 or > int.MaxValue)
                    return false;

                resolved = baseReceiver;
                resolvedOffset = totalOffset;
                return true;
            }
            catch (OverflowException)
            {
                return false;
            }
            finally
            {
                visiting.Remove(current);
            }
        }
    }

    private static bool TryResolveArmV7LoadAndRunPendingTypeAddress(
        MethodAnalysisContext method,
        LocalVariable address,
        Block useBlock,
        int useIndex,
        List<Instruction> instructions,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;
        if (method.UnderlyingPointer != 0x01F639E8
            || method.FullName != "GCommon.GameEngine::LoadAndRun"
            || method.AppContext.InstructionSet is not ArmV7InstructionSet
            || method.AppContext.MetadataVersion != 24.1f
            || method.AppContext.Binary.PointerSizeBytes != 4
            || address.Register.Name != "sl"
            || useIndex < 0
            || method.DeclaringType?.FullName != "GCommon.GameEngine")
            return false;

        var visiting = new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>();
        var proofs = new List<string>();
        if (!ResolveAtUse(address, useBlock, useIndex, 0, out var resolvedReceiver, out var resolvedOffset)
            || resolvedReceiver == null
            || resolvedOffset != 0x18)
        {
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_LOAD_AND_RUN_PHI_ADDRESS_REJECTED] local={address.Name}; "
                    + $"block=B{useBlock.ID}; useIndex={useIndex}; proofs={string.Join(" | ", proofs)}");
            return false;
        }

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        if (method.ShouldTraceFfnovaSemantic)
            Console.Error.WriteLine(
                $"[FFNOVA_LOAD_AND_RUN_PHI_ADDRESS_PROVEN] local={address.Name}; "
                + $"receiver={receiver.Name}; offset=0x{offset:X}; "
                + $"block=B{useBlock.ID}; useIndex={useIndex}; proofs={string.Join(" | ", proofs)}");
        return true;

        bool ResolveAtUse(
            LocalVariable current,
            Block currentUseBlock,
            int beforeIndex,
            int depth,
            out LocalVariable? resolvedBase,
            out long resolvedOffset)
        {
            resolvedBase = null;
            resolvedOffset = 0;
            if (depth >= 64)
                return false;

            if (current.IsThis
                && ReferenceEquals(current.Type, method.DeclaringType)
                && IlGenerator.IsManagedReference(current.Type))
            {
                resolvedBase = current;
                return true;
            }

            var state = (current, currentUseBlock, beforeIndex);
            if (!visiting.Add(state))
                return true;

            try
            {
                if (!TryFindReachingDefinitions(current, currentUseBlock, beforeIndex, out var reachingDefinitions))
                    return false;

                LocalVariable? mergedReceiver = null;
                long? mergedOffset = null;
                foreach (var definition in reachingDefinitions)
                {
                    if (!instructionLocations.TryGetValue(definition, out var definitionLocation))
                        return false;

                    if (definition.OpCode == OpCode.Phi)
                    {
                        var phiBlock = definitionLocation.Block;
                        if (definition.Destination is not LocalVariable phiDestination
                            || phiDestination.Register.Name != "sl"
                            || definition.Operands.Count != phiBlock.Predecessors.Count + 1)
                            return false;

                        for (var operandIndex = 1; operandIndex < definition.Operands.Count; operandIndex++)
                        {
                            if (definition.Operands[operandIndex] is not LocalVariable incoming)
                                return false;

                            var predecessor = phiBlock.Predecessors[operandIndex - 1];
                            if (IsProvenEarlyReturnPhiInput(
                                    definition, phiBlock, predecessor, incoming, currentUseBlock))
                            {
                                proofs.Add(
                                    $"skipped={incoming.Name}; phi={phiDestination.Name}; "
                                    + $"edge=B{predecessor.ID}->B{phiBlock.ID}; "
                                    + "EnableRunNewGameWhenLoading==false; earlyReturnCannotReachRead=true");
                                continue;
                            }

                            if (!ResolveAtUse(
                                    incoming, predecessor, predecessor.Instructions.Count, depth + 1,
                                    out var incomingReceiver, out var incomingOffset))
                                return false;

                            if (incomingReceiver == null)
                                continue;

                            if (mergedReceiver != null
                                && (!ReferenceEquals(mergedReceiver, incomingReceiver)
                                    || mergedOffset != incomingOffset))
                                return false;

                            mergedReceiver ??= incomingReceiver;
                            mergedOffset ??= incomingOffset;
                        }
                    }
                    else if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                    {
                        if (!ResolveAtUse(
                                source, definitionLocation.Block, definitionLocation.Index, depth + 1,
                                out var sourceReceiver, out var sourceOffset))
                            return false;

                        if (sourceReceiver == null)
                            continue;

                        if (mergedReceiver != null
                            && (!ReferenceEquals(mergedReceiver, sourceReceiver)
                                || mergedOffset != sourceOffset))
                            return false;

                        mergedReceiver ??= sourceReceiver;
                        mergedOffset ??= sourceOffset;
                    }
                    else if (definition is
                             { OpCode: OpCode.Add, OperandWidth: 32,
                                 Operands: [_, LocalVariable baseAddress, var immediateOperand] })
                    {
                        if (!ResolveAtUse(
                                baseAddress, definitionLocation.Block, definitionLocation.Index, depth + 1,
                                out var baseReceiver, out var parentOffset)
                            || !TryResolveArmV7ImmediateOperand(immediateOperand, definitions, out var addend))
                            return false;

                        if (baseReceiver == null)
                            continue;

                        long addOffset;
                        try
                        {
                            addOffset = checked(parentOffset + addend);
                        }
                        catch (OverflowException)
                        {
                            return false;
                        }

                        if (addOffset is < 0 or > int.MaxValue)
                            return false;

                        if (mergedReceiver != null
                            && (!ReferenceEquals(mergedReceiver, baseReceiver)
                                || mergedOffset != addOffset))
                            return false;

                        mergedReceiver ??= baseReceiver;
                        mergedOffset ??= addOffset;
                    }
                    else
                    {
                        return false;
                    }
                }

                if (mergedReceiver == null || mergedOffset == null)
                    return false;

                resolvedBase = mergedReceiver;
                resolvedOffset = mergedOffset.Value;
                return true;
            }
            finally
            {
                visiting.Remove(state);
            }
        }

        bool IsProvenEarlyReturnPhiInput(
            Instruction valuePhi,
            Block phiBlock,
            Block predecessor,
            LocalVariable incomingValue,
            Block readBlock)
        {
            if (method.UnderlyingPointer != 0x01F639E8
                || method.FullName != "GCommon.GameEngine::LoadAndRun"
                || valuePhi.Destination is not LocalVariable valueDestination
                || valueDestination.Register.Name != "sl"
                || incomingValue.Register.Name != "sl"
                || incomingValue.Register.Version != -1
                || definitions.ContainsKey(incomingValue)
                || valuePhi.Operands.Count != phiBlock.Predecessors.Count + 1)
                return false;

            var predecessorIndex = phiBlock.Predecessors.IndexOf(predecessor);
            if (predecessorIndex < 0
                || !ReferenceEquals(valuePhi.Operands[predecessorIndex + 1], incomingValue)
                || predecessor.Instructions.LastOrDefault() is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block edgeTarget, LocalVariable edgeCondition] }
                || !ReferenceEquals(edgeTarget, phiBlock)
                || !TryGetEnableFlagZeroPredicate(edgeCondition, out var edgeEnableField, out var edgeTrueMeansZero)
                || !edgeTrueMeansZero
                || phiBlock.Instructions.LastOrDefault() is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block earlyReturnTarget, LocalVariable earlyReturnCondition] }
                || !TryFindPhiForDestination(phiBlock, earlyReturnCondition, out var conditionPhi)
                || conditionPhi.Operands.Count != phiBlock.Predecessors.Count + 1
                || conditionPhi.Operands[predecessorIndex + 1] is not LocalVariable conditionIncoming
                || !TryGetEnableFlagZeroPredicate(conditionIncoming, out var conditionEnableField, out var conditionTrueMeansZero)
                || !conditionTrueMeansZero
                || conditionEnableField.Field.Name != "EnableRunNewGameWhenLoading"
                || !ReferenceEquals(edgeEnableField.Field, conditionEnableField.Field)
                || CanReachBlock(earlyReturnTarget, readBlock))
                return false;

            proofs.Add(
                $"early-return-edge=B{predecessor.ID}->B{phiBlock.ID}->B{earlyReturnTarget.ID}; "
                + $"field={conditionEnableField.Field.DeclaringType.FullName}::{conditionEnableField.Field.Name}; "
                + "readBlockUnreachable=true");
            return true;
        }

        bool TryFindPhiForDestination(Block block, LocalVariable destination, out Instruction phi)
        {
            var matches = block.Instructions.Where(candidate =>
                candidate.OpCode == OpCode.Phi
                && ReferenceEquals(candidate.Destination, destination)).ToArray();
            if (matches.Length != 1)
            {
                phi = null!;
                return false;
            }

            phi = matches[0];
            return true;
        }

        bool TryGetEnableFlagZeroPredicate(
            LocalVariable expression,
            out FieldReference enableField,
            out bool trueMeansZero)
        {
            return Evaluate(expression, false, new HashSet<LocalVariable>(), out enableField, out trueMeansZero);

            bool Evaluate(
                LocalVariable current,
                bool inverted,
                HashSet<LocalVariable> seen,
                out FieldReference field,
                out bool resultTrueMeansZero)
            {
                field = null!;
                resultTrueMeansZero = false;
                if (!seen.Add(current)
                    || !TryGetUniqueDefinition(current, out var producer))
                    return false;

                if (producer is { OpCode: OpCode.Not, Operands: [_, LocalVariable notSource] })
                    return Evaluate(notSource, !inverted, seen, out field, out resultTrueMeansZero);

                if (producer is { OpCode: OpCode.Move, Operands: [_, LocalVariable moveSource] })
                    return Evaluate(moveSource, inverted, seen, out field, out resultTrueMeansZero);

                if (producer is { OpCode: OpCode.Move, Operands: [_, FieldReference fieldSource] })
                {
                    if (fieldSource.Field.Name != "EnableRunNewGameWhenLoading"
                        || fieldSource.Field.FieldType.FullName != "System.Boolean")
                        return false;
                    field = fieldSource;
                    resultTrueMeansZero = inverted;
                    return true;
                }

                if (producer is not
                    {
                        OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                        Operands: [_, var leftOperand, var rightOperand]
                    })
                    return false;

                IOperand? fieldOperand = null;
                if (leftOperand is Immediate { Value: 0 })
                    fieldOperand = rightOperand;
                else if (rightOperand is Immediate { Value: 0 })
                    fieldOperand = leftOperand;
                if (fieldOperand is not LocalVariable fieldValue
                    || !TryResolveBooleanFieldValue(fieldValue, new HashSet<LocalVariable>(), out var comparisonField)
                    || comparisonField.Field.Name != "EnableRunNewGameWhenLoading"
                    || comparisonField.Field.FieldType.FullName != "System.Boolean")
                    return false;

                field = comparisonField;
                resultTrueMeansZero = producer.OpCode == OpCode.CheckEqual;
                if (inverted)
                    resultTrueMeansZero = !resultTrueMeansZero;
                return true;
            }
        }

        bool TryResolveBooleanFieldValue(
            LocalVariable value,
            HashSet<LocalVariable> seen,
            out FieldReference field)
        {
            field = null!;
            if (!seen.Add(value) || !TryGetUniqueDefinition(value, out var producer))
                return false;

            if (producer is { OpCode: OpCode.Move, Operands: [_, FieldReference fieldSource] }
                && fieldSource.Field.FieldType.FullName == "System.Boolean")
            {
                field = fieldSource;
                return true;
            }

            if (producer is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                return TryResolveBooleanFieldValue(source, seen, out field);

            return false;
        }

        bool TryGetUniqueDefinition(LocalVariable local, out Instruction definition)
        {
            if (!definitions.TryGetValue(local, out var localDefinitions)
                || localDefinitions.Length != 1)
            {
                definition = null!;
                return false;
            }

            definition = localDefinitions[0];
            return true;
        }

        bool CanReachBlock(Block start, Block target)
        {
            var visited = new HashSet<Block>();
            var pending = new Queue<Block>();
            pending.Enqueue(start);
            while (pending.Count > 0)
            {
                var current = pending.Dequeue();
                if (!visited.Add(current))
                    continue;
                if (ReferenceEquals(current, target))
                    return true;
                foreach (var successor in current.Successors)
                    pending.Enqueue(successor);
            }

            return false;
        }
    }

    private static bool TryResolveArmV7LoadAndRunFieldAddress(
        MethodAnalysisContext method,
        Instruction useInstruction,
        LocalVariable address,
        IReadOnlyDictionary<LocalVariable, Instruction[]> definitions,
        IReadOnlyDictionary<Instruction, (Block Block, int Index)> instructionLocations,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;

        // In the original ARMv7 LoadAndRun(Type) body, the address formed from
        // this + 0x18 is dereferenced as UInt32 before it is stored in an
        // object[] for UIModelManager.SceneChange. The native field is the
        // managed Type field m_PendingGameType. Both control-flow arms assign
        // the same this-relative address, so resolve reaching definitions at
        // this exact load instead of requiring one global SSA definition.
        if (method.Name != "LoadAndRun"
            || method.DeclaringType?.FullName != "GCommon.GameEngine")
            return false;

        var declaringType = method.DeclaringType;
        LocalVariable resolvedReceiver = null!;
        long resolvedOffset = 0;
        var addressResolved = instructionLocations.TryGetValue(useInstruction, out var useLocation)
            && TryResolveArmV7ThisAddressAtUse(
                address, useLocation.Block, useLocation.Index, instructionLocations,
                definitions, declaringType,
                new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                0, out resolvedReceiver, out resolvedOffset);

        // Original 1.62.2 ARMv7 instruction 0x01F63C9C is LDR r7,[sl].
        // Its reaching Phi merges:
        //   - ADD sl,this,#24 on the non-loading path;
        //   - the write-back result of LDRNE r6,[sl,#24]! on the loading path.
        // The lifter preserves the second path as an unversioned entry sl Phi
        // operand, so the normal SSA address resolver rejects the otherwise
        // identical this+0x18 values. Permit that one entry register only for
        // this exact method/load, and only when every concrete incoming arm
        // independently proves the same this-relative field address.
        if ((!addressResolved || resolvedOffset != 0x18)
            && method.UnderlyingPointer == 0x01F639E8
            && method.Parameters.Count == 4
            && method.Parameters[0].ParameterType.FullName == "System.Type"
            && useInstruction.Index == 310
            && address.Register.Name == "sl"
            && address.Register.Version >= 0
            && useInstruction is
            {
                OpCode: OpCode.Move,
                OperandWidth: 32,
                MemoryAccessSize: 4,
                Operands:
                [
                    LocalVariable,
                    MemoryOperand
                    {
                        Base: LocalVariable loadBase,
                        Index: null,
                        Scale: 0,
                        Addend: 0
                    }
                ]
            }
            && ReferenceEquals(loadBase, address)
            && instructionLocations.TryGetValue(useInstruction, out var pendingTypeUseLocation)
            && TryResolveArmV7LoadAndRunPendingTypeAddress(
                method, address, pendingTypeUseLocation.Block, pendingTypeUseLocation.Index,
                method.ControlFlowGraph!.Instructions, instructionLocations, definitions,
                out var entryReceiver, out var entryOffset)
            && entryReceiver.IsThis
            && entryOffset == 0x18)
        {
            resolvedReceiver = entryReceiver;
            resolvedOffset = entryOffset;
            addressResolved = true;
            if (method.ShouldTraceFfnovaSemantic)
                Console.Error.WriteLine(
                    $"[FFNOVA_LOAD_AND_RUN_ENTRY_SL_FIELD_ADDRESS_PROVEN] method={method.FullName}; "
                    + $"use={useInstruction.Index}; base={address.Name}; receiver={entryReceiver.Name}; "
                    + "field=m_PendingGameType@0x18; neutralEntryRegister=sl");
        }

        if (!addressResolved
            || resolvedReceiver == null
            || resolvedOffset is < 0 or > int.MaxValue)
        {
            if (method.ShouldTraceFfnovaSemantic
                && method.UnderlyingPointer == 0x01F639E8
                && method.FullName == "GCommon.GameEngine::LoadAndRun")
                Console.WriteLine(
                    $"[FFNOVA_LOAD_AND_RUN_FIELD_ADDRESS_REJECTED] method={method.FullName}; "
                    + $"address={address.Name}; use={useInstruction.Index}; "
                    + $"definitions={(definitions.TryGetValue(address, out var found) ? found.Length : 0)}");
            return false;
        }
        var field = FindUniqueInstanceFieldAtOffset(declaringType, (int)resolvedOffset);
        if (field is not
            {
                Name: "m_PendingGameType",
                IsStatic: false,
                FieldType.FullName: "System.Type"
            })
            return false;

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        if (method.ShouldTraceFfnovaSemantic)
            Console.WriteLine(
                $"[FFNOVA_LOAD_AND_RUN_FIELD_ADDRESS] method={method.FullName}; "
                + $"address={address.Name}; receiver={receiver.Name}; "
                + $"field={field.Name}@0x{field.Offset:X}; type={field.FieldType.FullName}");
        return true;
    }

    private static bool TryResolveArmV7LoadGameProcessFieldAddress(
        MethodAnalysisContext method,
        LocalVariable address,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;

        // This exact state-machine field is the source of the two remaining
        // ResourceID box calls in LoadGameProcess::MoveNext. Native code forms
        // its address as this + 0x20 - 0x14. Recover only the unique metadata
        // field at +0x0C, and only when it is the declared ResourceID[] field.
        if (method.Name != "MoveNext"
            || method.DeclaringType?.FullName != "GCommon.GameEngine+<LoadGameProcess>c__Iterator3")
            return false;

        // Keep this exact iterator's field-address diagnostics enabled independently
        // of the broader semantic trace switch. The input ELF establishes this
        // path as this+0x20-0x14 == this+0x0C.
        var fields = method.DeclaringType.Fields
            .Where(candidate => candidate.Name is "<sceneList>__0" or "<i>__1")
            .ToArray();
        var resolved = TryResolveArmV7ThisAddress(
            address, definitions, method.DeclaringType, new HashSet<LocalVariable>(),
            0, out var resolvedReceiver, out var resolvedOffset);
        Console.WriteLine(
            $"[FFNOVA_ITERATOR_FIELD_DIAG] local={address.Name}; resolved={resolved}; "
            + $"offset=0x{resolvedOffset:X}; definitions="
            + $"{string.Join(" || ", definitions.TryGetValue(address, out var def) ? new[] { def.ToString() } : Array.Empty<string>())}; "
            + $"fields={string.Join(" || ", fields.Select(field => $"{field.Name}@0x{field.Offset:X}:{field.FieldType.FullName}:static={field.IsStatic}"))}");

        if (!resolved)
            return false;

        var field = resolvedOffset is >= 0 and <= int.MaxValue
            ? FindUniqueInstanceFieldAtOffset(method.DeclaringType, (int)resolvedOffset)
            : null;
        var isSceneList = resolvedOffset == 0x0C
            && field is { Name: "<sceneList>__0", IsStatic: false,
                FieldType: SzArrayTypeAnalysisContext { ElementType.FullName: "GCommon.ResourceID" } };
        var isSceneIndex = resolvedOffset == 0x20
            && field is { Name: "<i>__1", IsStatic: false, FieldType.FullName: "System.Int32" };
        if (!isSceneList && !isSceneIndex)
            return false;

        receiver = resolvedReceiver;
        offset = resolvedOffset;
        return true;
    }

    private static bool TryResolveArmV7ThisAddress(
        LocalVariable current,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        TypeAnalysisContext declaringType,
        HashSet<LocalVariable> visiting,
        int depth,
        out LocalVariable receiver,
        out long offset)
    {
        receiver = null!;
        offset = 0;
        if (depth >= 16)
            return false;

        // A cycle encountered while evaluating a Phi is a loop back-edge, not
        // an independent proof of an address. Propagate a neutral null-receiver
        // result so the containing Phi can ignore that edge only when another
        // concrete incoming path proves the same this-relative value.
        if (!visiting.Add(current))
            return true;

        try
        {
            if (current.IsThis
                && ReferenceEquals(current.Type, declaringType)
                && IlGenerator.IsManagedReference(current.Type))
            {
                receiver = current;
                return true;
            }

            if (!definitions.TryGetValue(current, out var definition)
                || definition.Destination is not LocalVariable destination
                || !ReferenceEquals(destination, current))
                return false;

            if (definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                return TryResolveArmV7ThisAddress(
                    source, definitions, declaringType, visiting, depth + 1,
                    out receiver, out offset);

            // IL2CPP loop latches can form mutually recursive Phi nodes. Accept
            // a cycle only as a neutral back-edge and only if at least one
            // non-cyclic incoming value proves the same receiver and offset.
            // Every other concrete path must agree exactly; an unknown or
            // divergent path rejects the whole Phi.
            if (definition.OpCode == OpCode.Phi && definition.Operands.Count > 1)
            {
                LocalVariable? mergedReceiver = null;
                long? mergedOffset = null;
                for (var operandIndex = 1; operandIndex < definition.Operands.Count; operandIndex++)
                {
                    if (definition.Operands[operandIndex] is not LocalVariable incoming
                        || !TryResolveArmV7ThisAddress(
                            incoming, definitions, declaringType, visiting,
                            depth + 1, out var incomingReceiver, out var incomingOffset))
                        return false;

                    if (incomingReceiver == null)
                    {
                        continue;
                    }

                    if (mergedReceiver != null
                        && (!ReferenceEquals(mergedReceiver, incomingReceiver)
                            || mergedOffset != incomingOffset))
                        return false;

                    mergedReceiver ??= incomingReceiver;
                    mergedOffset ??= incomingOffset;
                }

                if (mergedReceiver == null || mergedOffset == null)
                    return false;

                receiver = mergedReceiver;
                offset = mergedOffset.Value;
                return true;
            }

            if (definition is not { OpCode: OpCode.Add, OperandWidth: 32,
                    Operands: [_, LocalVariable baseAddress, var immediateOperand] }
                || !TryResolveImmediateOperand(immediateOperand, definitions, out var addend)
                || addend is < int.MinValue or > int.MaxValue
                || !TryResolveArmV7ThisAddress(
                    baseAddress, definitions, declaringType, visiting, depth + 1,
                    out var baseReceiver, out var parentOffset))
                return false;

            if (baseReceiver == null)
                return true;

            receiver = baseReceiver;
            offset = checked(parentOffset + addend);
            if (offset is < 0 or > int.MaxValue)
            {
                receiver = null!;
                offset = 0;
                return false;
            }

            return true;
        }
        catch (OverflowException)
        {
            receiver = null!;
            offset = 0;
            return false;
        }
        finally
        {
            visiting.Remove(current);
        }
    }

    internal static bool TryFoldStaticFieldStorageIndex(
        MemoryOperand memory,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out MemoryOperand foldedMemory)
    {
        foldedMemory = memory;
        if (memory.Base is not LocalVariable { Type: StaticFieldStorageTypeAnalysisContext }
            || memory.Index == null
            || memory.Scale is < 0 or > 1
            || !TryResolveImmediateOperand(memory.Index, definitions, out var indexValue)
            || indexValue < 0)
            return false;

        try
        {
            foldedMemory.Addend = checked(memory.Addend + indexValue);
            foldedMemory.Index = null;
            foldedMemory.Scale = 0;
            return true;
        }
        catch (OverflowException)
        {
            foldedMemory = memory;
            return false;
        }
    }

    internal static bool TryResolveImmediateOperand(
        IOperand? operand,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        out long value)
    {
        var visited = new HashSet<LocalVariable>();
        for (var depth = 0; depth < 16; depth++)
        {
            if (operand is Immediate immediate)
            {
                value = immediate.Value;
                return true;
            }

            if (operand is not LocalVariable local
                || !visited.Add(local)
                || !definitions.TryGetValue(local, out var definition)
                || definition is not { OpCode: OpCode.Move, Operands: [_, var source] })
                break;

            operand = source;
        }

        value = 0;
        return false;
    }

    private static bool TryProveReferenceIsZero(
        IOperand condition,
        bool conditionValue,
        Dictionary<LocalVariable, Instruction> definitions,
        HashSet<LocalVariable> visited,
        out LocalVariable checkedReference)
    {
        checkedReference = null!;
        if (condition is not LocalVariable local
            || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition))
            return false;

        switch (definition.OpCode)
        {
            case OpCode.Move when definition.Operands.Count == 2:
                return TryProveReferenceIsZero(
                    definition.Operands[1], conditionValue, definitions, visited, out checkedReference);

            case OpCode.Not when definition.Operands.Count == 2:
                return TryProveReferenceIsZero(
                    definition.Operands[1], !conditionValue, definitions, visited, out checkedReference);

            case OpCode.CheckEqual:
            case OpCode.CheckNotEqual:
            {
                if (definition.Operands.Count != 3)
                    return false;

                var comparedValueIsZero = definition.OpCode == OpCode.CheckEqual
                    ? conditionValue
                    : !conditionValue;

                if (!comparedValueIsZero)
                    return false;

                if (definition.Operands[2] is Immediate { Value: 0 }
                    && definition.Operands[1] is LocalVariable left)
                {
                    checkedReference = left;
                    return true;
                }

                if (definition.Operands[1] is Immediate { Value: 0 }
                    && definition.Operands[2] is LocalVariable right)
                {
                    checkedReference = right;
                    return true;
                }

                return false;
            }

            default:
                return false;
        }
    }

    private static bool IsUsedAsThrownException(ApplicationAnalysisContext appContext, LocalVariable value,
        IReadOnlyList<Instruction> instructions, HashSet<LocalVariable> visited)
    {
        if (!visited.Add(value))
            return false;

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode == OpCode.Throw && instruction.Operands is [var exception]
                && ReferenceEquals(exception, value))
                return true;

            if (instruction.IsCall
                && instruction.Operands[0] is Immediate { UnsignedValue: var target }
                && instruction.Operands.Count > (instruction.OpCode == OpCode.CallVoid ? 1 : 2)
                && ReferenceEquals(instruction.Operands[instruction.OpCode == OpCode.CallVoid ? 1 : 2], value)
                && ThrowHelperRecovery.GetThrownException(appContext, target) == null
                && ThrowHelperRecovery.IsExceptionRaiser(appContext, target))
                return true;

            if (instruction.Destination is not LocalVariable destination)
                continue;

            var forwardsValue = instruction.OpCode switch
            {
                OpCode.Move => instruction.Operands.Count > 1 && ReferenceEquals(instruction.Operands[1], value),
                OpCode.Phi => instruction.Operands.Skip(1).Any(input => ReferenceEquals(input, value)),
                _ => false,
            };

            if (forwardsValue && IsUsedAsThrownException(appContext, destination, instructions, visited))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Resolves calls whose address maps to more than one method by matching the receiver's known
    /// type against the candidates' declaring types. Runs inside the type/field fixpoint and so
    /// re-fires as receivers become typed - a resolved call types its return value, which can type
    /// the receiver of a further call. Returns whether any call was resolved this pass.
    ///
    /// Conservative by design: it commits only when exactly one non-static candidate's declaring
    /// type matches the receiver's type. Anything still untyped or ambiguous is left for a later
    /// pass, or left unresolved - it never guesses.
    /// </summary>
    public static bool ResolveAmbiguousCalls(MethodAnalysisContext method)
        => ResolveAmbiguousCalls(method, method.ControlFlowGraph!.Instructions);

    internal static bool ResolveAmbiguousCalls(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall)
                continue;

            // A resolved call's target is a method/key-function name; only unresolved ones are still numeric.
            if (instruction.Operands[0] is not Immediate target)
                continue;

            if (!method.AppContext.MethodsByAddress.TryGetValue(target.UnsignedValue, out var candidates) || candidates.Count < 2)
                continue;

            // e.g. string.Equals and string.op_Equality, identical params, instance type, and bodies are shared
            // we can't differentiate which is being called but it doesn't matter
            if (AreInterchangeable(candidates))
            {
                var preferred = PreferredOf(candidates);
                instruction.CaptureOriginalUnresolvedCall();
                instruction.SetOperand(0, preferred);
                preferred.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, preferred, method);
                changed = true;
                continue;
            }

            if (GetReceiver(instruction) is not { Type: { } receiverType } receiver)
                continue;

            // Prefer picking base ctor if we are a ctor
            var callerIsCtor = method.Name == ".ctor" && receiver.IsThis;

            // Handle methods with shared bodies
            var match = default(MethodAnalysisContext);

            for (var type = receiverType; type != null && match == null; type = type.BaseType)
            {
                var matches = candidates.Where(c => !c.IsStatic && IsSameType(c.DeclaringType, type)).ToList();

                if (matches.Count > 1 && callerIsCtor)
                    matches = matches.Where(c => c.Name == ".ctor").ToList();

                if (matches.Count > 1)
                    break;

                match = matches.SingleOrDefault();
            }

            if (match == null)
                continue;

            instruction.CaptureOriginalUnresolvedCall();
            instruction.SetOperand(0, match);
            match.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, match, method);
            changed = true;
        }

        return changed;
    }

    private static bool AreInterchangeable(List<MethodAnalysisContext> candidates)
    {
        var first = candidates[0];

        return candidates.All(c => c.IsStatic == first.IsStatic
            && ReferenceEquals(c.DeclaringType, first.DeclaringType)
            && ReferenceEquals(c.ReturnType, first.ReturnType)
            && c.Parameters.Count == first.Parameters.Count
            && SameParameterTypes(c, first));
    }

    internal static bool ResolveUnmappedGetComponentCalls(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall
                || instruction.Operands[0] is not Immediate
                || instruction.Destination is not LocalVariable { Type: { } resultType }
                || !IsUnityComponentType(resultType)
                || GetReceiver(instruction) is not { Type: { } receiverType })
                continue;

            // Generic Unity component lookups are commonly shared by one native implementation,
            // so their call address may not map to a unique managed method. Resolve only the
            // zero-parameter GetComponent<T>() form when both receiver hierarchy and result type
            // prove the constructed generic method.
            var firstArgument = instruction.OpCode == OpCode.Call ? 3 : 2;
            if (instruction.Operands.Count - firstArgument > 1) // the optional extra slot is MethodInfo*
                continue;

            for (var currentType = receiverType; currentType != null; currentType = currentType.BaseType)
            {
                var definition = currentType is GenericInstanceTypeAnalysisContext genericType
                    ? genericType.GenericType
                    : currentType;
                var candidates = definition.Methods.Where(candidate =>
                    candidate is { Name: "GetComponent", IsStatic: false, Parameters.Count: 0, GenericParameters.Count: 1 }
                    && candidate.ReturnType is GenericParameterTypeAnalysisContext { Index: 0 }).ToList();

                if (candidates.Count == 0)
                    continue;
                if (candidates.Count != 1)
                    break;

                var typeArguments = currentType is GenericInstanceTypeAnalysisContext instance
                    ? instance.GenericArguments
                    : [];
                var getComponent = new ConcreteGenericMethodAnalysisContext(candidates[0], typeArguments, [resultType]);
                if (getComponent.ReturnType.FullName != resultType.FullName)
                    break;

                instruction.SetOperand(0, getComponent);
                getComponent.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, getComponent, method);
                changed = true;
                break;
            }
        }

        return changed;
    }

    private static bool IsUnityComponentType(TypeAnalysisContext type)
    {
        for (var current = type; current != null; current = current.BaseType)
            if (current.FullName == "UnityEngine.Component")
                return true;
        return false;
    }

    private static bool SameParameterTypes(MethodAnalysisContext a, MethodAnalysisContext b)
    {
        for (var i = 0; i < a.Parameters.Count; i++)
        {
            if (!ReferenceEquals(a.Parameters[i].ParameterType, b.Parameters[i].ParameterType))
                return false;
        }

        return true;
    }

    // Prefer operators if possible
    private static MethodAnalysisContext PreferredOf(List<MethodAnalysisContext> candidates) =>
        candidates.FirstOrDefault(c => c.Name.StartsWith("op_")) ?? candidates[0];

    // The receiver ('this') of a call is the first integer-slot argument: operand 1 for CallVoid
    // (after the target), operand 2 for Call (after the target and the return value).
    // A value type receiver is passed byref, so it arrives as an AddressOf over the local.
    private static LocalVariable? GetReceiver(Instruction call)
    {
        var index = call.OpCode == OpCode.CallVoid ? 1 : 2;

        return index < call.Operands.Count
            ? call.Operands[index] switch
            {
                LocalVariable local => local,
                AddressOf { Target: LocalVariable addressed } => addressed,
                _ => null
            }
            : null;
    }

    // Concrete generic method contexts build their declaring type fresh rather than via the
    // GetOrCreate cache, so generic instances also need comparing structurally.
    // TODO Fix this, concrete generic methods should use GetOrCreate
    internal static bool IsSameType(TypeAnalysisContext? a, TypeAnalysisContext? b)
    {
        if (ReferenceEquals(a, b))
            return true;

        // Split(char[]) and several metadata-backed array returns can produce
        // independent SZ-array contexts for the same vector type. This is the
        // narrow wrapper equivalence needed for those managed return values.
        // Keep ranked arrays, pointers and ByRef wrappers identity-based: those
        // wrappers also encode address/passing semantics and must not be merged
        // solely because their element types happen to match.
        if (a is SzArrayTypeAnalysisContext leftSzArray
            && b is SzArrayTypeAnalysisContext rightSzArray)
            return IsSameType(leftSzArray.ElementType, rightSzArray.ElementType);

        if (a is GenericParameterTypeAnalysisContext leftParameter
            && b is GenericParameterTypeAnalysisContext rightParameter)
            return leftParameter.Index == rightParameter.Index
                && leftParameter.Type == rightParameter.Type
                && IsSameGenericParameterOwner(leftParameter.Owner, rightParameter.Owner);

        if (a is not GenericInstanceTypeAnalysisContext leftInstance
            || b is not GenericInstanceTypeAnalysisContext rightInstance
            || !ReferenceEquals(leftInstance.GenericType, rightInstance.GenericType)
            || leftInstance.GenericArguments.Count != rightInstance.GenericArguments.Count)
            return false;

        for (var i = 0; i < leftInstance.GenericArguments.Count; i++)
        {
            if (!IsSameType(leftInstance.GenericArguments[i], rightInstance.GenericArguments[i]))
                return false;
        }

        return true;
    }

    private static bool IsSameGenericParameterOwner(
        HasGenericParameters left,
        HasGenericParameters right)
    {
        if (ReferenceEquals(left, right))
            return true;

        // A concrete generic method creates a separate owner context for its
        // method parameters. Compare its original method definition and the
        // instantiated declaring type, not just the parameter's printed name.
        if (left is ConcreteGenericMethodAnalysisContext leftConcrete
            && right is ConcreteGenericMethodAnalysisContext rightConcrete)
            return ReferenceEquals(
                    leftConcrete.BaseMethodContext.Definition,
                    rightConcrete.BaseMethodContext.Definition)
                && IsSameType(leftConcrete.DeclaringType, rightConcrete.DeclaringType);

        if (left is MethodAnalysisContext leftMethod
            && right is MethodAnalysisContext rightMethod)
            return leftMethod.Definition != null
                && ReferenceEquals(leftMethod.Definition, rightMethod.Definition)
                && IsSameType(leftMethod.DeclaringType, rightMethod.DeclaringType);

        if (left is GenericInstanceTypeAnalysisContext leftGenericType
            && right is GenericInstanceTypeAnalysisContext rightGenericType)
            return IsSameType(leftGenericType, rightGenericType);

        if (left is TypeAnalysisContext leftType
            && right is TypeAnalysisContext rightType)
            return leftType.Definition != null
                && ReferenceEquals(leftType.Definition, rightType.Definition)
                && IsSameType(leftType.DeclaringType, rightType.DeclaringType);

        return false;
    }

    private static bool IsSameMethodInstantiation(MethodAnalysisContext left, MethodAnalysisContext right)
    {
        if (ReferenceEquals(left, right))
            return true;
        if (left is not ConcreteGenericMethodAnalysisContext leftGeneric
            || right is not ConcreteGenericMethodAnalysisContext rightGeneric
            || !ReferenceEquals(leftGeneric.BaseMethodContext, rightGeneric.BaseMethodContext)
            || !IsSameType(leftGeneric.DeclaringType, rightGeneric.DeclaringType)
            || leftGeneric.MethodGenericParameters.Count != rightGeneric.MethodGenericParameters.Count)
            return false;

        for (var i = 0; i < leftGeneric.MethodGenericParameters.Count; i++)
            if (!IsSameType(leftGeneric.MethodGenericParameters[i], rightGeneric.MethodGenericParameters[i]))
                return false;
        return true;
    }

    /// <summary>
    /// Resolves any Call (theoretically should always be a CallVoid) target directly after a Newobj to a constructor call.
    /// </summary>
    public static bool ResolveConstructorCalls(MethodAnalysisContext method)
        => ResolveConstructorCalls(method, method.ControlFlowGraph!.Instructions);

    internal static bool ResolveConstructorCalls(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable definition)
                definitions[definition] = instruction;

        var changed = false;

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall)
                continue;

            if (instruction.Operands[0] is ConcreteGenericMethodAnalysisContext { Name: ".ctor" } sharedConstructor
                && GetReceiver(instruction) is { } allocatedReceiver
                && AllocatedType(allocatedReceiver, definitions) is GenericInstanceTypeAnalysisContext instance
                && ReferenceEquals(sharedConstructor.BaseMethodContext.DeclaringType, instance.GenericType)
                && sharedConstructor.DeclaringType?.FullName != instance.FullName)
            {
                var closedConstructor = new ConcreteGenericMethodAnalysisContext(sharedConstructor.BaseMethodContext, instance.GenericArguments, []);
                instruction.SetOperand(0, closedConstructor);
                changed = true;
                continue;
            }

            if (instruction.Operands[0] is not Immediate callTarget)
                continue;

            if (!method.AppContext.MethodsByAddress.TryGetValue(callTarget.UnsignedValue, out var candidates))
                continue;

            if (GetReceiver(instruction) is not { } receiver || AllocatedType(receiver, definitions) is not { } allocatedType)
                continue;

            var constructor = candidates.FirstOrDefault(c => !c.IsStatic && c.Name == ".ctor" && ReferenceEquals(c.DeclaringType, allocatedType))
                              ?? FindConstructorForSharedBody(allocatedType, candidates);
            if (constructor == null)
                continue;

            instruction.SetOperand(0, constructor);
            constructor.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, constructor, method);
            changed = true;
        }

        return changed;
    }

    private static MethodAnalysisContext? FindConstructorForSharedBody(TypeAnalysisContext allocatedType, List<MethodAnalysisContext> candidates)
    {
        var candidateParamCounts = new HashSet<int>(candidates
            .Where(c => c is { IsStatic: false, Name: ".ctor" })
            .Select(c => c.Parameters.Count));

        if (candidateParamCounts.Count == 0)
            return null;

        var definition = allocatedType is GenericInstanceTypeAnalysisContext genericInstance ? genericInstance.GenericType : allocatedType;
        var matches = definition.Methods
            .Where(m => m is { IsStatic: false, Name: ".ctor" } && candidateParamCounts.Contains(m.Parameters.Count))
            .ToList();

        if (matches is not [{ } match])
            return null;

        return allocatedType is GenericInstanceTypeAnalysisContext instance
            ? new ConcreteGenericMethodAnalysisContext(match, instance.GenericArguments, [])
            : match;
    }

    // Follow SSA copies and address wrappers back to the Newobj that produced a receiver.
    // A Phi is accepted only when every incoming edge is proven to carry the same allocation;
    // merging an allocation with null or another object is deliberately unresolved.
    private static TypeAnalysisContext? AllocatedType(
        LocalVariable local,
        Dictionary<LocalVariable, Instruction> definitions)
        => AllocatedType((IOperand)local, definitions, []);

    private static TypeAnalysisContext? AllocatedType(
        IOperand operand,
        Dictionary<LocalVariable, Instruction> definitions,
        HashSet<LocalVariable> visited)
    {
        if (operand is AddressOf { Target: var target })
            return AllocatedType(target, definitions, visited);

        if (operand is not LocalVariable local || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition))
            return null;

        if (definition.OpCode == OpCode.Newobj)
            return definition.Operands.Count > 1 ? definition.Operands[1] as TypeAnalysisContext : null;

        if (definition.OpCode == OpCode.Move && definition.Operands.Count > 1)
            return AllocatedType(definition.Operands[1], definitions, visited);

        if (definition.OpCode == OpCode.Phi && definition.Operands.Count > 1)
        {
            TypeAnalysisContext? merged = null;
            foreach (var source in definition.Operands.Skip(1))
            {
                var incoming = AllocatedType(source, definitions, new HashSet<LocalVariable>(visited));
                if (incoming == null)
                    return null;
                if (merged == null)
                    merged = incoming;
                else if (!IsSameType(merged, incoming))
                    return null;
            }
            return merged;
        }

        return null;
    }

    /// <summary>
    /// Resolves shared or otherwise unmapped direct calls from the concrete hidden
    /// <c>MethodInfo*</c> argument passed by IL2CPP.
    /// </summary>
    public static bool ResolveCallsViaMethodInfo(MethodAnalysisContext method)
        => ResolveCallsViaMethodInfo(method, method.ControlFlowGraph!.Instructions);

    internal static bool ResolveCallsViaMethodInfo(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var changed = false;
        var discardedEntryLoads = new HashSet<Instruction>();
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        foreach (var instruction in instructions)
        {
            var isIndirect = instruction.OpCode == OpCode.IndirectCall;
            if (!instruction.IsCall && !isIndirect)
                continue;

            var callTarget = instruction.Operands[0];
            if (!isIndirect && callTarget is not (Immediate or ConcreteGenericMethodAnalysisContext))
                continue;

            Instruction? entryLoad = null;
            RuntimeMethodInfoAnalysisContext? methodInfo;
            if (isIndirect)
            {
                if (method.AppContext.InstructionSet is not NewArmV8InstructionSet
                    || method.AppContext.MetadataVersion != 29
                    || callTarget is not LocalVariable entry
                    || !definitions.TryGetValue(entry, out entryLoad)
                    || entryLoad is not { OpCode: OpCode.Move, MemoryAccessSize: 8, Operands: [_, MemoryOperand
                        { Base: LocalVariable info, Index: null, Scale: 0, Addend: 0 or 8 }] })
                    continue;

                // The static entry and the hidden final argument must identify the same method.
                methodInfo = ResolveMethodInfo(info, definitions, []);
                if (methodInfo is not { RepresentedMethod.IsStatic: true })
                    continue;
            }
            else
            {
                methodInfo = GetMethodInfoArgument(method, instruction, definitions);
            }

            var traceFfnovaMethodInfo =
                method.FullName == "COW.TDMLikeShopConfigDataManager::GetTDMLikeConfigName"
                    && callTarget is Immediate { UnsignedValue: 0x01F1387C or 0x01389BC0 }
                || method.FullName == "COW.UIModelCustomRoom::InitDefaultCSSettingFromConfig"
                    && callTarget is Immediate { UnsignedValue: 0x01D054C8 }
                || method.FullName == "COW.COWGameEntry::RefreshConfigData"
                    && callTarget is Immediate { UnsignedValue: 0x01D054C8 }
                || method.FullName == "COW.RoomCreateRuleDataManager::LoadRoomCreateCSShop"
                    && callTarget is Immediate { UnsignedValue: 0x01D054C8 or 0x0079DE20 or 0x034FF2BC };
            var traceTargetAddress = callTarget is Immediate { UnsignedValue: var traceAddress }
                ? traceAddress
                : 0UL;
            if (traceFfnovaMethodInfo)
            {
                var candidates = method.AppContext.MethodsByAddress.TryGetValue(traceTargetAddress, out var targetCandidates)
                    ? string.Join(" || ", targetCandidates.Take(12).Select(candidate =>
                        $"{candidate.GetType().Name}:{candidate.FullNameWithSignature}; generic={candidate.GenericParameters.Count}; " +
                        $"return={candidate.ReturnType?.FullName}; ptr=0x{candidate.UnderlyingPointer:X8}"))
                    : "<no-address-candidates>";
                var resolved = methodInfo?.RepresentedMethod;
                var concrete = resolved as ConcreteGenericMethodAnalysisContext;
                var typeArgs = concrete == null ? "<not-concrete>"
                    : string.Join(", ", concrete.TypeGenericParameters.Select(type => type.FullName));
                var methodArgs = concrete == null ? "<not-concrete>"
                    : string.Join(", ", concrete.MethodGenericParameters.Select(type => type.FullName));
                var rawOperands = string.Join(" | ", instruction.Operands.Select((operand, index) =>
                    $"{index}:{operand}<{(operand as LocalVariable)?.Type?.FullName ?? operand.GetType().Name}>"));
                Console.Error.WriteLine(
                    $"[FFNOVA_METHODINFO_TRACE] stage=initial; call={instruction}; " +
                    $"methodInfo={(resolved?.GetType().Name ?? "<none>")}:{resolved?.FullNameWithSignature ?? "<none>"}; " +
                    $"methodRef={(concrete?.MethodRef?.ToString() ?? "<none>")}; typeArgs=[{typeArgs}]; methodArgs=[{methodArgs}]; " +
                    $"candidates={candidates}; operands=[{rawOperands}]");
            }

            if (traceFfnovaMethodInfo)
            {
                var operandMethodInfos = string.Join(" || ", instruction.Operands
                    .Select((operand, index) => (operand, index))
                    .Where(item => ResolveMethodInfo(item.operand, definitions, []) is not null)
                    .Select(item =>
                    {
                        var resolvedInfo = ResolveMethodInfo(item.operand, definitions, [])!;
                        var represented = resolvedInfo.RepresentedMethod;
                        var concreteInfo = represented as ConcreteGenericMethodAnalysisContext;
                        return $"{item.index}:{item.operand}; runtime={represented.GetType().Name}; " +
                            $"method={represented.FullNameWithSignature}; methodRef={concreteInfo?.MethodRef}; " +
                            $"typeArgs=[{(concreteInfo == null ? "<not-concrete>" : string.Join(",", concreteInfo.TypeGenericParameters.Select(type => type.FullName)))}]; " +
                            $"methodArgs=[{(concreteInfo == null ? "<not-concrete>" : string.Join(",", concreteInfo.MethodGenericParameters.Select(type => type.FullName)))}]";
                    }));
                Console.Error.WriteLine(
                    $"[FFNOVA_METHODINFO_TRACE] stage=operand-scan; chosen={methodInfo?.RepresentedMethod.FullNameWithSignature ?? "<none>"}; " +
                    $"resolvedOperands={operandMethodInfos}; allOperands={string.Join(" || ", instruction.Operands.Select((operand, index) => $"{index}:{operand}<{(operand as LocalVariable)?.Type?.GetType().Name ?? operand.GetType().Name}>"))}");
            }

            if (methodInfo is not { RepresentedMethod: { } representedMethod })
                continue;

            // A recognized MethodInfo can appear elsewhere among raw register arguments. Only
            // trust it when it occupies the hidden final-parameter slot implied by its own
            // signature; that makes it authoritative even when the native body is shared by
            // several generic instantiations or omitted from the address map.
            if (ReferenceEquals(representedMethod, method))
                continue;

            if (callTarget is ConcreteGenericMethodAnalysisContext current
                && (representedMethod is not ConcreteGenericMethodAnalysisContext candidate
                    || !ReferenceEquals(current.BaseMethodContext, candidate.BaseMethodContext)
                    || current.FullName == candidate.FullName))
                continue;

            var firstArg = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
            var returnsViaHiddenBuffer =
                representedMethod.AppContext.InstructionSet.CallingConventionResolver?.ReturnsViaHiddenBuffer(representedMethod) == true;
            var receiverIndex = firstArg + (returnsViaHiddenBuffer ? 1 : 0);

            // The number of managed parameters is not the ARMv7 native ABI slot count:
            // Int64 values and composites can consume multiple core words, split between
            // r3 and the initial stack area, or be wholly stack-passed. Locate MethodInfo*
            // with the same AAPCS32 allocator used to remap managed call arguments.
            var hiddenParamIndex = -1;
            var methodInfoSlotProvenByAapcs = false;
            if (representedMethod.AppContext.InstructionSet.CallingConventionResolver is ArmV7CallingConventionResolver armV7Resolver)
            {
                if (!armV7Resolver.TryGetMethodInfoOperandIndex(
                        representedMethod, method, instruction, firstArg, out hiddenParamIndex))
                    continue;
                methodInfoSlotProvenByAapcs = true;
            }
            else
            {
                hiddenParamIndex = receiverIndex
                    + (representedMethod.IsStatic ? 0 : 1) + representedMethod.Parameters.Count;
            }

            if (hiddenParamIndex < 0 || hiddenParamIndex >= instruction.Operands.Count)
            {
                if (traceFfnovaMethodInfo)
                    Console.Error.WriteLine($"[FFNOVA_METHODINFO_TRACE] stage=hidden-index-invalid; represented={representedMethod.FullNameWithSignature}; firstArg={firstArg}; receiver={receiverIndex}; hiddenIndex={hiddenParamIndex}; operands={instruction.Operands.Count}");
                continue;
            }

            var hiddenOperand = instruction.Operands[hiddenParamIndex];
            var hiddenMethodInfo = ResolveMethodInfo(hiddenOperand, definitions, []);
            if (traceFfnovaMethodInfo)
            {
                var hidden = hiddenMethodInfo?.RepresentedMethod;
                var hiddenConcrete = hidden as ConcreteGenericMethodAnalysisContext;
                Console.Error.WriteLine(
                    $"[FFNOVA_METHODINFO_TRACE] stage=hidden-slot; represented={representedMethod.GetType().Name}:{representedMethod.FullNameWithSignature}; " +
                    $"hiddenIndex={hiddenParamIndex}; hiddenOperand={hiddenOperand}; hiddenType={(hiddenOperand as LocalVariable)?.Type?.FullName ?? hiddenOperand.GetType().Name}; " +
                    $"hidden={hidden?.GetType().Name}:{hidden?.FullNameWithSignature ?? "<none>"}; " +
                    $"hiddenMethodRef={(hiddenConcrete?.MethodRef?.ToString() ?? "<none>")}; " +
                    $"hiddenTypeArgs=[{(hiddenConcrete == null ? "<not-concrete>" : string.Join(", ", hiddenConcrete.TypeGenericParameters.Select(type => type.FullName)))}]; " +
                    $"hiddenMethodArgs=[{(hiddenConcrete == null ? "<not-concrete>" : string.Join(", ", hiddenConcrete.MethodGenericParameters.Select(type => type.FullName)))}]; " +
                    $"sameMethod={(hidden != null && (isIndirect ? IsSameMethodInstantiation(representedMethod, hidden) : ReferenceEquals(hidden, representedMethod)))}");
            }
            if (hiddenMethodInfo is not { RepresentedMethod: { } hiddenMethod }
                || !(isIndirect ? IsSameMethodInstantiation(representedMethod, hiddenMethod) : ReferenceEquals(hiddenMethod, representedMethod)))
                continue;

            // Keep the diagnostic tied to a real Free Fire 1.62.2 method. The scoped
            // recovery audit showed TryGetValue emitted an impossible return/out signature
            // (UIntPtr[] / Single instead of Boolean / UIWrapContentExtend). Record the
            // exact MethodRef instantiation and AAPCS32 operand slots before remapping.
            if (IsFfnovaFieldTraceTarget(method) && representedMethod.Name == "TryGetValue")
            {
                var concrete = representedMethod as ConcreteGenericMethodAnalysisContext;
                var typeArguments = concrete == null ? "<not-concrete>"
                    : string.Join(", ", concrete.TypeGenericParameters.Select(type => type.FullName));
                var methodArguments = concrete == null ? "<not-concrete>"
                    : string.Join(", ", concrete.MethodGenericParameters.Select(type => type.FullName));
                var parameterTypes = string.Join(", ",
                    representedMethod.Parameters.Select(parameter => parameter.ParameterType?.FullName ?? "<unknown>"));
                var rawOperands = string.Join(" | ", instruction.Operands.Select((operand, index) =>
                    $"{index}:{operand}<{(operand as LocalVariable)?.Type?.FullName ?? operand.GetType().Name}>"));
                var receiverOperand = receiverIndex < instruction.Operands.Count
                    ? instruction.Operands[receiverIndex]
                    : null;
                var baseDefinition = concrete?.BaseMethodContext.Definition;
                var rawDefinitionReturn = baseDefinition?.RawReturnType;
                var rawDefinitionParameters = baseDefinition?.InternalParameterTypes ?? [];
                var rawGenericClassArguments = concrete?.MethodRef?.TypeGenericParams ?? [];
                var rawGenericMethodArguments = concrete?.MethodRef?.MethodGenericParams ?? [];

                static string DescribeFfnovaRawType(LibMC2IL.BinaryStructures.Il2CppType? rawType)
                    => rawType == null ? "<null>"
                    : $"{rawType}; kind={rawType.Type}; originalBits=0x{rawType.OriginalBits:X8}; "
                      + $"decodedBits=0x{rawType.Bits:X8}; datapoint=0x{rawType.Datapoint:X}; "
                      + $"union=0x{rawType.Data.Dummy:X}; xorBits=0x{(rawType.Bits ^ 0x1F1F1F1Fu):X8}";

                var rawParameterTypes = string.Join(" || ",
                    rawDefinitionParameters.Select((rawType, index) => $"{index}:{DescribeFfnovaRawType(rawType)}"));
                var rawClassArguments = string.Join(" || ", rawGenericClassArguments.Select(DescribeFfnovaRawType));
                var rawMethodArguments = string.Join(" || ", rawGenericMethodArguments.Select(DescribeFfnovaRawType));
                var genericDefinitions = concrete != null && concrete.BaseMethodContext.GenericParameters.Count > 0
                    ? string.Join(", ", concrete.BaseMethodContext.GenericParameters.Select(parameter =>
                        $"{parameter.Name}[kind={parameter.Type},index={parameter.Index}]"))
                    : "<none>";
                var receiverDefinition = receiverOperand is LocalVariable receiverLocal
                    ? definitions.TryGetValue(receiverLocal, out var receiverProducer)
                        ? $"{receiverProducer.OpCode}:{string.Join(" | ", receiverProducer.Operands)}"
                        : "<no unique local definition>"
                    : "<not-local>";

                TraceFfnovaFieldResolution(method,
                    $"METHODINFO_CALL index={instruction.Index}; target={callTarget}; method={representedMethod.FullNameWithSignature}; "
                    + $"base={(concrete?.BaseMethodContext.FullNameWithSignature ?? "<none>")}; "
                    + $"declaring={representedMethod.DeclaringType?.FullName}; return={representedMethod.ReturnType?.FullName}; "
                    + $"parameters=[{parameterTypes}]; typeArgs=[{typeArguments}]; methodArgs=[{methodArguments}]; "
                    + $"methodRef={(concrete?.MethodRef?.ToString() ?? "<none>")}; hiddenIndex={hiddenParamIndex}; "
                    + $"hiddenMethod={hiddenMethod.FullNameWithSignature}; receiver={receiverOperand}; "
                    + $"receiverType={(receiverOperand as LocalVariable)?.Type?.FullName ?? "<non-local-or-unknown>"}; "
                    + $"receiverDefinition={receiverDefinition}; baseDefinitionToken=0x{baseDefinition?.token:X8}; "
                    + $"baseMethodIndex={baseDefinition?.methodIndex}; declaringTypeIndex={baseDefinition?.declaringTypeIdx.Value}; "
                    + $"returnTypeIndex={baseDefinition?.returnTypeIdx.Value}; rawReturn={DescribeFfnovaRawType(rawDefinitionReturn)}; "
                    + $"parameterStart={baseDefinition?.parameterStart.Value}; rawParameters=[{rawParameterTypes}]; "
                    + $"genericDefinitions=[{genericDefinitions}]; rawClassArgs=[{rawClassArguments}]; rawMethodArgs=[{rawMethodArguments}]; "
                    + $"operands=[{rawOperands}]");
            }

            // A MethodInfo* in the expected slot is necessary but not sufficient to identify
            // a shared native body. ARMv7 uses r0-r3 for several unrelated runtime helpers,
            // and an r3 value can still carry a live MethodInfo from an earlier expression.
            // Never relabel such a helper as an instance method unless its actual receiver
            // has a proven compatible managed type. Unknown receivers remain unresolved.
            if (!representedMethod.IsStatic)
            {
                var receiver = receiverIndex < instruction.Operands.Count
                    ? instruction.Operands[receiverIndex] switch
                    {
                        LocalVariable local => local,
                        AddressOf { Target: LocalVariable addressed } => addressed,
                        _ => null
                    }
                    : null;
                var receiverType = receiver?.Type;
                var declaringType = representedMethod.DeclaringType;
                var receiverCompatible = receiverType != null && declaringType != null
                    && IsReceiverTypeCompatible(receiverType, declaringType);
                var nativeTargetCompatible = IsNativeTargetCompatible(
                    method.AppContext, callTarget, representedMethod);

                // A known incompatible receiver always wins over a metadata hint.
                // For ARMv7 the hidden MethodInfo operand has already been located using
                // the complete AAPCS32 register/stack allocator, including 64-bit pairs
                // and split/stack composites. That exact ABI slot is sufficient evidence
                // when receiver typing is unavailable (common for shared generic bodies
                // whose runtime MethodInfo has a zero native method pointer).
                // On other architectures, retain the independent native-pointer proof.
                if (receiverType != null && !receiverCompatible
                    || receiverType == null && !nativeTargetCompatible && !methodInfoSlotProvenByAapcs)
                {
                    var actualType = receiverType?.FullName ?? "<unknown/non-local>";
                    var expectedType = declaringType?.FullName ?? "<no declaring type>";
                    var rawTarget = callTarget is Immediate address
                        ? $"0x{address.UnsignedValue:X8}"
                        : callTarget?.ToString() ?? "<unknown>";
                    var reason = receiverType != null
                        ? "known receiver type is incompatible"
                        : "receiver type is unknown and neither the native target nor the ABI slot proves the MethodInfo";
                    method.AddWarning(
                        $"CALL_METHODINFO_REJECTED_RECEIVER Target={rawTarget} Method={representedMethod.FullNameWithSignature} "
                        + $"MethodPointer=0x{representedMethod.UnderlyingPointer:X8}; Receiver={actualType}; Expected={expectedType}; "
                        + $"NativePointerMatch={nativeTargetCompatible}. RejectionReason={reason}. The raw call target was retained.");
                    continue;
                }
            }

            if (entryLoad != null)
            {
                instruction.OpCode = OpCode.Call;
                discardedEntryLoads.Add(entryLoad);
            }

            instruction.CaptureOriginalUnresolvedCall();
            instruction.SetOperand(0, representedMethod);
            representedMethod.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, representedMethod, method);
            changed = true;
        }

        if (discardedEntryLoads.Count != 0)
            DeadCodeEliminator.Run(method.ControlFlowGraph!, discardedEntryLoads);

        return changed;
    }

    internal static bool IsMethodInfoCandidateCompatibleWithNativeTarget(
        ApplicationAnalysisContext app,
        IOperand callTarget,
        MethodAnalysisContext representedMethod)
    {
        // First honor the actual native-address index, even when the candidate is
        // a shared generic instantiation whose MethodPointer is zero. A hidden MethodInfo
        // found in a candidate-shaped ABI slot is not enough if the ELF index proves that
        // the call target belongs to a different method family (for example, a stale
        // ReadKeyValue MethodInfo in r2 next to SingletonModule<T>.get_instance in r0).
        if (callTarget is not Immediate immediate || immediate.UnsignedValue == 0)
            return true;

        var requested = immediate.UnsignedValue;
        if (app.Binary.is32Bit)
            requested &= ~1UL;

        if (app.MethodsByAddress.TryGetValue(requested, out var indexedCandidates)
            || app.MethodsByAddress.TryGetValue(immediate.UnsignedValue, out indexedCandidates))
        {
            return indexedCandidates.Any(candidate =>
                ReferenceEquals(candidate, representedMethod)
                || IsSameMethodInstantiation(candidate, representedMethod));
        }

        var methodPointer = representedMethod.UnderlyingPointer;
        if (methodPointer == 0)
            return true; // no indexed body and no direct pointer: retain ABI-slot evidence

        if (app.Binary.is32Bit)
            methodPointer &= ~1UL;

        return requested == methodPointer;
    }

    private static bool IsNativeTargetCompatible(
        ApplicationAnalysisContext app,
        IOperand callTarget,
        MethodAnalysisContext representedMethod)
    {
        if (callTarget is not Immediate immediate || immediate.UnsignedValue == 0)
            return false;

        var requested = immediate.UnsignedValue;
        var methodPointer = representedMethod.UnderlyingPointer;
        if (app.Binary.is32Bit)
        {
            requested &= ~1UL; // Ignore the ARM/Thumb state bit for code-address comparison.
            methodPointer &= ~1UL;
        }

        if (methodPointer != 0 && requested == methodPointer)
            return true;

        // If the native address is explicitly indexed, require the indexed method set to
        // contain this exact method (or the same closed generic method instantiation).
        // A generic sibling sharing an address is not, by itself, proof of argument layout.
        if (app.MethodsByAddress.TryGetValue(immediate.UnsignedValue, out var candidates))
            return candidates.Any(candidate => ReferenceEquals(candidate, representedMethod)
                || IsSameMethodInstantiation(candidate, representedMethod));

        return false;
    }

    /// <summary>
    /// Final receiver validation after ARM register types have converged and SSA copies
    /// have been coalesced. An early MethodInfo/native-address binding is not trustworthy
    /// if its receiver later becomes a known, incompatible managed type. Restore the exact
    /// pre-binding native call so the output remains blocked instead of emitting wrong C#.
    /// </summary>
    internal static int RevalidatePostSsaInstanceCallReceivers(MethodAnalysisContext method)
        => RevalidatePostSsaInstanceCallReceivers(method, method.ControlFlowGraph!.Instructions);

    internal static int RevalidatePostSsaInstanceCallReceivers(
        MethodAnalysisContext method, List<Instruction> instructions)
    {
        var rejected = 0;
        var definitionMap = instructions
            .Where(candidate => candidate.Destination is LocalVariable)
            .GroupBy(candidate => (LocalVariable)candidate.Destination!)
            .Where(group => group.Count() == 1)
            .ToDictionary(group => group.Key, group => group.Single());

        foreach (var instruction in instructions)
        {
            if (!instruction.IsCall
                || instruction.Operands.FirstOrDefault() is not MethodAnalysisContext targetMethod
                || targetMethod.IsStatic
                || targetMethod.DeclaringType == null)
                continue;

            var firstArgument = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
            var returnsViaHiddenBuffer =
                targetMethod.AppContext.InstructionSet.CallingConventionResolver?.ReturnsViaHiddenBuffer(targetMethod) == true;
            var receiverIndex = firstArgument + (returnsViaHiddenBuffer ? 1 : 0);
            if (receiverIndex < 0 || receiverIndex >= instruction.Operands.Count)
                continue;

            var receiver = instruction.Operands[receiverIndex] switch
            {
                LocalVariable local => local,
                AddressOf { Target: LocalVariable addressed } => addressed,
                _ => null
            };
            if (receiver?.Type is not { } receiverType
                || IsReceiverTypeCompatible(receiverType, targetMethod.DeclaringType))
                continue;

            if (method.FullName == "COW.UIModelCustomRoom::InitDefaultCSSettingFromConfig"
                && targetMethod.Name == "get_Item"
                && targetMethod.DeclaringType.FullName.StartsWith("System.Collections.Generic.List", StringComparison.Ordinal))
            {
                var operandDump = string.Join(" || ", instruction.Operands.Select((operand, index) =>
                {
                    if (operand is LocalVariable local)
                    {
                        var definition = definitionMap.TryGetValue(local, out var definingInstruction)
                            ? definingInstruction.ToString()
                            : "<multiple-or-no-def>";
                        return $"arg{index}={local}; type={local.Type?.FullName}; reg={local.Register}; isThis={local.IsThis}; def={definition}";
                    }
                    return $"arg{index}={operand}; type={operand.GetType().Name}";
                }));
                System.Console.Error.WriteLine(
                    $"[FFNOVA_LIST_RECEIVER_DIAG] caller={method.FullNameWithSignature}; " +
                    $"target={targetMethod.FullNameWithSignature}; ptr=0x{targetMethod.UnderlyingPointer:X8}; " +
                    $"op={instruction.OpCode}; receiverIndex={receiverIndex}; operands=[{operandDump}]");
            }

            if (method.FullName == "COW.COWGameEntry::RefreshConfigData"
                && targetMethod.Name is "LoadCSVNoCache" or "LoadCSV")
            {
                string DescribeReceiverChain(
                    LocalVariable local,
                    int depth,
                    HashSet<LocalVariable> visiting)
                {
                    var head = $"{local.Name}:{local.Type?.FullName ?? "<untyped>"}"
                        + $"[reg={local.Register},isThis={local.IsThis}]";
                    if (depth >= 5 || !visiting.Add(local))
                        return head;
                    if (!definitionMap.TryGetValue(local, out var definition))
                        return head + " <- <multiple-or-no-def>";

                    var sources = definition.Operands.Skip(1).OfType<LocalVariable>().ToArray();
                    var sourceText = sources.Length == 0
                        ? "<no-local-sources>"
                        : string.Join(" | ", sources.Select(source =>
                            DescribeReceiverChain(source, depth + 1, visiting)));
                    visiting.Remove(local);
                    return head + $" <- {definition}; sources=[{sourceText}]";
                }

                var receiverChain = receiver is null
                    ? "<receiver-not-local>"
                    : DescribeReceiverChain(receiver, 0, new HashSet<LocalVariable>());
                var configOperands = string.Join(" || ", instruction.Operands.Select((operand, index) =>
                {
                    if (operand is LocalVariable local)
                    {
                        var definition = definitionMap.TryGetValue(local, out var definingInstruction)
                            ? definingInstruction.ToString()
                            : "<multiple-or-no-def>";
                        return $"arg{index}={local}; type={local.Type?.FullName}; reg={local.Register}; def={definition}";
                    }
                    return $"arg{index}={operand}; type={operand.GetType().Name}";
                }));
                System.Console.Error.WriteLine(
                    $"[FFNOVA_CONFIG_RECEIVER_DIAG] caller={method.FullNameWithSignature}; "
                    + $"target={targetMethod.FullNameWithSignature}; ptr=0x{targetMethod.UnderlyingPointer:X8}; "
                    + $"op={instruction.OpCode}; receiverIndex={receiverIndex}; receiverChain={receiverChain}; "
                    + $"operands=[{configOperands}]");
            }

            var originalTarget = instruction.OriginalUnresolvedCallTarget;
            var restored = instruction.RestoreOriginalUnresolvedCall();
            method.AddWarning(
                $"POST_SSA_CALL_RECEIVER_REJECTED Target={originalTarget ?? (IOperand)targetMethod}; "
                + $"Method={targetMethod.FullNameWithSignature}; Receiver={receiverType.FullName}; "
                + $"Expected={targetMethod.DeclaringType.FullName}; RestoredNativeCall={restored}.");
            rejected++;
        }

        return rejected;
    }

    /// <summary>
    /// Revalidate value-returning calls after SSA/copy coalescing has finalized the
    /// destination type. An early MethodInfo candidate may be accepted while the
    /// destination is still untyped; if a later pass proves a conflicting result type,
    /// restore the exact native call instead of emitting the candidate's signature.
    /// </summary>
    internal static int RevalidatePostSsaCallReturnTypes(MethodAnalysisContext method)
        => RevalidatePostSsaCallReturnTypes(method, method.ControlFlowGraph!.Instructions);

    internal static int RevalidatePostSsaCallReturnTypes(
        MethodAnalysisContext method, List<Instruction> instructions)
    {
        var rejected = 0;
        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Call
                || instruction.Operands.FirstOrDefault() is not MethodAnalysisContext targetMethod
                || instruction.Operands.Count <= 1
                || instruction.Operands[1] is not LocalVariable { Type: { } actualReturnType }
                || targetMethod.IsVoid
                || targetMethod.AppContext.InstructionSet.CallingConventionResolver?
                    .ReturnsViaHiddenBuffer(targetMethod) == true
                || IsSameType(actualReturnType, targetMethod.ReturnType))
                continue;

            var originalTarget = instruction.OriginalUnresolvedCallTarget;
            var restored = instruction.RestoreOriginalUnresolvedCall();
            var expectedReturnType = targetMethod.ReturnType?.FullName ?? "<void>";
            method.AddWarning(
                $"POST_SSA_CALL_RETURN_REJECTED Target={originalTarget ?? (IOperand)targetMethod}; "
                + $"Method={targetMethod.FullNameWithSignature}; "
                + $"ActualResult={actualReturnType.FullName}; "
                + $"ExpectedResult={expectedReturnType}; "
                + $"RestoredNativeCall={restored}.");
            rejected++;
        }

        return rejected;
    }

    internal static bool IsReceiverTypeCompatible(TypeAnalysisContext actualType, TypeAnalysisContext expectedType)
    {
        if (actualType is ByRefTypeAnalysisContext byReference)
            actualType = byReference.ElementType;

        var pending = new Stack<TypeAnalysisContext>();
        var visited = new HashSet<TypeAnalysisContext>();
        pending.Push(actualType);

        while (pending.Count != 0)
        {
            var current = pending.Pop();
            if (!visited.Add(current))
                continue;

            if (IsSameType(current, expectedType))
                return true;

            // Generic parameters are assignable to a base class or interface only
            // through explicit constraints in IL2CPP metadata. A "class" or
            // "new()" flag alone does not prove compatibility with a specific
            // receiver type, so do not broaden those flags into an arbitrary cast.
            if (current is GenericParameterTypeAnalysisContext genericParameter)
                foreach (var constraintType in genericParameter.ConstraintTypes)
                    pending.Push(constraintType);

            if (current.BaseType is { } baseType)
                pending.Push(baseType);

            foreach (var interfaceType in current.InterfaceContexts)
                if (interfaceType != null)
                    pending.Push(interfaceType);
        }

        return false;
    }

    private static int GetVTableOffset(ApplicationAnalysisContext app) =>
        !app.Binary.is32Bit ? Il2CppClassUsefulOffsets.GetVtableOffset(app.MetadataVersion, is32Bit: false)
        : app.InstructionSet is ArmV7InstructionSet && app.MetadataVersion == 24.5f ? 0xBC : 0xC0;

    // Resolves virtual dispatch through <c>[klass + vtableOffset + slot * sizeof(VirtualInvokeData)]</c>
    // as long as the klass local's represented type is known.
    internal static bool IsArmV7ManagedObjectHeaderRead(Instruction instruction, int pointerSize)
    {
        return instruction is
            {
                OpCode: OpCode.Move,
                MemoryAccessSize: var accessSize,
                Operands:
                [
                    LocalVariable,
                    MemoryOperand
                    {
                        Base: LocalVariable { Type: { } receiverType },
                        Index: null,
                        Scale: 0,
                        Addend: 0
                    }
                ]
            }
            && accessSize == pointerSize
            && IlGenerator.IsManagedReference(receiverType);
    }

    internal static bool TryCreateArmV7ManagedObjectHeaderClassType(
        MethodAnalysisContext method,
        Instruction instruction,
        LocalVariable receiver,
        int pointerSize,
        out RuntimeClassTypeAnalysisContext classPointerType)
    {
        classPointerType = null!;
        if (method.DeclaringType?.DeclaringAssembly is not { } assembly
            || receiver.Type is not { } receiverType
            || !IlGenerator.IsManagedReference(receiverType)
            || instruction.Destination is not LocalVariable
            || !IsArmV7ManagedObjectHeaderRead(instruction, pointerSize))
            return false;

        // For metadata 24.1 ARMv7, every managed Il2CppObject begins with
        // Il2CppClass*. This proves the pointer's representation, not the
        // object's exact runtime class. Use the current declaring type only
        // when the CFG proves that this receiver is a move/Phi alias of this
        // at offset zero; otherwise retain its declared static receiver type.
        // Restrict all uses to virtual/interface dispatch so overrides remain dynamic.
        var representedType = receiverType;
        if (method.DeclaringType is { } declaringType
            && method.ControlFlowGraph != null)
        {
            var locations = BuildInstructionLocationMap(method.ControlFlowGraph);
            var definitions = BuildFieldAddressDefinitionMap(method.ControlFlowGraph.Instructions);
            if (locations.TryGetValue(instruction, out var location)
                && TryResolveArmV7ThisAddressAtUse(
                    receiver,
                    location.Block,
                    location.Index,
                    locations,
                    definitions,
                    declaringType,
                    new HashSet<(LocalVariable Local, Block Block, int BeforeIndex)>(),
                    0,
                    out var thisReceiver,
                    out var thisOffset)
                && thisReceiver is { IsThis: true }
                && thisOffset == 0)
                representedType = declaringType;
        }

        classPointerType = new RuntimeClassTypeAnalysisContext(
            representedType, assembly, isVirtualDispatchOnly: true);
        return true;
    }

    internal static bool TryRewriteIdentityIsInstance(Instruction instruction)
    {
        if (instruction is not
            {
                OpCode: OpCode.IsInstance,
                Operands: [LocalVariable destination, LocalVariable source, TypeAnalysisContext targetType]
            }
            || source.Type is not { } sourceType
            || !IsSameType(sourceType, targetType)
            || !IsDefinitelyReferenceType(targetType))
            return false;

        // isinst T applied to a value already statically known to be T is the
        // identity operation for reference-constrained T, including null.
        // Preserve the reference value; the surrounding null test still decides
        // whether the result is null.
        instruction.OpCode = OpCode.Move;
        instruction.SetOperands(destination, source);
        return true;
    }

    internal static bool IsDefinitelyReferenceType(TypeAnalysisContext type)
    {
        if (type.IsValueType || type.IsEnumType)
            return false;

        if (type is not GenericParameterTypeAnalysisContext generic)
            return true;

        if (generic.Attributes.HasFlag(GenericParameterAttributes.NotNullableValueTypeConstraint))
            return false;
        if (generic.Attributes.HasFlag(GenericParameterAttributes.ReferenceTypeConstraint))
            return true;

        // A concrete class constraint also proves reference semantics. Interface
        // constraints do not: a value type may implement an interface.
        return generic.ConstraintTypes.Any(constraint =>
            !constraint.IsValueType
            && !constraint.IsInterface
            && constraint.FullName is not ("System.Object" or "System.ValueType" or "System.Enum"));
    }

    internal static int ResolveIdentityIsInstanceCasts(MethodAnalysisContext method)
    {
        var changed = 0;
        foreach (var instruction in method.ControlFlowGraph!.Instructions)
        {
            if (method.FullName == "GCommon.UIBaseController::CreateView"
                && instruction is
                {
                    OpCode: OpCode.IsInstance,
                    Operands: [LocalVariable destination, LocalVariable source, TypeAnalysisContext targetType]
                })
            {
                var sourceType = source.Type;
                Console.Error.WriteLine(
                    $"[FFNOVA_IDENTITY_ISINSTANCE_TRACE] method={method.FullName}; instruction={instruction}; "
                    + $"sourceType={sourceType?.GetType().Name ?? "<null>"}:{sourceType?.FullName ?? "<null>"}; "
                    + $"targetType={targetType.GetType().Name}:{targetType.FullName}; "
                    + $"sameType={(sourceType != null && IsSameType(sourceType, targetType))}; "
                    + $"referenceType={IsDefinitelyReferenceType(targetType)}; "
                    + $"sourceOwner={DescribeGenericTypeOwner(sourceType)}; "
                    + $"targetOwner={DescribeGenericTypeOwner(targetType)}; "
                    + $"destination={destination}; source={source}");
            }

            if (TryRewriteIdentityIsInstance(instruction))
                changed++;
        }
        return changed;
    }

    private static string DescribeGenericTypeOwner(TypeAnalysisContext? type)
    {
        if (type is not GenericParameterTypeAnalysisContext parameter)
            return type == null ? "<null>" : $"non-generic:{type.GetType().Name}:{type.FullName}";

        var owner = parameter.Owner switch
        {
            ConcreteGenericMethodAnalysisContext concrete =>
                $"concrete-method:{concrete.BaseMethodContext.FullName};decl={concrete.DeclaringType.FullName};ref={concrete.MethodRef}",
            MethodAnalysisContext method =>
                $"method:{method.FullName};decl={method.DeclaringType?.FullName};hasDefinition={method.Definition != null}",
            GenericInstanceTypeAnalysisContext instance =>
                $"generic-type:{instance.FullName};generic={instance.GenericType.FullName}",
            TypeAnalysisContext ownerType =>
                $"type:{ownerType.GetType().Name}:{ownerType.FullName};hasDefinition={ownerType.Definition != null}",
            _ => parameter.Owner.GetType().Name
        };

        return $"parameter(Name={parameter.Name};Index={parameter.Index};Kind={parameter.Type};Owner={owner})";
    }

    public static int SimplifyDominatedNullCheckBranches(MethodAnalysisContext method)
        => SimplifyDominatedNullCheckBranches(method.ControlFlowGraph!,
            method.ShouldTraceFfnovaSemantic && method.FullName == "GCommon.UIBaseController::CreateView");

    internal static int SimplifyDominatedNullCheckBranches(ISILControlFlowGraph cfg)
        => SimplifyDominatedNullCheckBranches(cfg, traceCreateView: false);

    private static int SimplifyDominatedNullCheckBranches(ISILControlFlowGraph cfg, bool traceCreateView)
    {
        void TraceCreateView(string message)
        {
            if (traceCreateView)
                Console.Error.WriteLine($"[FFNOVA_DOMINATED_NULL_TRACE] {message}");
        }

        static string DescribePredecessors(Block block)
            => "[" + string.Join(",", block.Predecessors.Select(predecessor => predecessor.ID)) + "]";

        static string DescribePhi(Block block)
            => string.Join(" || ", block.Instructions.TakeWhile(instruction => instruction.OpCode == OpCode.Phi)
                .Select(phi => $"{phi}"));

        var simplified = 0;
        while (true)
        {
            var instructions = cfg.Instructions;
            var definitions = new Dictionary<LocalVariable, Instruction>();
            foreach (var instruction in instructions)
                if (instruction.Destination is LocalVariable destination)
                    definitions[destination] = instruction;

            var dominators = new DominatorInfo(cfg);
            var changed = false;
            foreach (var block in cfg.Blocks.ToArray())
            {
                if (block.Instructions.LastOrDefault() is not
                    {
                        OpCode: OpCode.ConditionalJump,
                        Operands: [Block taken, LocalVariable predicate]
                    }
                    || block.Successors.Count != 2
                    || !block.Successors.Contains(taken)
                    || !definitions.TryGetValue(predicate, out var comparison)
                    || !TryResolveNullCondition(comparison, definitions, predicateTrueEdge: true,
                        out var checkedValue, out var trueMeansNonNull))
                    continue;

                var stableValue = FollowLocalCopies(checkedValue, definitions);
                TraceCreateView(
                    $"CANDIDATE block=B{block.ID}; branch={block.Instructions[^1]}; taken=B{taken.ID}; "
                    + $"comparison={comparison}; checked={checkedValue}; stable={stableValue}; "
                    + $"trueMeansNonNull={trueMeansNonNull}; successors=[{string.Join(",", block.Successors.Select(successor => successor.ID))}]; "
                    + $"takenPredecessors={DescribePredecessors(taken)}; takenPhi={DescribePhi(taken)}");
                var provenNonNull = false;
                foreach (var guard in cfg.Blocks)
                {
                    if (ReferenceEquals(guard, block)
                        || guard.Successors.Count != 2
                        || guard.Instructions.LastOrDefault() is not
                            { OpCode: OpCode.ConditionalJump, Operands: [Block guardTaken, LocalVariable guardPredicate] }
                        || !definitions.TryGetValue(guardPredicate, out var guardComparison))
                        continue;

                    foreach (var successor in guard.Successors)
                    {
                        var resolvesGuard = TryResolveNullCondition(
                            guardComparison, definitions,
                            predicateTrueEdge: ReferenceEquals(successor, guardTaken),
                            out var guardedValue, out var edgeMeansNonNull);
                        var guardedStableValue = resolvesGuard
                            ? FollowLocalCopies(guardedValue, definitions)
                            : null;
                        var sameStableValue = resolvesGuard && ReferenceEquals(guardedStableValue, stableValue);
                        var dominatesCandidate = resolvesGuard && dominators.Dominates(successor, block);
                        TraceCreateView(
                            $"GUARD candidate=B{block.ID}; guard=B{guard.ID}; successor=B{successor.ID}; "
                            + $"comparison={guardComparison}; resolves={resolvesGuard}; edgeNonNull={edgeMeansNonNull}; "
                            + $"guarded={guardedValue}; guardedStable={guardedStableValue}; same={sameStableValue}; "
                            + $"dominates={dominatesCandidate}; guardTaken={(guard.Instructions.LastOrDefault()?.Operands.FirstOrDefault() is Block target ? $"B{target.ID}" : "<none>")}; "
                            + $"successors=[{string.Join(",", guard.Successors.Select(item => item.ID))}]");
                        if (!resolvesGuard || !edgeMeansNonNull || !sameStableValue || !dominatesCandidate)
                            continue;

                        provenNonNull = true;
                        break;
                    }

                    if (provenNonNull)
                        break;
                }

                if (!provenNonNull)
                    continue;

                // The later comparison is now known: CheckNotEqual is true,
                // CheckEqual is false (including Boolean Not/Move wrappers).
                var selected = trueMeansNonNull
                    ? taken
                    : block.Successors.First(successor => !ReferenceEquals(successor, taken));
                var discarded = block.Successors.First(successor => !ReferenceEquals(successor, selected));
                var branch = block.Instructions[^1];
                TraceCreateView(
                    $"SIMPLIFY block=B{block.ID}; branch={branch}; selected=B{selected.ID}; discarded=B{discarded.ID}; "
                    + $"discardedPredIndex={discarded.Predecessors.IndexOf(block)}; discardedPredsBefore={DescribePredecessors(discarded)}; "
                    + $"discardedPhiBefore={DescribePhi(discarded)}; selectedPredsBefore={DescribePredecessors(selected)}; "
                    + $"selectedPhiBefore={DescribePhi(selected)}");
                branch.OpCode = OpCode.Jump;
                branch.SetOperands(selected);
                block.CalculateBlockType();
                cfg.RemoveEdge(block, discarded);
                TraceCreateView(
                    $"EDGE_REMOVED block=B{block.ID}; discarded=B{discarded.ID}; discardedPredsAfter={DescribePredecessors(discarded)}; "
                    + $"discardedPhiAfter={DescribePhi(discarded)}; selectedPredsAfter={DescribePredecessors(selected)}; "
                    + $"selectedPhiAfter={DescribePhi(selected)}");
                cfg.RemoveUnreachableBlocks();
                TraceCreateView(
                    $"UNREACHABLE_REMOVED block=B{block.ID}; remainingBlocks={cfg.Blocks.Count}; "
                    + $"selectedPreds={DescribePredecessors(selected)}; selectedPhi={DescribePhi(selected)}");
                simplified++;
                changed = true;
                break; // CFG changed: rebuild definitions and dominators before continuing.
            }

            if (!changed)
                break;
        }

        TraceCreateView($"SUMMARY simplified={simplified}");
        return simplified;
    }

    private static LocalVariable FollowLocalCopies(
        LocalVariable local,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        var visited = new HashSet<LocalVariable>();
        while (visited.Add(local)
            && definitions.TryGetValue(local, out var definition)
            && definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
            local = source;
        return local;
    }

    private static bool TryResolveNullCondition(
        Instruction definition,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions,
        bool predicateTrueEdge,
        out LocalVariable receiver,
        out bool edgeMeansNonNull)
    {
        var result = Resolve(definition, predicateTrueEdge, new HashSet<LocalVariable>());
        receiver = result.Receiver!;
        edgeMeansNonNull = result.EdgeMeansNonNull;
        return result.Success;

        (bool Success, LocalVariable? Receiver, bool EdgeMeansNonNull) Resolve(
            Instruction current, bool trueEdge, HashSet<LocalVariable> visited)
        {
            if (current is { OpCode: OpCode.Not, Operands: [_, LocalVariable negated] }
                && definitions.TryGetValue(negated, out var negatedDefinition)
                && visited.Add(negated))
                return Resolve(negatedDefinition, !trueEdge, visited);

            if (current is { OpCode: OpCode.Move, Operands: [_, LocalVariable copied] }
                && definitions.TryGetValue(copied, out var copiedDefinition)
                && visited.Add(copied))
                return Resolve(copiedDefinition, trueEdge, visited);

            if (current is not
                {
                    OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                    Operands: [_, var lhs, var rhs]
                })
                return (false, null, false);

            var local = lhs is Immediate { Value: 0 } ? rhs as LocalVariable
                : rhs is Immediate { Value: 0 } ? lhs as LocalVariable
                : null;
            if (local == null)
                return (false, null, false);

            return (true, local, (current.OpCode == OpCode.CheckNotEqual) == trueEdge);
        }
    }

    internal static bool TryGetRuntimeMethodPointerLoad(
        IOperand callTarget,
        MemoryOperand target,
        Dictionary<LocalVariable, Instruction> definitions,
        int pointerSizeBytes,
        out Instruction pointerLoad)
    {
        pointerLoad = null!;
        if (callTarget is not LocalVariable entry
            || target is not
            {
                Index: null,
                Scale: 0,
                Addend: 0,
                Base: LocalVariable { Type: RuntimeMethodInfoAnalysisContext }
                    methodInfoLocal
            }
            || !definitions.TryGetValue(entry, out var definition)
            || definition is not
            {
                OpCode: OpCode.Move,
                MemoryAccessSize: var accessSize,
                Operands:
                [
                    LocalVariable destination,
                    MemoryOperand
                    {
                        Base: LocalVariable source,
                        Index: null,
                        Scale: 0,
                        Addend: 0
                    }
                ]
            }
            || accessSize is not null && accessSize != pointerSizeBytes
            || !ReferenceEquals(destination, entry)
            || !ReferenceEquals(source, methodInfoLocal))
            return false;

        // Once a verified RuntimeMethodInfo* has been resolved to a managed MethodInfo,
        // the native +0 method-pointer load used only as IndirectCall target is dead.
        // The +8 invoker and all other MethodInfo fields are deliberately excluded.
        pointerLoad = definition;
        return true;
    }

    public static bool ResolveVirtualCalls(MethodAnalysisContext method)
        => ResolveVirtualCalls(method, method.ControlFlowGraph!.Instructions);

    internal static bool ResolveVirtualCalls(MethodAnalysisContext method, List<Instruction> instructions)
    {
        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
        var vtableOffset = GetVTableOffset(method.AppContext);
        // This exact Unity 2018.4 helper is fingerprinted in the original
        // Free Fire 1.62.2 binary. It consumes only R0 (Il2CppClass*);
        // stale caller stack words are not managed arguments to that helper.
        var verifiedArmV7ClassInitHelper =
            MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperTarget(
                method.AppContext, 0x00775150);
        var invokeDataSize = 2L * pointerSize;
        var changed = false;
        var traceVTable = method.FullName == "COW.COWGameEntry::RefreshConfigData"
            || method.FullName == "GCommon.GameEngine::LoadAndRun"
            || method.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext"
            || method.FullName == "GCommon.UIBaseController::Awake"
            || method.FullName == "GCommon.UIBaseController::UIOpen"
            || method.FullName == "GCommon.UIBaseController::CreateView"
            || (method.DeclaringType?.FullName == "GCommon.ConfigDataManager"
                && (method.Name == "ParseCSV" || method.Name == "LoadCsvText"));
        var traceVTableCount = 0;
        void TraceVTable(string message)
        {
            if (traceVTable && traceVTableCount++ < 500)
                Console.WriteLine($"[FFNOVA_VTABLE_TRACE] {method.FullName}: {message}");
        }
        var homeBlocks = new Dictionary<Instruction, Block>();
        foreach (var block in method.ControlFlowGraph!.Blocks)
            foreach (var instruction in block.Instructions)
                homeBlocks[instruction] = block;

        var loads = new Dictionary<LocalVariable, MemoryOperand>();
        var definitions = new Dictionary<LocalVariable, Instruction>();
        var discardableDispatchLoads = new HashSet<Instruction>();
        foreach (var instruction in instructions)
        {
            if (instruction.Destination is not LocalVariable destination)
                continue;

            definitions[destination] = instruction;
            if (instruction is { OpCode: OpCode.Move, Operands: [_, MemoryOperand { Index: null, Scale: 0 } load] })
                loads[destination] = load;
        }

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode is OpCode.Call or OpCode.CallVoid
                && instruction.Operands.FirstOrDefault() is MethodAnalysisContext directTarget)
            {
                CollectAlreadyResolvedDirectVirtualDispatchLoads(instruction, directTarget);
                continue;
            }

            if (instruction.OpCode is not (OpCode.IndirectCall or OpCode.IndirectJump))
                continue;

            var isTailCall = instruction.OpCode == OpCode.IndirectJump;

            if (SlotLoad(instruction.Operands[0]) is not { } target)
            {
                TraceVTable($"INDIRECT_SKIP no-slot-load; instruction={instruction}");
                continue;
            }
            TraceVTable($"INDIRECT target={target}; call={instruction}; targetBaseType={(target.Base as LocalVariable)?.Type?.GetType().Name ?? "<none>"}:{(target.Base as LocalVariable)?.Type?.FullName ?? "<unknown>"}");

            // A generic method RGCTX entry can provide the exact MethodInfo. Its method pointer
            // is the first pointer-sized field, so only resolve a plain +0 load from a typed
            // MethodInfo local; nearby fields (for example the invoker at +8) are different calls.
            if (target is { Index: null, Scale: 0, Addend: 0,
                    Base: LocalVariable { Type: RuntimeMethodInfoAnalysisContext { RepresentedMethod: { } representedMethod } } })
            {
                var callingConventions = representedMethod.AppContext.InstructionSet.CallingConventionResolver;
                if (callingConventions == null || !callingConventions.HasRawArgumentLayout(instruction, representedMethod.AppContext))
                    continue;

                var hasVerifiedDeadMethodPointerRead = TryGetRuntimeMethodPointerLoad(
                    instruction.Operands[0], target, definitions, pointerSize,
                    out var methodPointerRead);

                if (isTailCall)
                {
                    RewriteTailCall(instruction, representedMethod);
                    if (hasVerifiedDeadMethodPointerRead)
                        discardableDispatchLoads.Add(methodPointerRead);
                    changed = true;
                    continue;
                }

                if (representedMethod.IsVoid)
                    instruction.RemoveOperandAt(1); // discard the raw return-register placeholder

                instruction.OpCode = representedMethod.IsVoid ? OpCode.CallVoid : OpCode.Call;
                instruction.SetOperand(0, representedMethod);
                callingConventions.RemapRawArguments(instruction, representedMethod, method);
                if (hasVerifiedDeadMethodPointerRead)
                    discardableDispatchLoads.Add(methodPointerRead);
                changed = true;
                continue;
            }

            // When a vtable base is loaded directly from a managed object's header,
            // recover its static upper-bound type on demand. This is deliberately limited
            // to pointer-sized offset-zero loads from already typed managed references.
            if (target.Base is LocalVariable objectHeaderClass
                && objectHeaderClass.Type is not RuntimeClassTypeAnalysisContext)
                TryPromoteObjectHeaderClass(objectHeaderClass, target);

            if (target.Base is not LocalVariable { Type: RuntimeClassTypeAnalysisContext { RepresentedType: { } receiverType } } klassLocal)
            {
                TraceVTable($"INDIRECT_SKIP no-runtime-class; targetBase={target.Base}; baseContext={(target.Base as LocalVariable)?.Type?.GetType().Name ?? "<none>"}");
                continue;
            }

            var offset = target.Addend - vtableOffset;
            if (offset < 0 || offset % invokeDataSize != 0)
            {
                TraceVTable($"INDIRECT_SKIP bad-slot-offset; addend=0x{target.Addend:X}; vtable=0x{vtableOffset:X}; invokeDataSize={invokeDataSize}");
                continue;
            }

            var slot = (int)(offset / invokeDataSize);
            if (ResolveVTableSlot(method.AppContext, receiverType, slot) is not { } resolved)
            {
                TraceVTable($"INDIRECT_SKIP unresolved-slot; receiver={receiverType.FullName}; slot={slot}; vtableCount={receiverType.Definition?.VtableCount}");
                continue;
            }
            TraceVTable($"INDIRECT_RESOLVED receiver={receiverType.FullName}; slot={slot}; method={resolved.FullNameWithSignature}; target={target}; call={instruction}");

            var targetOperand = instruction.Operands[0];
            var assembly = resolved.DeclaringType?.DeclaringAssembly ?? method.DeclaringType?.DeclaringAssembly;

            // Capture the paired MethodInfo load before AAPCS argument remapping. The
            // remapper may remove/reorder the hidden argument; the native read still needs
            // to be tracked so the dead-load pass can remove it when it has no other use.
            Instruction? methodInfoRead = null;
            LocalVariable? methodInfoLocal = null;
            var methodInfoAmbiguous = false;
            for (var i = 1; i < instruction.Operands.Count; i++)
            {
                if (SlotLoad(instruction.Operands[i]) is not { } methodInfoLoad
                    || !ReferenceEquals(methodInfoLoad.Base, klassLocal)
                    || methodInfoLoad.Addend != target.Addend + pointerSize
                    || instruction.Operands[i] is not LocalVariable info
                    || !definitions.TryGetValue(info, out var read))
                    continue;

                if (methodInfoLocal != null && !ReferenceEquals(methodInfoLocal, info))
                {
                    methodInfoAmbiguous = true;
                    methodInfoRead = null;
                    methodInfoLocal = null;
                    break;
                }

                methodInfoLocal = info;
                methodInfoRead = read;
            }

            if (methodInfoAmbiguous)
                TraceVTable($"METHODINFO_CAPTURE ambiguous paired loads for target={target}");
            else
                TraceVTable($"METHODINFO_CAPTURE local={methodInfoLocal}; read={methodInfoRead}; expectedOffset=0x{target.Addend + pointerSize:X}");

            if (isTailCall)
            {
                var callingConventions = resolved.AppContext.InstructionSet.CallingConventionResolver;
                if (callingConventions == null || !callingConventions.HasRawArgumentLayout(instruction, resolved.AppContext))
                    continue;

                RewriteTailCall(instruction, resolved);
            }
            else
            {
                instruction.OpCode = OpCode.Call; // same operand layout as IndirectCall, and we've resolved it now
                instruction.SetOperand(0, resolved);
                resolved.AppContext.InstructionSet.CallingConventionResolver?.RemapRawArguments(instruction, resolved, method);
            }

            // Keep the symbolic MethodInfo annotation when the raw hidden operand survived
            // remapping. If remapping consumed it, methodInfoRead above still identifies the
            // exact native instruction for the dead-dispatch-load analysis.
            if (methodInfoLocal != null && assembly != null)
                for (var i = 1; i < instruction.Operands.Count; i++)
                    if (ReferenceEquals(instruction.Operands[i], methodInfoLocal))
                    {
                        instruction.SetOperand(i, new RuntimeMethodInfoAnalysisContext(resolved, assembly));
                        break;
                    }

            // The native call dispatched through this object's vtable. A reference-type
            // callvirt preserves dispatch and the null check performed by the klass load.
            var receiverIndex = instruction.OpCode == OpCode.CallVoid ? 1 : 2;
            var receiverMatches = instruction.Operands.Count > receiverIndex
                && loads.TryGetValue(klassLocal, out var klassLoad)
                && klassLoad is { Addend: 0, Base: LocalVariable klassReceiver }
                && ReferenceEquals(FollowCopies(instruction.Operands[receiverIndex]), FollowCopies(klassReceiver));
            var canPreserveVirtualDispatch = !receiverType.IsValueType
                && resolved is { IsVirtual: true, IsStatic: false, DeclaringType.IsValueType: false }
                && receiverMatches;
            TraceVTable($"DISPATCH method={resolved.FullNameWithSignature}; virtual={resolved.IsVirtual}; static={resolved.IsStatic}; receiverIndex={receiverIndex}; operandCount={instruction.Operands.Count}; klassLocal={klassLocal}; receiverMatches={receiverMatches}; canPreserve={canPreserveVirtualDispatch}");
            if (canPreserveVirtualDispatch)
            {
                instruction.NullCheckReceiver = true;
                var targetRead = targetOperand is LocalVariable pointer
                    && definitions.TryGetValue(pointer, out var pointerRead) ? pointerRead : null;
                var argumentsSupported = instruction.Operands.Skip(receiverIndex + 1).Take(resolved.Parameters.Count)
                    .All(argument => argument is LocalVariable or Immediate or StringLiteral or FloatLiteral or DoubleLiteral);
                TraceVTable($"DISPATCH_ARGUMENTS supported={argumentsSupported}; targetRead={targetRead}; methodInfoRead={methodInfoRead}; klassRead={definitions[klassLocal]}");
                if (argumentsSupported)
                    CollectDispatchLoads(instruction, definitions[klassLocal], targetRead, methodInfoRead);
            }

            changed = true;
        }

        if (discardableDispatchLoads.Count > 0)
            DeadCodeEliminator.Run(method.ControlFlowGraph!, discardableDispatchLoads);

        return changed;

        IOperand FollowCopies(IOperand value)
        {
            var seen = new HashSet<LocalVariable>();
            while (value is LocalVariable local && seen.Add(local)
                   && definitions.TryGetValue(local, out var definition)
                   && definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                value = source;
            return value;
        }

        void CollectAlreadyResolvedDirectVirtualDispatchLoads(
            Instruction call, MethodAnalysisContext targetMethod)
        {
            // Some IL2CPP BLX instructions are already resolved to a managed virtual
            // MethodInfo before ResolveVirtualCalls runs. Their native method-pointer
            // and MethodInfo reads remain as dead integer loads beside the managed call.
            // Remove only the exact vtable pair whose metadata slot resolves to this
            // same virtual method and whose receiver has a dominating non-null proof.
            if (method.AppContext.InstructionSet is not ArmV7InstructionSet
                || !method.AppContext.Binary.is32Bit
                || method.AppContext.MetadataVersion != 24.1f
                || !targetMethod.IsVirtual
                || targetMethod.IsStatic
                || targetMethod.DeclaringType?.IsValueType == true)
                return;

            var receiverIndex = call.OpCode == OpCode.CallVoid ? 1 : 2;
            if (receiverIndex >= call.Operands.Count
                || call.Operands[receiverIndex] is not LocalVariable receiver
                || receiver.Type is not { } receiverType
                || !IlGenerator.IsManagedReference(receiverType)
                || !homeBlocks.TryGetValue(call, out var callBlock))
                return;

            var callIndex = callBlock.Instructions.IndexOf(call);
            if (callIndex < 0)
                return;

            foreach (var klassRead in instructions)
            {
                if (klassRead is not
                    {
                        OpCode: OpCode.Move,
                        Operands:
                        [
                            LocalVariable klassLocal,
                            MemoryOperand
                            {
                                Base: LocalVariable headerReceiver,
                                Index: null,
                                Scale: 0,
                                Addend: 0
                            }
                        ]
                    }
                    || !ReferenceEquals(headerReceiver, receiver)
                    || !IsArmV7ManagedObjectHeaderRead(klassRead, pointerSize)
                    || !homeBlocks.TryGetValue(klassRead, out var klassBlock)
                    || !ReferenceEquals(klassBlock, callBlock))
                    continue;

                var klassIndex = callBlock.Instructions.IndexOf(klassRead);
                if (klassIndex < 0 || klassIndex >= callIndex)
                    continue;

                var nonNullProven = receiver.IsThis
                    || IsVerifiedArmV7DominatedNonNullDispatchRead(klassRead, call, receiver)
                    || IsVerifiedArmV7NonNullGuardCoverage(
                        method.ControlFlowGraph!, klassRead, call, receiver, definitions)
                    || HasDirectNonNullEdge(callBlock, receiver);
                if (!nonNullProven)
                {
                    TraceVTable(
                        $"DIRECT_CALL_VTABLE_KEEP no-nonnull-proof; receiver={receiver}; "
                        + $"classRead={klassRead}; call={call}");
                    continue;
                }

                foreach (var methodRead in callBlock.Instructions
                    .Skip(klassIndex + 1).Take(callIndex - klassIndex - 1))
                {
                    if (!IsArmV7VTableEntryLoad(methodRead, klassLocal, pointerSize, vtableOffset)
                        || methodRead.Operands.Count < 2
                        || methodRead.Operands[0] is not LocalVariable
                        || methodRead.Operands[1] is not MemoryOperand methodMemory)
                        continue;

                    var entryOffset = methodMemory.Addend - vtableOffset;
                    if (entryOffset < 0 || entryOffset % invokeDataSize != 0)
                        continue;

                    var slot = (int)(entryOffset / invokeDataSize);
                    var slotMethod = ResolveVTableSlot(method.AppContext, receiverType, slot);
                    if (slotMethod == null
                        || !string.Equals(
                            slotMethod.FullNameWithSignature,
                            targetMethod.FullNameWithSignature,
                            StringComparison.Ordinal))
                        continue;

                    var expectedInfoOffset = methodMemory.Addend + pointerSize;
                    var methodInfoRead = callBlock.Instructions
                        .Skip(callBlock.Instructions.IndexOf(methodRead) + 1)
                        .Take(callIndex - callBlock.Instructions.IndexOf(methodRead) - 1)
                        .FirstOrDefault(candidate =>
                            IsArmV7VTableEntryLoad(candidate, klassLocal, pointerSize, vtableOffset)
                            && candidate.Operands.Count >= 2
                            && candidate.Operands[1] is MemoryOperand infoMemory
                            && infoMemory.Addend == expectedInfoOffset);

                    if (methodInfoRead == null
                        || !IsDeadVTableEntryLoad(methodRead, klassLocal)
                        || !IsDeadVTableEntryLoad(methodInfoRead, klassLocal))
                        continue;

                    call.NullCheckReceiver = true;
                    discardableDispatchLoads.Add(methodRead);
                    discardableDispatchLoads.Add(methodInfoRead);
                    discardableDispatchLoads.Add(klassRead);
                    changed = true;
                    TraceVTable(
                        $"DIRECT_CALL_VTABLE_CLEANUP receiver={receiverType.FullName}; "
                        + $"slot={slot}; method={targetMethod.FullNameWithSignature}; "
                        + $"classRead={klassRead}; methodRead={methodRead}; methodInfoRead={methodInfoRead}; "
                        + $"call={call}");
                    break;
                }
            }
        }

        void CollectDispatchLoads(Instruction call, Instruction klassRead, Instruction? targetRead, Instruction? methodInfoRead)
        {
            // Only discard the raw reads if the call can perform the check at the same
            // point in the observable sequence. Reads with other consumers remain live.
            var block = homeBlocks[call];
            var first = block.Instructions.IndexOf(klassRead);
            var last = block.Instructions.IndexOf(call);
            var classReceiver = klassRead.Operands[1] is MemoryOperand
                { Base: LocalVariable receiver }
                ? receiver
                : null;
            var splitBlockVerified = classReceiver != null
                && IsVerifiedArmV7SplitBlockDispatchRead(
                    method.ControlFlowGraph!, klassRead, call, classReceiver, definitions);
            var dominatedNonNullVerified = classReceiver != null
                && IsVerifiedArmV7DominatedNonNullDispatchRead(klassRead, call, classReceiver);
            var allPredecessorsGuarded = classReceiver != null
                && IsVerifiedArmV7NonNullGuardCoverage(
                    method.ControlFlowGraph!, klassRead, call, classReceiver, definitions);
            var checkedReceiver = splitBlockVerified || dominatedNonNullVerified
                || allPredecessorsGuarded
                || classReceiver != null && HasDirectNonNullEdge(block, classReceiver);
            TraceVTable($"COLLECT_NONNULL classReadBlock={homeBlocks[klassRead].ID}; callBlock={block.ID}; "
                + $"receiver={classReceiver}; split={splitBlockVerified}; dominated={dominatedNonNullVerified}; "
                + $"allPredecessorsGuarded={allPredecessorsGuarded}; checked={checkedReceiver}");
            if (!allPredecessorsGuarded && classReceiver != null
                && method.FullName == "GCommon.GameEngine::LoadAndRun"
                && homeBlocks.TryGetValue(klassRead, out var guardedClassBlock))
            {
                var edgeDetails = string.Join(" || ", guardedClassBlock.Predecessors.Select(predecessor =>
                {
                    var tail = string.Join(" | ", predecessor.Instructions
                        .Skip(Math.Max(0, predecessor.Instructions.Count - 6)));
                    var edges = string.Join(",", predecessor.Successors.Select(successor =>
                        $"B{successor.ID}:{IsVerifiedNonNullGuardEdge(predecessor, successor, classReceiver, definitions)}"));
                    return $"pred=B{predecessor.ID}; tail=[{tail}]; edges=[{edges}]";
                }));
                TraceVTable($"GUARD_PATH_DIAGNOSTICS classBlock=B{guardedClassBlock.ID}; {edgeDetails}");
            }

            if (first < 0 || first >= last)
            {

                TraceVTable($"COLLECT_SPLIT_BLOCK block={block.ID}; klassBlock="
                    + $"{(homeBlocks.TryGetValue(klassRead, out var classBlock) ? classBlock.ID : -1)}; "
                    + $"first={first}; last={last}; checkedReceiver={checkedReceiver}; "
                    + $"verified={splitBlockVerified}; preds=[{string.Join(",", block.Predecessors.Select(x => x.ID))}]; "
                    + $"klassRead={klassRead}; call={call}");

                if (!splitBlockVerified && !dominatedNonNullVerified)
                    return;

                // The class header was loaded in the unique null-check predecessor.
                // The call has already become a managed virtual call and carries its own
                // null check. Mark only vtable-entry reads from this exact Il2CppClass
                // whose produced locals have no remaining consumers. DCE keeps any load
                // that still feeds another observable operation.
                if (klassRead.Destination is not LocalVariable splitClassPointer)
                    return;

                foreach (var candidate in instructions)
                    if (IsDeadVTableEntryLoad(candidate, splitClassPointer))
                        discardableDispatchLoads.Add(candidate);

                discardableDispatchLoads.Add(klassRead);
                TraceVTable($"COLLECT_SPLIT_ACCEPT klassRead={klassRead}; deadVtableReads="
                    + $"{discardableDispatchLoads.Count}; classPointer={splitClassPointer}");
                return;
            }
            TraceVTable($"COLLECT_BEGIN block={block.ID}; first={first}; last={last}; predecessors={string.Join(",", block.Predecessors.Select(x => x.ID))}; checkedReceiver={checkedReceiver}; targetRead={targetRead}; methodInfoRead={methodInfoRead}");
            for (var i = first + 1; i < last; i++)
            {
                var candidate = block.Instructions[i];
                if (candidate == targetRead || candidate == methodInfoRead || candidate.OpCode == OpCode.Nop
                    || candidate is { OpCode: OpCode.Move, Operands: [LocalVariable, LocalVariable or Immediate] }
                    || candidate is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand] }
                        && (!checkedReceiver || !IsDeadVTableEntryLoad(candidate, klassRead.Destination as LocalVariable))
                    || checkedReceiver && candidate.OpCode == OpCode.PackFloatAggregate
                        && candidate.Operands.Skip(2).All(operand => operand is LocalVariable or FloatLiteral or DoubleLiteral)
                    || IsArmV7SafeDispatchFieldLoad(
                        candidate, classReceiver, checkedReceiver, pointerSize, definitions)
                    || checkedReceiver && classReceiver != null
                        && IsArmV7SameReceiverFieldStore(candidate, classReceiver, pointerSize, definitions))
                    continue;

                // A resolved call can leave its vtable method-pointer and MethodInfo loads
                // unused when the +8 entry was not matched as a hidden argument. Once a direct
                // non-null guard dominates the call, these exact pointer-sized vtable reads are
                // redundant; removing them also lets the class-header load die.
                if (checkedReceiver && IsDeadVTableEntryLoad(candidate, klassRead.Destination as LocalVariable))
                {
                    discardableDispatchLoads.Add(candidate);
                    continue;
                }

                TraceVTable($"COLLECT_STOP block={block.ID}; index={i}; candidate={candidate}; checkedReceiver={checkedReceiver}");
                return;
            }

            discardableDispatchLoads.Add(klassRead);
            TraceVTable($"COLLECT_ACCEPT klassRead={klassRead}; targetRead={targetRead}; methodInfoRead={methodInfoRead}; candidates={discardableDispatchLoads.Count}");
            if (targetRead != null && homeBlocks.TryGetValue(targetRead, out var targetBlock) && targetBlock == block)
                discardableDispatchLoads.Add(targetRead);
            if (methodInfoRead != null && homeBlocks.TryGetValue(methodInfoRead, out var methodInfoBlock) && methodInfoBlock == block)
                discardableDispatchLoads.Add(methodInfoRead);
        }

        bool IsDeadVTableEntryLoad(Instruction candidate, LocalVariable? klassLocal)
        {
            var vtableShape = IsArmV7VTableEntryLoad(candidate, klassLocal, pointerSize, vtableOffset);
            if (!vtableShape || candidate.Operands[0] is not LocalVariable value)
            {
                if (traceVTable
                    && klassLocal != null
                    && candidate is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand rejectedRead] }
                    && ReferenceEquals(rejectedRead.Base, klassLocal)
                    && rejectedRead.Addend >= vtableOffset)
                    TraceVTable($"DEAD_VTABLE_REJECT shape=false; read={candidate}; accessSize={candidate.MemoryAccessSize}; "
                        + $"pointerSize={pointerSize}; vtableOffset=0x{vtableOffset:X}; baseMatch={ReferenceEquals(rejectedRead.Base, klassLocal)}");
                return false;
            }

            var traceClassInitTrailingArgument = traceVTable
                && method.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext"
                && candidate is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand { Addend: 0x1A4 }] };
            if (traceClassInitTrailingArgument)
            {
                var helperCandidates = instructions
                    .Where(consumer => consumer.IsCall
                        && consumer.Operands.FirstOrDefault() is Immediate { UnsignedValue: 0x00775150 })
                    .Select(consumer => $"call={consumer}; trailingOperandMatch={consumer.Operands.OfType<LocalVariable>().Any(local => IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(consumer, local))}")
                    .Take(8);
                TraceVTable($"CLASS_INIT_TRAILING_PROOF fingerprintVerified={verifiedArmV7ClassInitHelper}; "
                    + $"helperCalls=[{string.Join(" || ", helperCandidates)}]");
            }

            var onlyCopies = HasOnlyRemovableMoveConsumers(
                instructions, candidate, value,
                allowVerifiedArmV7ClassInitHelperTrailingArguments: verifiedArmV7ClassInitHelper,
                trace: traceClassInitTrailingArgument ? message => TraceVTable(message) : null);
            if (traceVTable
                && method.FullName == "GCommon.GameEngine+<LoadGameProcess>c__Iterator3::MoveNext"
                && candidate is { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand checkedRead] }
                && checkedRead.Addend >= 0x1A0 && checkedRead.Addend <= 0x1A8)
            {
                var consumers = string.Join(" || ", instructions
                    .Where(instruction => instruction != candidate
                        && DeadCodeEliminator.UsedLocals(instruction)
                            .Any(used => ReferenceEquals(used, value)))
                    .Select(instruction => instruction.ToString())
                    .Take(12));
                TraceVTable($"DEAD_VTABLE_CHECK read={candidate}; shape={vtableShape}; onlyCopies={onlyCopies}; "
                    + $"value={value}; consumers=[{(consumers.Length == 0 ? "<none>" : consumers)}]");
            }
            return onlyCopies;
        }

        bool IsVerifiedArmV7DominatedNonNullDispatchRead(
            Instruction klassRead, Instruction call, LocalVariable receiver)
        {
            if (!homeBlocks.TryGetValue(klassRead, out var classBlock)
                || !homeBlocks.TryGetValue(call, out var callBlock))
                return false;

            var classIndex = classBlock.Instructions.IndexOf(klassRead);
            var callIndex = callBlock.Instructions.IndexOf(call);
            if (classIndex < 0 || callIndex < 0
                || classBlock == callBlock && classIndex >= callIndex)
                return false;

            var dominators = new DominatorInfo(method.ControlFlowGraph!);
            if (classBlock != callBlock && !dominators.Dominates(classBlock, callBlock))
                return false;

            var stableReceiver = FollowCopies(receiver) as LocalVariable;
            if (receiver.IsThis || stableReceiver?.IsThis == true)
                return true;

            if (HasDominatingManagedFieldDereference(receiver, stableReceiver, classBlock, classIndex, dominators))
            {
                TraceVTable($"NONNULL_DOMINATED_BY_FIELD_DEREFERENCE class=B{classBlock.ID}; "
                    + $"receiver={receiver}; an earlier instance-field load already null-checked it");
                return true;
            }

            foreach (var guard in method.ControlFlowGraph!.Blocks)
            {
                if (guard.Successors.Count != 2
                    || guard.Instructions.LastOrDefault() is not
                        { OpCode: OpCode.ConditionalJump, Operands: [Block taken, LocalVariable predicate] }
                    || !definitions.TryGetValue(predicate, out var comparison))
                    continue;

                foreach (var successor in guard.Successors)
                {
                    var predicateTrueEdge = ReferenceEquals(successor, taken);
                    if (!IsNonNullGuardEdge(comparison, receiver, predicateTrueEdge, definitions)
                        && (stableReceiver == null
                            || !IsNonNullGuardEdge(comparison, stableReceiver, predicateTrueEdge, definitions)))
                        continue;

                    if (dominators.Dominates(successor, classBlock)
                        && dominators.Dominates(successor, callBlock))
                    {
                        TraceVTable($"NONNULL_DOMINATES guard=B{guard.ID}; nonNull=B{successor.ID}; "
                            + $"class=B{classBlock.ID}; call=B{callBlock.ID}; receiver={receiver}");
                        return true;
                    }
                }
            }

            return false;
        }

        bool HasDominatingManagedFieldDereference(
            LocalVariable receiver,
            LocalVariable? stableReceiver,
            Block useBlock,
            int useIndex,
            DominatorInfo dominators)
        {
            var receiverValue = FollowCopies(receiver) as LocalVariable ?? receiver;
            var stableValue = stableReceiver ?? receiverValue;

            foreach (var candidateBlock in method.ControlFlowGraph!.Blocks)
            {
                if (!dominators.Dominates(candidateBlock, useBlock))
                    continue;

                for (var i = 0; i < candidateBlock.Instructions.Count; i++)
                {
                    if (candidateBlock == useBlock && i >= useIndex)
                        break;

                    if (candidateBlock.Instructions[i] is not
                        {
                            OpCode: OpCode.Move,
                            Operands: [LocalVariable, FieldReference
                                { Field.IsStatic: false, Local: var fieldReceiver }]
                        })
                        continue;

                    var fieldReceiverValue = FollowCopies(fieldReceiver) as LocalVariable ?? fieldReceiver;
                    if (ReferenceEquals(fieldReceiverValue, receiverValue)
                        || ReferenceEquals(fieldReceiverValue, stableValue))
                        return true;
                }
            }

            return false;
        }

        bool HasDirectNonNullEdge(Block block, LocalVariable receiver)
        {
            if (block.Predecessors is not [var guard] || guard.Successors.Count != 2
                || guard.Instructions.LastOrDefault() is not
                    { OpCode: OpCode.ConditionalJump, Operands: [Block taken, LocalVariable predicate] }
                || !definitions.TryGetValue(predicate, out var comparison))
                return false;

            return IsNonNullGuardEdge(comparison, receiver, predicateTrueEdge: taken == block, definitions);
        }

        void RewriteTailCall(Instruction tailCall, MethodAnalysisContext targetMethod)
        {
            var callingConventions = targetMethod.AppContext.InstructionSet.CallingConventionResolver;
            var capturedStackArguments = tailCall.CapturedStackArgumentOperandIndices.ToArray();
            var operands = new List<IOperand> { targetMethod };
            LocalVariable? result = null;

            // The raw X0 return-register placeholder is not a destination until the tail target
            // has been identified. Rebuild the ordinary call layout and carry its result to RET.
            if (!targetMethod.IsVoid)
            {
                result = new LocalVariable("virtualTailCallResult",
                    callingConventions?.ReturnRegister(targetMethod) ?? new Register(null, "X0"),
                    targetMethod.ReturnType);
                operands.Add(result);
            }

            operands.AddRange(tailCall.Operands.Skip(2));
            tailCall.SetOperands(operands);

            // Rebuilding IndirectCall as CallVoid removes the raw return-register placeholder.
            // Rebase the captured stack-slot indices to the new call layout before remapping.
            var captureIndexShift = targetMethod.IsVoid ? -1 : 0;
            foreach (var capture in capturedStackArguments)
            {
                var rebasedIndex = capture.Value + captureIndexShift;
                if (rebasedIndex >= 0 && rebasedIndex < tailCall.Operands.Count)
                    tailCall.CapturedStackArgumentOperandIndices[capture.Key] = rebasedIndex;
            }

            tailCall.OpCode = targetMethod.IsVoid ? OpCode.CallVoid : OpCode.Call;
            callingConventions?.RemapRawArguments(tailCall, targetMethod, method);

            if (!homeBlocks.TryGetValue(tailCall, out var block))
                return;

            List<IOperand> returnOperands = !method.IsVoid && result is { } returnValue
                ? [returnValue]
                : [];
            block.AddInstruction(new Instruction(-1, OpCode.Return, returnOperands));
            block.CalculateBlockType();
        }

        bool TryPromoteObjectHeaderClass(LocalVariable classLocal, MemoryOperand vtableTarget)
        {
            if (method.AppContext.InstructionSet is not ArmV7InstructionSet
                || method.AppContext.MetadataVersion != 24.1f
                || !method.AppContext.Binary.is32Bit
                || vtableTarget.Index != null || vtableTarget.Scale != 0
                || vtableTarget.Addend < vtableOffset
                || (vtableTarget.Addend - vtableOffset) % invokeDataSize != 0
                || !loads.TryGetValue(classLocal, out var headerLoad)
                || headerLoad is not { Base: LocalVariable receiver, Addend: 0, Index: null, Scale: 0 }
                || !definitions.TryGetValue(classLocal, out var headerRead)
                || !IsArmV7ManagedObjectHeaderRead(headerRead, pointerSize)
                || receiver.Type is not { } receiverType
                || !IlGenerator.IsManagedReference(receiverType)
                || method.DeclaringType?.DeclaringAssembly is not { } assembly)
                return false;

            if (classLocal.Type is { } existing)
            {
                var isIl2CppClassWrapper = existing is GenericInstanceTypeAnalysisContext genericClass
                    && genericClass.GenericType.Name == "Il2CppClass";
                if (existing is not (PointerTypeAnalysisContext or RuntimeClassTypeAnalysisContext)
                    && !isIl2CppClassWrapper
                    && existing.FullName is not ("System.IntPtr" or "System.UIntPtr" or "System.Int32" or "System.UInt32"))
                    return false;
            }

            classLocal.Type = new RuntimeClassTypeAnalysisContext(
                receiverType, assembly, isVirtualDispatchOnly: true);
            changed = true;
            TraceVTable(
                $"OBJECT_HEADER_VTABLE_INFERRED classPointer={classLocal.Name}; "
                + $"receiver={receiver.Name}; receiverType={receiverType.FullName}; "
                + $"targetOffset=0x{vtableTarget.Addend:X}");
            return true;
        }

        MemoryOperand? SlotLoad(IOperand operand) => operand switch
        {
            MemoryOperand { Index: null, Scale: 0 } inlined => inlined,
            LocalVariable local when loads.TryGetValue(local, out var load) => load,
            _ => null
        };
    }

    internal static bool IsArmV7SafeDispatchFieldLoad(
        Instruction candidate,
        LocalVariable? dispatchReceiver,
        bool dispatchReceiverNonNull,
        int pointerSize,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (pointerSize <= 0
            || candidate is not
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable, FieldReference
                        {
                            Field.IsStatic: false,
                            Field.FieldType: not CustomModifierTypeAnalysisContext,
                            Offset: var fieldOffset,
                            Local: var fieldReceiver
                        }]
                }
            || fieldOffset < pointerSize)
            return false;

        static LocalVariable FollowCopies(
            LocalVariable value,
            IReadOnlyDictionary<LocalVariable, Instruction> definitions)
        {
            var seen = new HashSet<LocalVariable>();
            while (seen.Add(value)
                && definitions.TryGetValue(value, out var definition)
                && definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                value = source;
            return value;
        }

        var stableFieldReceiver = FollowCopies(fieldReceiver, definitions);
        if (stableFieldReceiver.IsThis)
            return true;

        return dispatchReceiverNonNull
            && dispatchReceiver != null
            && ReferenceEquals(stableFieldReceiver, FollowCopies(dispatchReceiver, definitions));
    }

    internal static bool IsArmV7SameReceiverFieldStore(
        Instruction candidate,
        LocalVariable receiver,
        int pointerSize,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (pointerSize <= 0
            || candidate is not { OpCode: OpCode.Move, Operands: [var destination, _] })
            return false;

        LocalVariable? storeReceiver = null;
        long offset = -1;
        switch (destination)
        {
            case FieldReference
            {
                Field.IsStatic: false,
                Field.FieldType: not CustomModifierTypeAnalysisContext,
                Offset: var fieldOffset,
                Local: var fieldReceiver
            }:
                storeReceiver = fieldReceiver;
                offset = fieldOffset;
                break;
            case MemoryOperand
            {
                Base: LocalVariable memoryReceiver,
                Index: null,
                Scale: 0,
                Addend: var memoryOffset
            }:
                storeReceiver = memoryReceiver;
                offset = memoryOffset;
                break;
        }

        // The object header/vtable pointer occupies [0, pointerSize). Only
        // pass through writes that start strictly beyond that immutable header.
        if (storeReceiver == null
            || offset < pointerSize
            || candidate.MemoryAccessSize is int accessSize && accessSize <= 0)
            return false;

        static LocalVariable FollowCopies(
            LocalVariable value,
            IReadOnlyDictionary<LocalVariable, Instruction> definitions)
        {
            var seen = new HashSet<LocalVariable>();
            while (seen.Add(value)
                && definitions.TryGetValue(value, out var definition)
                && definition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                value = source;
            return value;
        }

        return ReferenceEquals(
            FollowCopies(storeReceiver, definitions),
            FollowCopies(receiver, definitions));
    }

    internal static bool IsArmV7VTableEntryLoad(
        Instruction candidate,
        LocalVariable? klassLocal,
        int pointerSize,
        int vtableOffset)
    {
        if (pointerSize <= 0
            || klassLocal == null
            || candidate is not
                {
                    OpCode: OpCode.Move,
                    Operands: [LocalVariable, MemoryOperand
                        { Base: LocalVariable baseLocal, Index: null, Scale: 0 } memory]
                }
            || !ReferenceEquals(baseLocal, klassLocal)
            || candidate.MemoryAccessSize is int accessSize && accessSize != pointerSize)
            return false;

        // IL2CPP ARMv7 VirtualInvokeData is exactly two native pointers:
        // method pointer followed by MethodInfo*. Accept only either lane of
        // an aligned entry in the class vtable, never an arbitrary object field.
        var invokeDataSize = 2L * pointerSize;
        var entryOffset = memory.Addend - vtableOffset;
        var fieldOffset = entryOffset % invokeDataSize;
        return entryOffset >= 0 && (fieldOffset == 0 || fieldOffset == pointerSize);
    }

    internal static bool IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(
        Instruction consumer, LocalVariable local)
    {
        if (!consumer.IsCall
            || consumer.Operands.FirstOrDefault() is not Immediate target
            || target.UnsignedValue != 0x00775150)
            return false;

        // [target, result, arg0, ...] for Call; [target, arg0, ...] for CallVoid.
        // The verified helper consumes arg0 only. If this local aliases arg0 as
        // well as a trailing word, its use is not dead and must remain live.
        var firstArgumentIndex = consumer.OpCode == OpCode.CallVoid ? 1 : 2;
        if (consumer.Operands.Count <= firstArgumentIndex
            || ReferenceEquals(consumer.Operands[firstArgumentIndex], local))
            return false;

        for (var i = firstArgumentIndex + 1; i < consumer.Operands.Count; i++)
            if (ReferenceEquals(consumer.Operands[i], local))
                return true;

        return false;
    }

    internal static bool HasOnlyRemovableMoveConsumers(
        IReadOnlyList<Instruction> instructions,
        Instruction sourceInstruction,
        LocalVariable sourceLocal,
        bool allowVerifiedArmV7ClassInitHelperTrailingArguments = false,
        Action<string>? trace = null)
    {
        // Walk the complete Move/Phi consumer graph iteratively. Phi nodes may
        // form loop-carried SCCs (for example multiple versions of stack_-44).
        // Re-visiting a node is not an observable use: accept the SCC only after
        // every outgoing consumer edge has been checked and no non-copy consumer
        // was found anywhere in the reachable component.
        var visited = new HashSet<LocalVariable>();
        var pending = new Queue<LocalVariable>();
        pending.Enqueue(sourceLocal);

        while (pending.Count != 0)
        {
            var local = pending.Dequeue();
            if (!visited.Add(local))
                continue;

            foreach (var consumer in instructions)
            {
                if (ReferenceEquals(consumer, sourceInstruction))
                    continue;

                if (allowVerifiedArmV7ClassInitHelperTrailingArguments
                    && IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(consumer, local))
                {
                    trace?.Invoke(
                        $"CONSUMER_IGNORED_VERIFIED_CLASS_INIT_TRAILING local={local}; consumer={consumer}");
                    continue;
                }

                if (!DeadCodeEliminator.UsedLocals(consumer)
                    .Any(used => ReferenceEquals(used, local)))
                    continue;

                if (consumer is
                    {
                        OpCode: OpCode.Move,
                        Operands: [LocalVariable destination, LocalVariable source]
                    }
                    && ReferenceEquals(source, local))
                {
                    trace?.Invoke(
                        $"CONSUMER_COPY local={local}; destination={destination}; instruction={consumer}");
                    pending.Enqueue(destination);
                    continue;
                }

                if (consumer is
                    {
                        OpCode: OpCode.Phi,
                        Operands: [LocalVariable phiDestination, ..]
                    }
                    && consumer.Operands.Skip(1).Any(input => ReferenceEquals(input, local)))
                {
                    trace?.Invoke(
                        $"CONSUMER_PHI local={local}; destination={phiDestination}; instruction={consumer}");
                    pending.Enqueue(phiDestination);
                    continue;
                }

                trace?.Invoke($"CONSUMER_OBSERVABLE local={local}; consumer={consumer}");
                return false;
            }
        }

        trace?.Invoke(
            $"CONSUMER_COMPONENT_DEAD root={sourceLocal}; visited=[{string.Join(",", visited)}]");
        return true;
    }

    internal static bool IsNonNullGuardEdge(
        Instruction predicateDefinition, LocalVariable receiver, bool predicateTrueEdge)
    {
        // Direct pointer comparison used by most managed null guards.
        if (predicateDefinition is
            {
                OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                Operands: [_, var lhs, var rhs]
            }
            && (lhs is Immediate { Value: 0 } && ReferenceEquals(rhs, receiver)
                || rhs is Immediate { Value: 0 } && ReferenceEquals(lhs, receiver)))
        {
            var trueMeansNonNull = predicateDefinition.OpCode == OpCode.CheckNotEqual;
            return trueMeansNonNull == predicateTrueEdge;
        }

        // UnityEngine.Object overloads null comparison. On the true edge of
        // op_Inequality(receiver, null), the managed Unity object is non-null.
        // Restrict this to the exact static bool overload with this receiver and a
        // literal null argument; do not generalize to arbitrary calls returning bool.
        if (predicateDefinition is not
            {
                OpCode: OpCode.Call,
                Operands: [MethodAnalysisContext target, LocalVariable result, var firstArgument, var secondArgument]
            }
            || !ReferenceEquals(result, predicateDefinition.Destination)
            || target.Name != "op_Inequality"
            || target.DeclaringType?.FullName != "UnityEngine.Object"
            || !target.IsStatic
            || target.ReturnType.FullName != "System.Boolean"
            || target.Parameters.Count != 2)
            return false;

        var exactArguments =
            ReferenceEquals(firstArgument, receiver) && secondArgument is Immediate { Value: 0 }
            || ReferenceEquals(secondArgument, receiver) && firstArgument is Immediate { Value: 0 };
        return exactArguments && predicateTrueEdge;
    }

    internal static bool IsVerifiedArmV7SplitBlockDispatchRead(
        ISILControlFlowGraph cfg,
        Instruction classRead,
        Instruction call,
        LocalVariable receiver,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (classRead is not
                { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand
                    { Base: LocalVariable classReceiver, Index: null, Scale: 0, Addend: 0 }] }
            || !ReferenceEquals(classReceiver, receiver))
            return false;

        Block? classBlock = null;
        Block? callBlock = null;
        foreach (var block in cfg.Blocks)
        {
            if (block.Instructions.Contains(classRead))
                classBlock = block;
            if (block.Instructions.Contains(call))
                callBlock = block;
        }

        if (classBlock == null || callBlock == null || ReferenceEquals(classBlock, callBlock)
            || classBlock.Predecessors is not [var guard]
            || guard.Successors.Count != 2
            || !guard.Successors.Contains(classBlock)
            || guard.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block taken, LocalVariable predicate] }
            || !definitions.TryGetValue(predicate, out var comparison))
            return false;

        var readIndex = classBlock.Instructions.IndexOf(classRead);
        if (readIndex < 0 || readIndex >= classBlock.Instructions.Count - 1
            || !IsNonNullGuardEdge(comparison, receiver, predicateTrueEdge: ReferenceEquals(taken, classBlock), definitions))
            return false;

        // The guarded class read must execute on every path to the resolved call.
        // This supports intervening branches/joins while rejecting paths that can
        // bypass the class-header read and reach the call with a different local value.
        return new DominatorInfo(cfg).Dominates(classBlock, callBlock);
    }

    internal static bool IsVerifiedArmV7NonNullGuardCoverage(
        ISILControlFlowGraph cfg,
        Instruction classRead,
        Instruction call,
        LocalVariable receiver,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (classRead is not
                { OpCode: OpCode.Move, Operands: [LocalVariable, MemoryOperand
                    { Base: LocalVariable classReceiver, Index: null, Scale: 0, Addend: 0 }] }
            || !ReferenceEquals(classReceiver, receiver))
            return false;

        Block? classBlock = null;
        Block? callBlock = null;
        foreach (var block in cfg.Blocks)
        {
            if (block.Instructions.Contains(classRead))
                classBlock = block;
            if (block.Instructions.Contains(call))
                callBlock = block;
        }

        if (classBlock == null || callBlock == null)
            return false;

        var classIndex = classBlock.Instructions.IndexOf(classRead);
        var callIndex = callBlock.Instructions.IndexOf(call);
        if (classIndex < 0 || callIndex < 0
            || classBlock == callBlock && classIndex >= callIndex)
            return false;

        var dominators = new DominatorInfo(cfg);
        if (classBlock != callBlock && !dominators.Dominates(classBlock, callBlock))
            return false;

        var stableReceiver = receiver;
        var copyVisited = new HashSet<LocalVariable>();
        while (copyVisited.Add(stableReceiver)
            && definitions.TryGetValue(stableReceiver, out var copy)
            && copy is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
            stableReceiver = source;

        // Must-analysis over incoming CFG edges. A block is covered only when
        // every path from the method entry to it crosses a branch edge that
        // explicitly proves this same receiver non-null. A guard on just one
        // predecessor is not enough for a merge with additional incoming paths.
        // Check all reachable paths explicitly instead of relying on block-order
        // convergence. A visited (block, guarded) pair bounds loops while preserving
        // the distinction between a guarded and an unguarded route into the read.
        var pending = new Queue<(Block Block, bool Guarded)>();
        var visited = new HashSet<(Block Block, bool Guarded)>();
        pending.Enqueue((cfg.EntryBlock, false));
        var reachedClassBlock = false;
        while (pending.Count > 0)
        {
            var state = pending.Dequeue();
            if (!visited.Add(state))
                continue;

            if (ReferenceEquals(state.Block, classBlock))
            {
                reachedClassBlock = true;
                if (!state.Guarded)
                    return false;
                continue;
            }

            foreach (var successor in state.Block.Successors)
            {
                var edgeGuarded = IsVerifiedNonNullGuardEdge(
                    state.Block, successor, receiver, definitions)
                    || !ReferenceEquals(stableReceiver, receiver)
                        && IsVerifiedNonNullGuardEdge(
                            state.Block, successor, stableReceiver, definitions);
                pending.Enqueue((successor, state.Guarded || edgeGuarded));
            }
        }

        return reachedClassBlock;
    }

    private static bool IsVerifiedNonNullGuardEdge(
        Block predecessor,
        Block successor,
        LocalVariable receiver,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (predecessor.Successors.Count != 2
            || predecessor.Instructions.LastOrDefault() is not
                { OpCode: OpCode.ConditionalJump, Operands: [Block taken, LocalVariable predicate] }
            || !definitions.TryGetValue(predicate, out var comparison)
            || !predecessor.Successors.Contains(successor))
            return false;

        return IsNonNullGuardEdge(
            comparison,
            receiver,
            predicateTrueEdge: ReferenceEquals(taken, successor),
            definitions);
    }

    internal static bool IsSameManagedReference(
        LocalVariable first,
        LocalVariable second,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        return AreEquivalent(first, second, new HashSet<LocalVariable>(), new HashSet<LocalVariable>());

        bool AreEquivalent(
            LocalVariable candidate,
            LocalVariable expected,
            HashSet<LocalVariable> candidatePath,
            HashSet<LocalVariable> expectedPath)
        {
            if (ReferenceEquals(candidate, expected))
                return true;

            if (candidatePath.Add(candidate))
            {
                try
                {
                    if (definitions.TryGetValue(candidate, out var candidateDefinition))
                    {
                        if (candidateDefinition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                            return AreEquivalent(source, expected, candidatePath, expectedPath);

                        if (candidateDefinition is { OpCode: OpCode.Phi, Operands.Count: > 1 })
                        {
                            var incoming = candidateDefinition.Operands.Skip(1).OfType<LocalVariable>().ToArray();
                            if (incoming.Length == candidateDefinition.Operands.Count - 1 && incoming.Length > 0)
                                return incoming.All(source =>
                                    AreEquivalent(source, expected, candidatePath, expectedPath));
                        }
                    }
                }
                finally
                {
                    candidatePath.Remove(candidate);
                }
            }

            if (expectedPath.Add(expected))
            {
                try
                {
                    if (definitions.TryGetValue(expected, out var expectedDefinition))
                    {
                        if (expectedDefinition is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                            return AreEquivalent(candidate, source, candidatePath, expectedPath);

                        if (expectedDefinition is { OpCode: OpCode.Phi, Operands.Count: > 1 })
                        {
                            var incoming = expectedDefinition.Operands.Skip(1).OfType<LocalVariable>().ToArray();
                            if (incoming.Length == expectedDefinition.Operands.Count - 1 && incoming.Length > 0)
                                return incoming.All(source =>
                                    AreEquivalent(candidate, source, candidatePath, expectedPath));
                        }
                    }
                }
                finally
                {
                    expectedPath.Remove(expected);
                }
            }

            return false;
        }
    }

    private static bool IsAliasedReferenceNullGuard(
        Instruction predicateDefinition,
        LocalVariable receiver,
        bool predicateTrueEdge,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        if (predicateDefinition is
            {
                OpCode: OpCode.CheckEqual or OpCode.CheckNotEqual,
                Operands: [_, var lhs, var rhs]
            })
        {
            var guarded = lhs is Immediate { Value: 0 } && rhs is LocalVariable rhsLocal
                && IsSameManagedReference(rhsLocal, receiver, definitions)
                || rhs is Immediate { Value: 0 } && lhs is LocalVariable lhsLocal
                && IsSameManagedReference(lhsLocal, receiver, definitions);
            if (!guarded)
                return false;

            var trueMeansNonNull = predicateDefinition.OpCode == OpCode.CheckNotEqual;
            return trueMeansNonNull == predicateTrueEdge;
        }

        if (predicateDefinition is
            {
                OpCode: OpCode.Call,
                Operands: [MethodAnalysisContext target, LocalVariable result, var firstArgument, var secondArgument]
            }
            && ReferenceEquals(result, predicateDefinition.Destination)
            && target.Name == "op_Inequality"
            && target.DeclaringType?.FullName == "UnityEngine.Object"
            && target.IsStatic
            && target.ReturnType.FullName == "System.Boolean"
            && target.Parameters.Count == 2)
        {
            var exactArguments =
                firstArgument is LocalVariable first && secondArgument is Immediate { Value: 0 }
                    && IsSameManagedReference(first, receiver, definitions)
                || secondArgument is LocalVariable second && firstArgument is Immediate { Value: 0 }
                    && IsSameManagedReference(second, receiver, definitions);
            return exactArguments && predicateTrueEdge;
        }

        return false;
    }

    internal static bool IsNonNullGuardEdge(
        Instruction predicateDefinition,
        LocalVariable receiver,
        bool predicateTrueEdge,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        var visiting = new HashSet<LocalVariable>();
        return ResolvePredicate(predicateDefinition, predicateTrueEdge);

        bool ResolvePredicate(Instruction definition, bool trueEdge)
        {
            if (definition is
                {
                    OpCode: OpCode.Not,
                    Operands: [_, LocalVariable source]
                }
                && definitions.TryGetValue(source, out var sourceDefinition)
                && visiting.Add(source))
            {
                try
                {
                    return ResolvePredicate(sourceDefinition, !trueEdge);
                }
                finally
                {
                    visiting.Remove(source);
                }
            }

            if (definition is
                {
                    OpCode: OpCode.Move,
                    Operands: [_, LocalVariable copiedLocal]
                }
                && definitions.TryGetValue(copiedLocal, out var copyDefinition)
                && visiting.Add(copiedLocal))
            {
                try
                {
                    return ResolvePredicate(copyDefinition, trueEdge);
                }
                finally
                {
                    visiting.Remove(copiedLocal);
                }
            }

            return IsNonNullGuardEdge(definition, receiver, trueEdge)
                || IsAliasedReferenceNullGuard(definition, receiver, trueEdge, definitions);
        }
    }

    internal static TypeAnalysisContext? GetVTableLookupType(TypeAnalysisContext type)
        => GetVTableLookupType(type, []);

    private static TypeAnalysisContext? GetVTableLookupType(
        TypeAnalysisContext type,
        HashSet<GenericParameterTypeAnalysisContext> visiting)
    {
        if (type is not GenericParameterTypeAnalysisContext parameter)
            return type;

        if (!IlGenerator.IsManagedReference(parameter) || !visiting.Add(parameter))
            return null;

        try
        {
            var classConstraints = parameter.ConstraintTypes
                .Where(constraint => !constraint.IsInterface
                    && !constraint.IsValueType
                    && constraint.FullName is not ("System.ValueType" or "System.Enum"))
                .ToArray();

            if (classConstraints.Length != 1)
                return null;

            return GetVTableLookupType(classConstraints[0], visiting);
        }
        finally
        {
            visiting.Remove(parameter);
        }
    }

    private static MethodAnalysisContext? ResolveVTableSlot(ApplicationAnalysisContext appContext, TypeAnalysisContext type, int slot)
    {
        var lookupType = GetVTableLookupType(type);
        if (lookupType == null)
            return null;

        var definition = (lookupType as GenericInstanceTypeAnalysisContext)?.GenericType.Definition
            ?? lookupType.Definition;

        if (definition == null || slot >= definition.VtableCount)
            return null;

        if (appContext.ResolveContextForMethod(definition.VTable[slot]) is { } implementation)
            return implementation;

        // An abstract method has no implementation, try to resolve it on the
        // proven class constraint. The final IL call remains virtual.
        for (var declarer = lookupType; declarer != null; declarer = declarer.BaseType)
        {
            if (declarer.Methods.FirstOrDefault(m => m.Definition?.slot == slot) is { } declaration)
                return declaration;
        }

        return null;
    }

    private static RuntimeMethodInfoAnalysisContext? GetMethodInfoArgument(
        MethodAnalysisContext caller,
        Instruction call,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions)
    {
        var firstArg = call.OpCode == OpCode.CallVoid ? 1 : 2;
        RuntimeMethodInfoAnalysisContext? callerFallback = null;

        // Only the MethodInfo in the signature-derived ABI slot can identify the target.
        // Other typed MethodInfo values may be stale values left in unrelated registers.
        for (var i = call.Operands.Count - 1; i >= firstArg; i--)
        {
            if (ResolveMethodInfo(call.Operands[i], definitions, []) is not { } candidate)
                continue;

            if (ReferenceEquals(candidate.RepresentedMethod, caller))
            {
                callerFallback ??= candidate;
                continue;
            }

            var representedMethod = candidate.RepresentedMethod;
            var hiddenIndex = -1;
            var returnsViaHiddenBuffer =
                representedMethod.AppContext.InstructionSet.CallingConventionResolver?
                    .ReturnsViaHiddenBuffer(representedMethod) == true;
            var receiverIndex = firstArg + (returnsViaHiddenBuffer ? 1 : 0);

            if (representedMethod.AppContext.InstructionSet.CallingConventionResolver
                is ArmV7CallingConventionResolver armV7Resolver)
            {
                if (!armV7Resolver.TryGetMethodInfoOperandIndex(
                        representedMethod, caller, call, firstArg, out hiddenIndex))
                    continue;
            }
            else
            {
                hiddenIndex = receiverIndex
                    + (representedMethod.IsStatic ? 0 : 1)
                    + representedMethod.Parameters.Count;
            }

            if (hiddenIndex != i || hiddenIndex < 0 || hiddenIndex >= call.Operands.Count)
                continue;

            var hiddenMethodInfo = ResolveMethodInfo(call.Operands[hiddenIndex], definitions, []);
            if (!IsCalleeMethodInfoCandidate(
                    candidate, caller, i, hiddenIndex, hiddenMethodInfo))
                continue;

            if (!IsMethodInfoCandidateCompatibleWithNativeTarget(
                    caller.AppContext, call.Operands[0], representedMethod))
            {
                if (caller.FullName == "COW.COWGameEntry::RefreshConfigData")
                {
                    var nativeTarget = call.Operands[0] is Immediate address
                        ? $"0x{address.UnsignedValue:X8}" : call.Operands[0].ToString();
                    Console.Error.WriteLine(
                        $"[FFNOVA_METHODINFO_REJECTED_NATIVE_TARGET] caller={caller.FullName}; "
                        + $"target={nativeTarget}; candidate={representedMethod.FullNameWithSignature}; "
                        + $"candidatePointer=0x{representedMethod.UnderlyingPointer:X8}; "
                        + $"hiddenIndex={hiddenIndex}; candidateOperandIndex={i}");
                }
                continue;
            }

            // Check the ABI-proven hidden MethodInfo slot before applying any return-type
            // constraint. A concrete generic getter can carry the authoritative closed T
            // even when an earlier shared-body address guess polluted the destination local.
            if (!IsMethodInfoCompatibleWithCallResult(call, representedMethod)
                && !TryRefineConcreteGenericCallResultType(call, representedMethod))
            {
                if (caller.FullName == "COW.RoomCreateRuleDataManager::LoadRoomCreateCSShop")
                {
                    var actualReturn = call.Operands.Count > 1
                        ? (call.Operands[1] as LocalVariable)?.Type?.FullName ?? "<unknown>"
                        : "<missing>";
                    Console.Error.WriteLine(
                        $"[FFNOVA_METHODINFO_REJECTED_RETURN] caller={caller.FullName}; call={call}; " +
                        $"operandIndex={i}; candidate={representedMethod.FullNameWithSignature}; " +
                        $"candidateReturn={representedMethod.ReturnType?.FullName ?? "<void>"}; " +
                        $"actualReturn={actualReturn}");
                }
                continue;
            }

            return candidate;
        }

        // A caller MethodInfo is retained only as a fallback for recursive/self calls.
        // The outer resolver still rejects it as a new target, so it cannot relabel
        // an unrelated shared native body.
        return callerFallback;
    }

    internal static bool TryRefineConcreteGenericCallResultType(
        Instruction call, MethodAnalysisContext candidate)
    {
        if (call.OpCode != OpCode.Call
            || call.Operands.Count <= 1
            || call.Operands[1] is not LocalVariable result
            || candidate is not ConcreteGenericMethodAnalysisContext concrete
            || concrete.BaseMethodContext.ReturnType is not GenericParameterTypeAnalysisContext
            || concrete.BaseMethodContext.GenericParameters.Count != 0
            || concrete.TypeGenericParameters.Count == 0
            || concrete.MethodGenericParameters.Count != 0
            || concrete.ReturnType is GenericParameterTypeAnalysisContext
                or ByRefTypeAnalysisContext or PointerTypeAnalysisContext
            || concrete.ReturnType.IsValueType)
            return false;

        // Limit this to a closed reference-type T returned by a non-generic method
        // on a generic declaring type (e.g. SingletonModule<T>.get_instance).
        // The exact hidden MethodInfo slot has already been proven by the caller.
        result.Type = concrete.ReturnType;
        return true;
    }

    internal static bool IsMethodInfoCompatibleWithCallResult(
        Instruction call, MethodAnalysisContext candidate)
    {
        // CallVoid deliberately discards the return value, so it does not constrain
        // the represented method's return type. A value-returning Call does carry
        // an explicit destination in operand 1.
        if (call.OpCode != OpCode.Call)
            return true;

        if (candidate.IsVoid)
            return false;

        // Aggregate/value-type returns may use a hidden AAPCS buffer rather than
        // the ordinary r0 destination. Keep those on the existing ABI validation path.
        if (candidate.AppContext.InstructionSet.CallingConventionResolver?
            .ReturnsViaHiddenBuffer(candidate) == true)
            return true;

        if (call.Operands.Count <= 1
            || call.Operands[1] is not LocalVariable { Type: { } actualReturnType })
            return true; // no reliable destination type; do not reject from missing evidence

        return IsSameType(actualReturnType, candidate.ReturnType);
    }

    internal static bool IsCalleeMethodInfoCandidate(
        RuntimeMethodInfoAnalysisContext candidate,
        MethodAnalysisContext caller,
        int candidateOperandIndex,
        int expectedHiddenOperandIndex,
        RuntimeMethodInfoAnalysisContext? hiddenSlotMethodInfo) =>
        !ReferenceEquals(candidate.RepresentedMethod, caller)
        && candidateOperandIndex == expectedHiddenOperandIndex
        && ReferenceEquals(candidate, hiddenSlotMethodInfo);

    internal static void RecoverDelegateTargets(MethodAnalysisContext method)
    {
        var instructions = method.ControlFlowGraph!.Instructions;
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        foreach (var call in instructions)
        {
            if (!call.IsCall || call.Operands[0] is not MethodAnalysisContext { Name: ".ctor" })
                continue;

            var pointerIndex = call.OpCode == OpCode.CallVoid ? 3 : 4;
            if (call.Operands.Count <= pointerIndex || !IsDelegateMethodPointerArgument(call, pointerIndex))
                continue;
            var pointer = call.Operands[pointerIndex];
            var producerChain = new List<(LocalVariable Local, Instruction Definition)>();
            if (pointer is RuntimeMethodInfoAnalysisContext)
                continue;

            var target = IlGenerator.ResolveDelegateMethodOperand(pointer,
                local => definitions.TryGetValue(local, out var producer) ? producer : null, producerChain);
            if (target == null)
            {
                producerChain.Clear();
                if (ResolveVirtualDelegateTarget(call.Operands[pointerIndex - 1], pointer, method,
                        definitions, producerChain) is not { } virtualTarget)
                    continue;
                target = virtualTarget;
            }

            // Leave metadata reads that are still used elsewhere intact.
            call.SetOperand(pointerIndex, target);
            foreach (var (local, producer) in producerChain)
            {
                if (instructions.Any(instruction => !ReferenceEquals(instruction, producer)
                        && instruction.Operands.Any(operand => ReferencesLocal(operand, local))))
                    break;

                producer.OpCode = OpCode.Nop;
                producer.SetOperands();
            }
        }
    }

    private static RuntimeMethodInfoAnalysisContext? ResolveVirtualDelegateTarget(IOperand receiver, IOperand pointer,
        MethodAnalysisContext method, Dictionary<LocalVariable, Instruction> definitions,
        List<(LocalVariable Local, Instruction Definition)> producerChain)
    {
        var boundReceiver = FollowCopies(receiver);
        if (boundReceiver is not LocalVariable { IsThis: true })
            return null;

        // IL2CPP can pass the MethodInfo or the native function pointer from the same
        // VirtualInvokeData entry. Resolve only a slot loaded through the delegate's own receiver.
        var seen = new HashSet<LocalVariable>();
        while (pointer is LocalVariable local)
        {
            if (!seen.Add(local) || !definitions.TryGetValue(local, out var producer)
                || producer is not { OpCode: OpCode.Move, Operands: [_, var source] })
                return null;
            producerChain.Add((local, producer));
            pointer = source;
        }

        if (pointer is not MemoryOperand { Base: LocalVariable klass, Index: null, Scale: 0, Addend: var offset }
            || klass.Type is not RuntimeClassTypeAnalysisContext { RepresentedType: { IsValueType: false } type }
            || !definitions.TryGetValue(klass, out var klassLoad)
            || klassLoad is not { OpCode: OpCode.Move,
                Operands: [_, MemoryOperand { Base: var klassReceiver, Addend: 0, Index: null, Scale: 0 }] }
            || klassReceiver == null || !ReferenceEquals(FollowCopies(klassReceiver), boundReceiver))
            return null;

        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
        var vtableOffset = GetVTableOffset(method.AppContext);
        if (offset < vtableOffset)
            return null;

        var entrySize = 2L * pointerSize;
        var displacement = offset - vtableOffset;
        var slot = displacement / entrySize;
        var memberOffset = displacement % entrySize;
        if ((memberOffset != 0 && memberOffset != pointerSize) || slot > int.MaxValue
            || ResolveVTableSlot(method.AppContext, type, (int)slot) is not
                { IsVirtual: true, IsStatic: false, DeclaringType: { IsValueType: false } declaringType } target)
            return null;

        producerChain.Add((klass, klassLoad));
        return new RuntimeMethodInfoAnalysisContext(target, declaringType.DeclaringAssembly) { IsVirtualDelegateTarget = true };

        IOperand FollowCopies(IOperand value)
        {
            var visited = new HashSet<LocalVariable>();
            while (value is LocalVariable local && !local.IsThis && visited.Add(local)
                   && definitions.TryGetValue(local, out var producer)
                   && producer is { OpCode: OpCode.Move, Operands: [_, LocalVariable source] })
                value = source;
            return value;
        }
    }

    private static bool ReferencesLocal(IOperand operand, LocalVariable local) => operand switch
    {
        MemoryOperand memory => ReferenceEquals(memory.Base, local) || ReferenceEquals(memory.Index, local),
        FieldReference field => ReferenceEquals(field.Local, local),
        AddressOf address => ReferencesLocal(address.Target, local),
        ArrayAccess array => ReferenceEquals(array.Array, local) || ReferenceEquals(array.Index, local),
        ArrayLength length => ReferenceEquals(length.Array, local),
        _ => ReferenceEquals(operand, local),
    };

    private static RuntimeMethodInfoAnalysisContext? ResolveMethodInfo(IOperand operand,
        IReadOnlyDictionary<LocalVariable, Instruction> definitions, HashSet<LocalVariable> visited)
    {
        if (AsMethodInfo(operand) is { } direct)
            return direct;

        // On ARM64 ELF, the metadata slot address can itself be carried in a local that has
        // already been named from MethodRef metadata. The following zero-offset load reads the
        // initialized MethodInfo* stored in that slot; when used in a call's hidden MethodInfo
        // position it denotes the same represented method.
        if (operand is MemoryOperand
            {
                Index: null,
                Scale: 0,
                Addend: 0,
                Base: LocalVariable { Type: RuntimeMethodInfoAnalysisContext methodInfo }
            })
            return methodInfo;

        if (operand is not LocalVariable local || !visited.Add(local)
            || !definitions.TryGetValue(local, out var definition)
            || definition is not { OpCode: OpCode.Move, Operands: [_, var source] })
            return null;

        return ResolveMethodInfo(source, definitions, visited);
    }

    private static RuntimeMethodInfoAnalysisContext? AsMethodInfo(IOperand operand) =>
        operand switch
        {
            RuntimeMethodInfoAnalysisContext methodInfo => methodInfo,
            LocalVariable { Type: RuntimeMethodInfoAnalysisContext methodInfoLocal } => methodInfoLocal,
            _ => null
        };

    // A hidden MethodInfo argument can survive as a native load even after its
    // call was recovered or replaced. Only allow DCE to discard reads from an
    // explicit metadata handle, not from an arbitrary pointer typed as MethodInfo.
    internal static HashSet<Instruction>? FindMethodMetadataReads(MethodAnalysisContext method)
    {
        var instructions = method.ControlFlowGraph!.Instructions;
        var pointerSize = method.AppContext.Binary.PointerSizeBytes;
        HashSet<Instruction>? reads = null;
        Dictionary<LocalVariable, Instruction?>? definitions = null;
        foreach (var instruction in instructions)
        {
            if (instruction is not { OpCode: OpCode.Move,
                Operands: [LocalVariable, MemoryOperand { Base: LocalVariable { Type: RuntimeMethodInfoAnalysisContext } slot,
                    Index: null, Scale: 0, Addend: 0 }] }
                || instruction.MemoryAccessSize is { } accessSize && accessSize != pointerSize
                || instruction.OperandWidth is { } width && width != pointerSize * 8)
                continue;

            if (definitions == null)
            {
                definitions = new();
                // This runs after SSA lowering. A local defined along multiple paths could
                // hold a different address on another path.
                foreach (var candidate in instructions)
                {
                    if (candidate.Destination is LocalVariable destination)
                        definitions[destination] = definitions.ContainsKey(destination) ? null : candidate;
                    foreach (var operand in candidate.Operands)
                        if (operand is AddressOf { Target: LocalVariable addressed })
                            definitions[addressed] = null;
                }
            }

            if (!slot.IsMethodInfo && definitions.TryGetValue(slot, out var definition)
                && definition is { OpCode: OpCode.Move, OperandWidth: null,
                    Operands: [_, RuntimeMethodInfoAnalysisContext] })
                (reads ??= []).Add(instruction);
        }

        return reads;
    }

    private static void HandleKeyFunction(ApplicationAnalysisContext appContext, Instruction instruction, ulong target, BaseKeyFunctionAddresses kFA)
    {
        var method = "";
        if (target == kFA.il2cpp_codegen_initialize_method || target == kFA.il2cpp_codegen_initialize_runtime_metadata)
        {
            if (appContext.MetadataVersion < 27)
            {
                method = nameof(kFA.il2cpp_codegen_initialize_method);
            }
            else
            {
                method = nameof(kFA.il2cpp_codegen_initialize_runtime_metadata);
            }
        }
        else
        {
            var pairs = kFA.Pairs.ToList();
            var key = pairs.FirstOrDefault(pair => pair.Value == target).Key;
            if (key == null)
                return;
            method = key;
        }

        if (method != "")
        {
            instruction.SetOperand(0, new StringLiteral(method));
        }
    }

    // Because of il2cpp fields (like cctor_finished_or_no_cctor) [local @ reg+offset] sometimes can't be resolved, but this works for now
    private static void ResolveGetter(MethodAnalysisContext method)
    {
        if (!method.Name.StartsWith("get_"))
            return;

        // Default get: Return [this @ reg+offset]
        var instructions = method.ControlFlowGraph!.Instructions;
        if (instructions.Count == 1)
        {
            var instr = instructions[0];

            if (instr.OpCode != OpCode.Return
                || instr.Operands.Count < 1
                || instr.Operands[0] is not MemoryOperand memory
                || memory.Index != null || memory.Scale != 0
                || memory.Base is not LocalVariable local)
                return;

            var fieldName = $"<{method.Name[4..]}>k__BackingField";

            var field = method.DeclaringType!.Fields.Find(f => f.Name == fieldName);
            if (field == null)
                return;

            instr.SetOperand(0, new FieldReference(field, local, (int)memory.Addend));
        }
    }

    /// <summary>
    /// Recovers simple struct-valued property getters whose native ABI expands the field into
    /// component loads and returns the hidden destination pointer. The managed getter is exactly
    /// the matching backing/internal field read; only straight-line Move/Return bodies qualify.
    /// </summary>
    public static bool ResolveSimpleStructGetter(MethodAnalysisContext method)
    {
        if (!method.Name.StartsWith("get_")
            || method.IsStatic
            || !method.ReturnType.IsValueType
            || method.DeclaringType is not { } declaringType)
            return false;

        var propertyName = method.Name[4..];
        if (declaringType.Properties.FirstOrDefault(property => property.Name == propertyName
                && property.PropertyType.FullName == method.ReturnType.FullName) == null)
            return false;

        var instructions = method.ControlFlowGraph!.Instructions;
        var returnInstructions = instructions.Where(instruction => instruction.OpCode == OpCode.Return).ToList();
        if (returnInstructions.Count != 1
            || returnInstructions[0].Operands.Count != 1
            || instructions.Any(instruction => instruction.OpCode is not (OpCode.Move or OpCode.Return or OpCode.Nop))
            || instructions.Any(instruction => instruction.OpCode == OpCode.Move
                && instruction.Operands[0] is not LocalVariable))
            return false;

        var candidateFields = instructions
            .Where(instruction => instruction.OpCode == OpCode.Move
                && instruction.Operands.Count > 1
                && instruction.Operands[1] is FieldReference
                {
                    Parent: null,
                    Local.IsThis: true
                } fieldReference
                && fieldReference.Field.FieldType.FullName == method.ReturnType.FullName
                && (fieldReference.Field.Name == propertyName
                    || fieldReference.Field.Name == propertyName + "Internal"
                    || fieldReference.Field.Name == $"<{propertyName}>k__BackingField"))
            .Select(instruction => (FieldReference)instruction.Operands[1])
            .ToList();
        if (candidateFields.Count == 0
            || candidateFields.Select(fieldReference => fieldReference.Field).Distinct().Count() != 1)
            return false;

        foreach (var instruction in instructions)
        {
            if (ReferenceEquals(instruction, returnInstructions[0]))
                continue;

            instruction.OpCode = OpCode.Nop;
            instruction.SetOperands();
        }

        returnInstructions[0].SetOperand(0, candidateFields[0]);
        return true;
    }

    /// <summary>
    /// Resolves static auto-property backing-field accesses even when the IL2CPP class-info global
    /// itself was not recognized as a metadata usage. Such accessors load static_fields through
    /// Il2CppClass::static_fields, then read or write the backing field at its metadata offset.
    /// </summary>
    private static void ResolveStaticAutoPropertyAccessors(MethodAnalysisContext method)
    {
        var declaringType = method.DeclaringType;
        if (declaringType == null)
            return;

        var property = declaringType.Properties.FirstOrDefault(candidate => candidate.IsStatic
            && (ReferenceEquals(candidate.Getter, method) || ReferenceEquals(candidate.Setter, method)));
        if (property == null)
            return;

        var isGetter = ReferenceEquals(property.Getter, method);
        var backingField = declaringType.Fields.FirstOrDefault(field => field.IsStatic
            && field.Name == $"<{property.Name}>k__BackingField");
        if (backingField?.BackingData?.FieldOffset is not { } fieldOffset || fieldOffset < 0)
            return;
        if (property.PropertyType.FullName != backingField.FieldType.FullName
            || !isGetter && (method.Parameters.Count != 1
                || method.Parameters[0].ParameterType.FullName != backingField.FieldType.FullName))
            return;

        var instructions = method.ControlFlowGraph!.Instructions;
        var definitions = new Dictionary<LocalVariable, Instruction>();
        foreach (var instruction in instructions)
            if (instruction.Destination is LocalVariable destination)
                definitions[destination] = instruction;

        bool IsClassInfoPointer(LocalVariable local)
        {
            if (local.Type is RuntimeClassTypeAnalysisContext runtimeClass)
                return runtimeClass.RepresentedType.FullName == declaringType.FullName;

            if (!definitions.TryGetValue(local, out var definition)
                || definition.OpCode != OpCode.Move
                || definition.Operands.Count < 2)
                return false;

            return definition.Operands[1] switch
            {
                MemoryOperand { IsConstant: true } => true,
                TypeAnalysisContext and not (RuntimeMethodInfoAnalysisContext or RuntimeFieldInfoAnalysisContext) => true,
                _ => false,
            };
        }

        bool IsStaticStorage(LocalVariable local)
        {
            if (!definitions.TryGetValue(local, out var definition)
                || definition is not { OpCode: OpCode.Move, Operands: [_, MemoryOperand
                    {
                        Index: null,
                        Scale: 0,
                        Base: LocalVariable classInfo
                    } classInfoLoad] }
                || classInfoLoad.Addend < 0
                || classInfoLoad.Addend > uint.MaxValue
                || !Il2CppClassUsefulOffsets.IsStaticFieldsPtr((uint)classInfoLoad.Addend, method.AppContext.Binary.is32Bit))
                return false;

            return IsClassInfoPointer(classInfo);
        }

        bool FlowsToReturn(LocalVariable value, HashSet<LocalVariable> visited)
        {
            if (!visited.Add(value))
                return false;

            foreach (var instruction in instructions)
            {
                if (instruction.OpCode == OpCode.Return && instruction.Operands.Count == 1
                    && ReferenceEquals(instruction.Operands[0], value))
                    return true;

                if (instruction.Destination is not LocalVariable destination)
                    continue;

                if (instruction.OpCode == OpCode.Move
                    && instruction.Operands.Count > 1
                    && ReferenceEquals(instruction.Operands[1], value)
                    && FlowsToReturn(destination, visited))
                    return true;

                if (instruction.OpCode == OpCode.Phi
                    && instruction.Operands.Skip(1).Any(input => ReferenceEquals(input, value))
                    && FlowsToReturn(destination, visited))
                    return true;
            }

            return false;
        }

        foreach (var instruction in instructions)
        {
            if (instruction.OpCode != OpCode.Move)
                continue;

            if (isGetter
                && instruction.Operands is [LocalVariable destination, MemoryOperand
                    {
                        Index: null,
                        Scale: 0,
                    Base: LocalVariable getterStorage
                    } load]
                && load.Addend == fieldOffset
                && IsStaticStorage(getterStorage)
                && FlowsToReturn(destination, new HashSet<LocalVariable>()))
            {
                instruction.SetOperand(1, new FieldReference(backingField, getterStorage, fieldOffset));
            }
            else if (!isGetter
                && instruction.Operands is [MemoryOperand
                    {
                        Index: null,
                        Scale: 0,
                    Base: LocalVariable setterStorage
                    } store, _]
                && store.Addend == fieldOffset
                && IsStaticStorage(setterStorage))
            {
                instruction.SetOperand(0, new FieldReference(backingField, setterStorage, fieldOffset));
            }
        }
    }

}
