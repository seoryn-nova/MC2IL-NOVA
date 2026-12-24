using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Threading;
using LibMC2IL.BinaryStructures;
using LibMC2IL.Metadata;
using LibMC2IL.Logging;

namespace LibMC2IL.Reflection;

/// <summary>
/// Per-context reflection caches. This is the non-static equivalent of <see cref="LibMC2ILReflection"/>.
/// </summary>
public sealed class LibMC2ILReflectionCache
{
    private readonly ConcurrentDictionary<(string, string?), Il2CppTypeDefinition?> _cachedTypes = new();
    private readonly ConcurrentDictionary<string, Il2CppTypeDefinition?> _cachedTypesByFullName = new();

    private readonly Dictionary<Il2CppTypeDefinition, Il2CppVariableWidthIndex<Il2CppTypeDefinition>> _typeIndices = new();

    // lazily built, see BuildOnce
    private readonly object _lazyLock = new();
    private Dictionary<Il2CppMethodDefinition, Il2CppVariableWidthIndex<Il2CppMethodDefinition>>? _methodIndices;
    private Dictionary<Il2CppFieldDefinition, Il2CppVariableWidthIndex<Il2CppFieldDefinition>>? _fieldIndices;
    private Dictionary<Il2CppPropertyDefinition, int>? _propertyIndices;
    private Dictionary<Il2CppFieldDefinition, Il2CppTypeDefinition>? _fieldDeclaringTypes;

    private readonly Dictionary<Il2CppTypeEnum, Il2CppType> _primitiveTypeCache = new();
    public Dictionary<Il2CppTypeEnum, Il2CppTypeDefinition> PrimitiveTypeDefinitions { get; } = new();
    private readonly Dictionary<Il2CppVariableWidthIndex<Il2CppTypeDefinition>, Il2CppType> _il2CppTypeCache = new();

    private LibMC2ILContext? _context;

    private LibMC2ILContext Context =>
        _context ?? throw new InvalidOperationException("LibMC2ILReflectionCache must be initialized before use");

    public void Reset()
    {
        _context = null;
        _cachedTypes.Clear();
        _cachedTypesByFullName.Clear();

        lock (_typeIndices)
            _typeIndices.Clear();

        lock (_lazyLock)
        {
            _methodIndices = null;
            _fieldIndices = null;
            _propertyIndices = null;
            _fieldDeclaringTypes = null;
        }

        _primitiveTypeCache.Clear();
        PrimitiveTypeDefinitions.Clear();
        _il2CppTypeCache.Clear();
    }

    private static bool IsDefinedTypeTag(byte tag) =>
        Enum.IsDefined(typeof(Il2CppTypeEnum), (Il2CppTypeEnum)tag);

    internal void Init(LibMC2ILContext context)
    {
        Reset();
        _context = context;

        LibLogger.InfoNewline(
            $"[FFNOVA_INIT] Begin ReflectionCache.Init: binaryTypes={context.Binary.AllTypes.Length}, typeDefs={context.Metadata.TypeDefinitionCount}, metadataVersion={context.Metadata.MetadataVersion}");

        // Audit valid-to-valid XOR aliases before any further bitfield decoding.
        // The current conservative decoder only transforms unknown raw type tags.
        // FFNOVA's XOR byte (0x1F) can also map one defined tag to another (e.g.
        // U4 0x09 -> TypedByRef 0x16), so collect the actual data distribution
        // before changing the decoding rule.
        if (context.Binary.PointerSizeBytes == 4 && context.Metadata.MetadataVersion == 24.1f)
        {
            var aliasCounts = new Dictionary<(byte Raw, byte Decoded, uint RawNumMods, uint DecodedNumMods), int>();
            var typedReferenceToU4 = 0;
            var samples = new List<string>();

            foreach (var candidate in context.Binary.AllTypes)
            {
                var rawBits = candidate.OriginalBits;
                var decodedBits = rawBits ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey;
                var rawTag = (byte)((rawBits >> 16) & 0xFF);
                var decodedTag = (byte)((decodedBits >> 16) & 0xFF);

                if (rawTag == (byte)Il2CppTypeEnum.IL2CPP_TYPE_TYPEDBYREF
                    && decodedTag == (byte)Il2CppTypeEnum.IL2CPP_TYPE_U4)
                {
                    typedReferenceToU4++;
                    if (samples.Count < 16)
                    {
                        var rawNumMods = (rawBits >> 24) & 0x3F;
                        var decodedNumMods = (decodedBits >> 24) & 0x3F;
                        samples.Add(
                            $"datapoint=0x{candidate.Datapoint:X} rawBits=0x{rawBits:X8} decodedBits=0x{decodedBits:X8} " +
                            $"rawAttrs=0x{rawBits & 0xFFFF:X4} decodedAttrs=0x{decodedBits & 0xFFFF:X4} " +
                            $"rawNumMods={rawNumMods} decodedNumMods={decodedNumMods} byref={(rawBits >> 30) & 1}");
                    }
                }

                if (!IsDefinedTypeTag(rawTag)
                    || !IsDefinedTypeTag(decodedTag)
                    || rawTag == decodedTag)
                    continue;

                var rawMods = (rawBits >> 24) & 0x3F;
                var decodedMods = (decodedBits >> 24) & 0x3F;
                var key = (rawTag, decodedTag, rawMods, decodedMods);
                aliasCounts[key] = aliasCounts.TryGetValue(key, out var count) ? count + 1 : 1;
            }

            LibLogger.InfoNewline(
                $"[FFNOVA_TYPEBITS] Valid-to-valid aliases={aliasCounts.Values.Sum()}; raw TypedByRef -> decoded U4 candidates={typedReferenceToU4}.");

            foreach (var entry in aliasCounts.OrderByDescending(pair => pair.Value).Take(20))
                LibLogger.InfoNewline(
                    $"[FFNOVA_TYPEBITS] raw=0x{entry.Key.Raw:X2} decoded=0x{entry.Key.Decoded:X2} " +
                    $"rawNumMods={entry.Key.RawNumMods} decodedNumMods={entry.Key.DecodedNumMods} count={entry.Value}.");

            foreach (var sample in samples)
                LibLogger.InfoNewline($"[FFNOVA_TYPEBITS_SAMPLE] {sample}");
        }

        // Do not use LINQ First/FirstOrDefault in this initialization path. The
        // FFNOVA ARMv7 run exposed an unexpected Sequence-no-match exception
        // here; explicit bounded scans also let us report exactly which primitive
        // records are absent without treating an unused record as fatal.
        for (var e = Il2CppTypeEnum.IL2CPP_TYPE_VOID; e <= Il2CppTypeEnum.IL2CPP_TYPE_STRING; e++)
        {
            Il2CppType? primitiveType = null;
            foreach (var candidate in context.Binary.AllTypes)
            {
                if (candidate.Type == e && candidate.Byref == 0)
                {
                    primitiveType = candidate;
                    break;
                }
            }

            if (primitiveType != null)
                _primitiveTypeCache[e] = primitiveType;
            else
                LibLogger.WarnNewline($"[FFNOVA_INIT] Primitive type record absent: {e}");
        }

        Il2CppType? typedByRefType = null;
        foreach (var candidate in context.Binary.AllTypes)
        {
            if (candidate.Type == Il2CppTypeEnum.IL2CPP_TYPE_TYPEDBYREF && candidate.Byref == 0)
            {
                typedByRefType = candidate;
                break;
            }
        }

        if (typedByRefType == null)
        {
            foreach (var typeDefinition in context.Metadata.typeDefs)
            {
                if (typeDefinition.DeclaringAssembly?.Name is "mscorlib.dll"
                    && typeDefinition.Namespace is "System"
                    && typeDefinition.Name is "TypedReference")
                {
                    try
                    {
                        typedByRefType = typeDefinition.RawType;
                    }
                    catch (Exception ex)
                    {
                        LibLogger.WarnNewline($"[FFNOVA_INIT] TypedReference fallback failed: {ex.GetType().Name}: {ex.Message}");
                    }
                    break;
                }
            }
        }

        if (typedByRefType != null)
            _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_TYPEDBYREF] = typedByRefType;
        else
            LibLogger.WarnNewline("[FFNOVA_INIT] TypedReference primitive record/definition absent.");

        for (var e = Il2CppTypeEnum.IL2CPP_TYPE_I; e <= Il2CppTypeEnum.IL2CPP_TYPE_U; e++)
        {
            Il2CppType? primitiveType = null;
            foreach (var candidate in context.Binary.AllTypes)
            {
                if (candidate.Type == e && candidate.Byref == 0)
                {
                    primitiveType = candidate;
                    break;
                }
            }

            if (primitiveType != null)
                _primitiveTypeCache[e] = primitiveType;
            else
                LibLogger.WarnNewline($"[FFNOVA_INIT] Native integer primitive record absent: {e}");
        }

        Il2CppType? objectType = null;
        foreach (var candidate in context.Binary.AllTypes)
        {
            if (candidate.Type == Il2CppTypeEnum.IL2CPP_TYPE_OBJECT && candidate.Byref == 0)
            {
                objectType = candidate;
                break;
            }
        }

        if (objectType != null)
            _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_OBJECT] = objectType;
        else
            LibLogger.WarnNewline("[FFNOVA_INIT] System.Object primitive record absent.");

        LibLogger.InfoNewline(
            $"[FFNOVA_INIT] Primitive scan complete: cached={_primitiveTypeCache.Count}, metadataDefs={context.Metadata.TypeDefinitionCount}");

        for (var i = 0; i < context.Metadata.TypeDefinitionCount; i++)
        {
            var typeDefinition = context.Metadata.typeDefs[i];

            _typeIndices[typeDefinition] = Il2CppVariableWidthIndex<Il2CppTypeDefinition>.MakeTemporaryForFixedWidthUsage(i);

            Il2CppType type;
            try
            {
                type = typeDefinition.RawType;
            }
            catch (Exception ex)
            {
                LibLogger.WarnNewline(
                    $"[FFNOVA_INIT] RawType lookup failed at typeDef[{i}] name='{typeDefinition.Name}' byvalTypeIndex={typeDefinition.ByvalTypeIndex.Value}: {ex.GetType().Name}: {ex.Message}");
                throw new InvalidOperationException(
                    $"FFNOVA ReflectionCache.Init failed while reading typeDef[{i}] '{typeDefinition.Name}' RawType (ByvalTypeIndex={typeDefinition.ByvalTypeIndex.Value}).",
                    ex);
            }

            if (type.Type.IsIl2CppPrimitive())
                PrimitiveTypeDefinitions[type.Type] = typeDefinition;
        }

        LibLogger.InfoNewline(
            $"[FFNOVA_INIT] Metadata type-definition scan complete: {_typeIndices.Count} definitions, primitiveDefinitions={PrimitiveTypeDefinitions.Count}.");

        var classTypeCount = 0;
        foreach (var type in context.Binary.AllTypes)
        {
            if (type.Type is not Il2CppTypeEnum.IL2CPP_TYPE_CLASS and not Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE)
                continue;

            if (type.Byref == 0)
            {
                _il2CppTypeCache[type.Data.ClassIndex] = type;
                classTypeCount++;
            }
        }

        LibLogger.InfoNewline(
            $"[FFNOVA_INIT] Binary class-type cache complete: {classTypeCount}; ReflectionCache.Init finished.");

        // Field-layout evidence from the actual ARMv7 metadata, not inferred from C#.
        var auditTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            "COW.RoomCreateRuleDataManager",
            "COW.MapConfigData",
            "COW.UIModelCustomRoom",
            "COW.TDMLikeShopConfigDataManager",
            "COW.CSSharedItemDataManager",
            "GCommon.NetworkMessageDispatcher",
            "GCommon.TCPMsgPacket",
        };

        foreach (var typeDefinition in context.Metadata.typeDefs)
        {
            if (typeDefinition.FullName is not { } fullName || !auditTypes.Contains(fullName))
                continue;

            try
            {
                foreach (var field in typeDefinition.FieldInfos ?? [])
                {
                    LibLogger.InfoNewline(
                        $"[FFNOVA_FIELD_LAYOUT] type={fullName} field={field.Field.Name} " +
                        $"offset=0x{field.FieldOffset:X} attributes={field.Attributes} " +
                        $"rawType={field.Field.RawFieldType?.Type} resolvedType={field.Field.FieldType}");
                }
            }
            catch (Exception ex)
            {
                LibLogger.WarnNewline(
                    $"[FFNOVA_FIELD_LAYOUT] Failed for {fullName}: {ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    public Il2CppTypeDefinition? GetType(string name, string? @namespace = null)
    {
        var key = (name, @namespace);
        if (!_cachedTypes.ContainsKey(key))
        {
            var typeDef = Context.Metadata.typeDefs.FirstOrDefault(td => td.Name == name && (@namespace == null || @namespace == td.Namespace));
            _cachedTypes[key] = typeDef;
        }

        return _cachedTypes[key];
    }

    public Il2CppTypeDefinition? GetTypeByFullName(string fullName)
    {
        if (!_cachedTypesByFullName.ContainsKey(fullName))
        {
            var typeDef = Context.Metadata.typeDefs.FirstOrDefault(td => td.FullName == fullName);
            _cachedTypesByFullName[fullName] = typeDef;
        }

        return _cachedTypesByFullName[fullName];
    }

    public Il2CppTypeDefinition? GetTypeDefinitionByTypeIndex(Il2CppVariableWidthIndex<Il2CppType> index)
    {
        if (index.IsNull) return null;

        var type = Context.Binary.GetType(index);
        return type.CoerceToUnderlyingTypeDefinition();
    }

    [SuppressMessage("ReSharper", "InconsistentlySynchronizedField")]
    public Il2CppVariableWidthIndex<Il2CppTypeDefinition> GetTypeIndexFromType(Il2CppTypeDefinition typeDefinition)
        => _typeIndices.GetOrDefault(typeDefinition, Il2CppVariableWidthIndex<Il2CppTypeDefinition>.Null);

    // A half-built dictionary must never be visible to another thread, so the fully populated one is
    // published in a single reference write rather than filled in place behind a count check.
    private T BuildOnce<T>(ref T? cache, Func<T> build) where T : class
    {
        if (Volatile.Read(ref cache) is { } existing)
            return existing;

        lock (_lazyLock)
        {
            if (cache is { } raced)
                return raced;

            var built = build();
            Volatile.Write(ref cache, built);
            return built;
        }
    }

    public Il2CppVariableWidthIndex<Il2CppMethodDefinition> GetMethodIndexFromMethod(Il2CppMethodDefinition methodDefinition)
    {
        var indices = BuildOnce(ref _methodIndices, () =>
        {
            var result = new Dictionary<Il2CppMethodDefinition, Il2CppVariableWidthIndex<Il2CppMethodDefinition>>();

            for (var i = 0; i < Context.Metadata.MethodDefinitionCount; i++)
                result[Context.Metadata.methodDefs[i]] = Il2CppVariableWidthIndex<Il2CppMethodDefinition>.MakeTemporaryForFixedWidthUsage(i);

            return result;
        });

        return indices.GetOrDefault(methodDefinition, Il2CppVariableWidthIndex<Il2CppMethodDefinition>.Null);
    }

    public Il2CppVariableWidthIndex<Il2CppFieldDefinition> GetFieldIndexFromField(Il2CppFieldDefinition fieldDefinition)
    {
        var indices = BuildOnce(ref _fieldIndices, () =>
        {
            var result = new Dictionary<Il2CppFieldDefinition, Il2CppVariableWidthIndex<Il2CppFieldDefinition>>();

            for (var i = 0; i < Context.Metadata.fieldDefs.Length; i++)
                result[Context.Metadata.fieldDefs[i]] = Il2CppVariableWidthIndex<Il2CppFieldDefinition>.MakeTemporaryForFixedWidthUsage(i);

            return result;
        });

        return indices[fieldDefinition];
    }

    public int GetPropertyIndexFromProperty(Il2CppPropertyDefinition propertyDefinition)
    {
        var indices = BuildOnce(ref _propertyIndices, () =>
        {
            var result = new Dictionary<Il2CppPropertyDefinition, int>();

            for (var i = 0; i < Context.Metadata.propertyDefs.Length; i++)
                result[Context.Metadata.propertyDefs[i]] = i;

            return result;
        });

        return indices[propertyDefinition];
    }

    public Il2CppTypeDefinition GetDeclaringTypeFromField(Il2CppFieldDefinition fieldDefinition)
    {
        var declaringTypes = BuildOnce(ref _fieldDeclaringTypes, () =>
        {
            var result = new Dictionary<Il2CppFieldDefinition, Il2CppTypeDefinition>();

            foreach (var declaringType in Context.Metadata.typeDefs)
            foreach (var field in declaringType.Fields ?? [])
                result[field] = declaringType;

            return result;
        });

        return declaringTypes[fieldDefinition];
    }

    public Il2CppType? GetTypeFromDefinition(Il2CppTypeDefinition definition)
    {
        switch (definition.FullName)
        {
            case "System.SByte": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_I1];
            case "System.Int16": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_I2];
            case "System.Int32": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_I4];
            case "System.Int64": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_I8];
            case "System.Byte": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_U1];
            case "System.UInt16": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_U2];
            case "System.UInt32": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_U4];
            case "System.UInt64": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_U8];
            case "System.IntPtr": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_I];
            case "System.UIntPtr": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_U];
            case "System.Single": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_R4];
            case "System.Double": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_R8];
            case "System.Boolean": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_BOOLEAN];
            case "System.Char": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_CHAR];
            case "System.String": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_STRING];
            case "System.Void": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_VOID];
            case "System.TypedReference": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_TYPEDBYREF];
            case "System.Object": return _primitiveTypeCache[Il2CppTypeEnum.IL2CPP_TYPE_OBJECT];
        }

        var index = definition.TypeIndex;

        if (_il2CppTypeCache.TryGetValue(index, out var cachedType))
            return cachedType;

        foreach (var type in Context.Binary.AllTypes)
        {
            if (type.Type is not Il2CppTypeEnum.IL2CPP_TYPE_CLASS and not Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE)
                continue;

            if (type.Data.ClassIndex.Value == index.Value && type.Byref == 0)
            {
                lock (_il2CppTypeCache)
                    _il2CppTypeCache[index] = type;

                return type;
            }
        }

        return null;
    }
}
