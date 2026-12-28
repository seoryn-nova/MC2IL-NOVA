using System;
using System.Diagnostics;
using LibMC2IL.Metadata;

namespace LibMC2IL.BinaryStructures;

public class Il2CppType : ReadableClass
{
    public ulong Datapoint;
    public uint Bits;
    public uint OriginalBits { get; private set; }
    public Union Data { get; set; } = null!; //Late-bound
    public uint Attrs { get; set; }
    public Il2CppTypeEnum Type { get; set; }
    public uint NumMods { get; set; }
    public uint Byref { get; set; }
    public uint Pinned { get; set; }
    public uint ValueType { get; set; }

    private bool IsFfnovaArmV7Metadata241 =>
        OwningContext.Binary.PointerSizeBytes == 4 && OwningContext.Metadata.MetadataVersion == 24.1f;

    private int NormalizeFixedMetadataIndex(int rawIndex, int count)
    {
        if (IsFfnovaArmV7Metadata241
            && Il2CppRegistrationIndexObfuscation.TryDecodeIfOutOfRange(rawIndex, count, false, out var decoded))
            return decoded;
        return rawIndex;
    }

    // One FFNOVA 1.62.2 ARMv7 metadata record was observed with a valid-to-valid
    // XOR alias: raw TypedByRef (0x16) decodes to U4 (0x09). Since both tags are
    // valid enum values, tag validity alone cannot detect it. Keep this repair
    // limited to the exact datapoint + bitfield fingerprint observed in the
    // recovered 24.1 metadata audit; do not apply the XOR transform globally.
    private static bool TryDecodeObservedFfnovaU4Alias(ulong datapoint, uint rawBits, out uint decodedBits)
    {
        decodedBits = rawBits;

        const ulong observedDatapoint = 0x1F1F1F10UL;
        const uint observedRawBits = 0x1F161F1Fu;
        const uint expectedDecodedBits = 0x00090000u;

        if (datapoint != observedDatapoint || rawBits != observedRawBits)
            return false;

        var candidateBits = rawBits ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey;
        if (candidateBits != expectedDecodedBits)
            return false;

        decodedBits = candidateBits;
        return true;
    }

    private bool TryDecodeObservedFfnovaBattleFlagSignatureType(out uint decodedBits)
    {
        decodedBits = Bits;
        if (!IsFfnovaArmV7Metadata241)
            return false;

        var candidateBits = Bits ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey;
        var candidateType = (Il2CppTypeEnum)((candidateBits >> 16) & 0xFF);

        // The real Free Fire 1.62.2 CSSharedItemDataManager::FindBattleFlagConfigDataByID
        // MethodRef is Dictionary<uint, UIWrapContentExtend>. The raw base TryGetValue
        // signature was observed as UIntPtr[](Single, ref Single), while its actual
        // metadata indices prove bool(TKey, out TValue). These are the exact four
        // ARMv7 / metadata 24.1 bitfield+datapoint pairs from that real method:
        //   SZARRAY -> BOOLEAN
        //   R4      -> VAR #0 / VAR #1 (Dictionary<,> type parameters)
        //   R8      -> CLASS GCommon.UIWrapContentExtend
        // This is deliberately not a general XOR rule: the binary contains many
        // legitimate valid-to-valid enum tags which must remain untouched.
        if (Datapoint == 0x1F1F1F3EUL && Bits == 0x1F1D1F1Fu)
        {
            if (candidateType != Il2CppTypeEnum.IL2CPP_TYPE_BOOLEAN
                || (candidateBits & 0xFFFF) != 0
                || ((candidateBits >> 24) & 0x3F) != 0)
                return false;

            decodedBits = candidateBits;
            return true;
        }

        var isDictionaryTypeParameter =
            (Datapoint == 0x1F1F1F41UL && Bits == 0x1F0C1F1Fu)
            || (Datapoint == 0x1F1F1F40UL && Bits == 0x5F0C1F1Du);
        if (isDictionaryTypeParameter)
        {
            var genericParameterIndex = unchecked((int)(Datapoint ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey));
            if (candidateType != Il2CppTypeEnum.IL2CPP_TYPE_VAR
                || (candidateBits & 0xFFFF) is not (0x0000 or 0x0002)
                || ((candidateBits >> 24) & 0x3F) != 0
                || genericParameterIndex < 0
                || genericParameterIndex >= OwningContext.Metadata.GenericParameterCount)
                return false;

            var parameter = OwningContext.Metadata.GetGenericParameterFromIndex(
                Il2CppVariableWidthIndex<Il2CppGenericParameter>.MakeTemporaryForFixedWidthUsage(genericParameterIndex));
            var owner = parameter.Owner;
            var expectedOwnerIndex = Datapoint == 0x1F1F1F41UL ? 0 : 1;
            if (parameter.Type != Il2CppTypeEnum.IL2CPP_TYPE_VAR
                || owner.isGenericMethod
                || owner.genericParameterCount != 2
                || parameter.genericParameterIndexInOwner != expectedOwnerIndex
                || owner.TypeOwner?.FullName != ("System.Collections.Generic.Dictionary" + ((char)0x60) + "2"))
                return false;

            decodedBits = candidateBits;
            return true;
        }

        if (Datapoint == 0x1F1F135DUL && Bits == 0x1F0D1F1Fu)
        {
            var typeDefinitionIndex = unchecked((int)(Datapoint ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey));
            if (candidateType != Il2CppTypeEnum.IL2CPP_TYPE_CLASS
                || (candidateBits & 0xFFFF) != 0
                || ((candidateBits >> 24) & 0x3F) != 0
                || typeDefinitionIndex < 0
                || typeDefinitionIndex >= OwningContext.Metadata.TypeDefinitionCount
                || OwningContext.Metadata.GetTypeDefinitionFromIndex(
                    Il2CppVariableWidthIndex<Il2CppTypeDefinition>.MakeTemporaryForFixedWidthUsage(typeDefinitionIndex)).FullName
                    != "GCommon.UIWrapContentExtend")
                return false;

            decodedBits = candidateBits;
            return true;
        }

        return false;
    }

    private void InitUnionAndFlags()
    {
        // FFNOVA 1.62.2 has a guarded XOR transform on some IL2CPP type
        // bitfields. Decode only an unknown raw type tag and only when the
        // transformed tag is a defined IL2CPP type.
        if (IsFfnovaArmV7Metadata241)
        {
            if (TryDecodeObservedFfnovaU4Alias(Datapoint, Bits, out var observedDecodedBits))
            {
                Bits = observedDecodedBits;
            }
            else if (TryDecodeObservedFfnovaBattleFlagSignatureType(out var battleFlagDecodedBits))
            {
                Bits = battleFlagDecodedBits;
            }
            else
            {
                var rawTag = (Il2CppTypeEnum)((Bits >> 16) & 0xFF);
                if (!Enum.IsDefined(typeof(Il2CppTypeEnum), rawTag))
                {
                    var candidateBits = Bits ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey;
                    var candidateTag = (Il2CppTypeEnum)((candidateBits >> 16) & 0xFF);
                    if (Enum.IsDefined(typeof(Il2CppTypeEnum), candidateTag))
                        Bits = candidateBits;
                }
            }
        }

        Attrs = Bits & 0b1111_1111_1111_1111; //Lowest 16 bits
        Type = (Il2CppTypeEnum)((Bits >> 16) & 0b1111_1111); //Bits 16-23
        Data = new Union { Dummy = Datapoint };

        if (OwningContext.Il2CppTypeHasNumMods5Bits)
        {
            //Unity 2021 (v27.2) changed num_mods to be 5 bits not 6
            //Which shifts byref and pinned left one
            //And adds a new bit 31 which is valuetype
            NumMods = (Bits >> 24) & 0b1_1111;
            Byref = (Bits >> 29) & 1;
            Pinned = (Bits >> 30) & 1;
            ValueType = Bits >> 31;
        }
        else
        {
            NumMods = (Bits >> 24) & 0b11_1111;
            Byref = (Bits >> 30) & 1;
            Pinned = Bits >> 31;
            ValueType = 0;
        }
    }

    public class Union
    {
        public ulong Dummy;

        //DynamicWidth: Dummy is always nint, not dynamic, so temp usage is ok
        public Il2CppVariableWidthIndex<Il2CppTypeDefinition> ClassIndex => Il2CppVariableWidthIndex<Il2CppTypeDefinition>.MakeTemporaryForFixedWidthUsage((int) Dummy);
        public ulong Type => Dummy;
        public ulong Array => Dummy;
        //DynamicWidth: Dummy is always nint, not dynamic, so temp usage is ok
        public Il2CppVariableWidthIndex<Il2CppGenericParameter> GenericParameterIndex => Il2CppVariableWidthIndex<Il2CppGenericParameter>.MakeTemporaryForFixedWidthUsage((int) Dummy);
        public ulong GenericClass => Dummy;
    }

    private Il2CppTypeDefinition? Class
    {
        get
        {
            if (Type is not Il2CppTypeEnum.IL2CPP_TYPE_CLASS and not Il2CppTypeEnum.IL2CPP_TYPE_VALUETYPE)
                return null;

            var index = NormalizeFixedMetadataIndex(Data.ClassIndex.Value, OwningContext.Metadata.TypeDefinitionCount);
            return OwningContext.Metadata.GetTypeDefinitionFromIndex(
                Il2CppVariableWidthIndex<Il2CppTypeDefinition>.MakeTemporaryForFixedWidthUsage(index));
        }
    }

    public Il2CppTypeDefinition AsClass()
    {
        return Class ?? throw new Exception("Type is not a class, but a " + Type);
    }

    private Il2CppType? EncapsulatedType
    {
        get
        {
            if (Type is not Il2CppTypeEnum.IL2CPP_TYPE_PTR and not Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY)
                return null;

            return OwningContext.Binary.GetIl2CppTypeFromPointer(Data.Type);
        }
    }

    public Il2CppType GetEncapsulatedType()
    {
        return EncapsulatedType ?? throw new Exception("Type does not have a encapsulated type - it is not a pointer or an szarray");
    }

    private Il2CppArrayType? ArrayType
    {
        get
        {
            if (Type is not Il2CppTypeEnum.IL2CPP_TYPE_ARRAY)
                return null;

            return OwningContext.Binary.GetArrayTypeFromPointerOrEncodedIndex(Data.Array);
        }
    }

    public Il2CppArrayType GetArrayType()
    {
        return ArrayType ?? throw new Exception("Type is not an array");
    }

    public Il2CppType GetArrayElementType() => GetArrayType().ElementType;

    public int GetArrayRank() => GetArrayType().rank;

    private Il2CppGenericParameter? GenericParameter
    {
        get
        {
            if (Type is not Il2CppTypeEnum.IL2CPP_TYPE_VAR and not Il2CppTypeEnum.IL2CPP_TYPE_MVAR)
                return null;

            var index = NormalizeFixedMetadataIndex(Data.GenericParameterIndex.Value, OwningContext.Metadata.GenericParameterCount);
            return OwningContext.Metadata.GetGenericParameterFromIndex(
                Il2CppVariableWidthIndex<Il2CppGenericParameter>.MakeTemporaryForFixedWidthUsage(index));
        }
    }

    public Il2CppGenericParameter GetGenericParameterDef()
    {
        var result = GenericParameter ?? throw new Exception("Type is not a generic parameter");
        Debug.Assert(result.Type == Type);
        return result;
    }

    private Il2CppGenericClass? GenericClass
    {
        get
        {
            if (Type is not Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST)
                return null;

            return OwningContext.Binary.GetGenericClassFromPointerOrEncodedIndex(Data.GenericClass);
        }
    }

    public Il2CppGenericClass GetGenericClass()
    {
        return GenericClass ?? throw new Exception("Type is not a generic class");
    }

    public override void Read(ClassReadingBinaryReader reader)
    {
        Datapoint = reader.ReadNUint();
        Bits = reader.ReadUInt32();
        OriginalBits = Bits;

        InitUnionAndFlags();
    }

    public Il2CppTypeDefinition CoerceToUnderlyingTypeDefinition()
    {
        if (Type is Il2CppTypeEnum.IL2CPP_TYPE_VAR or Il2CppTypeEnum.IL2CPP_TYPE_MVAR)
            throw new("Can't get the type definition of a generic parameter");

        return Type switch
        {
            Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST => GetGenericClass().TypeDefinition,
            Il2CppTypeEnum.IL2CPP_TYPE_PTR or Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY => GetEncapsulatedType().CoerceToUnderlyingTypeDefinition(),
            Il2CppTypeEnum.IL2CPP_TYPE_ARRAY => GetArrayElementType().CoerceToUnderlyingTypeDefinition(),
            _ => Type.IsIl2CppPrimitive() ? OwningContext.ReflectionCache.PrimitiveTypeDefinitions[Type] : AsClass()
        };
    }

    public bool ThisOrElementIsGenericParam()
    {
        return Type switch
        {
            Il2CppTypeEnum.IL2CPP_TYPE_PTR or Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY => GetEncapsulatedType().ThisOrElementIsGenericParam(),
            Il2CppTypeEnum.IL2CPP_TYPE_ARRAY => GetArrayElementType().ThisOrElementIsGenericParam(),
            Il2CppTypeEnum.IL2CPP_TYPE_MVAR or Il2CppTypeEnum.IL2CPP_TYPE_VAR => true,
            _ => false
        };
    }

    public override string ToString()
    {
        try
        {
            return LibMC2ILUtils.GetTypeName(OwningContext, this, true);
        }
        catch
        {
            //ToString has no business throwing, and there are type kinds (fnptr and friends) we can't name
            return $"Il2CppType({Type})";
        }
    }

    public string GetGenericParamName()
    {
        if (!ThisOrElementIsGenericParam())
            throw new("Type is not a generic parameter");

        return Type switch
        {
            Il2CppTypeEnum.IL2CPP_TYPE_PTR => $"{GetEncapsulatedType().GetGenericParamName()}&",
            Il2CppTypeEnum.IL2CPP_TYPE_SZARRAY => $"{GetEncapsulatedType().GetGenericParamName()}[]",
            Il2CppTypeEnum.IL2CPP_TYPE_ARRAY => $"{GetArrayElementType().GetGenericParamName()}{"[]".Repeat(GetArrayRank())}",
            _ => $"{GetGenericParameterDef().Name}",
        };
    }
}
