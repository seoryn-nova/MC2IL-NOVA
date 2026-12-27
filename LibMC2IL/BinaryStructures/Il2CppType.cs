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

    internal static bool TryDecodeFfnovaArmV7TypeBits(uint rawBits, out uint decodedBits)
    {
        decodedBits = rawBits;
        var candidateBits = rawBits ^ (uint)Il2CppRegistrationIndexObfuscation.XorKey;
        var rawTag = (byte)((rawBits >> 16) & 0xFF);
        var candidateTag = (byte)((candidateBits >> 16) & 0xFF);
        var rawTagDefined = Enum.IsDefined(typeof(Il2CppTypeEnum), (Il2CppTypeEnum)rawTag);
        var candidateTagDefined = Enum.IsDefined(typeof(Il2CppTypeEnum), (Il2CppTypeEnum)candidateTag);

        // Preserve the original conservative recovery for an invalid raw tag.
        if (!rawTagDefined && candidateTagDefined)
        {
            decodedBits = candidateBits;
            return true;
        }

        // FFNOVA ARMv7 metadata 24.1 also contains valid-to-valid aliases.
        // The observed encrypted records carry num_mods=31; after XOR the
        // decoded num_mods is zero. Require both tags to be defined so a
        // genuine TypedByRef (num_mods=0) is not rewritten to an invalid
        // record with 31 modifiers.
        var rawNumMods = (rawBits >> 24) & 0x3F;
        var decodedNumMods = (candidateBits >> 24) & 0x3F;
        if (rawTagDefined && candidateTagDefined
            && rawNumMods == 31 && decodedNumMods == 0)
        {
            decodedBits = candidateBits;
            return true;
        }

        return false;
    }

    private void InitUnionAndFlags()
    {
        // FFNOVA-specific decoding is tightly gated to ARMv7 / metadata 24.1.
        if (IsFfnovaArmV7Metadata241
            && TryDecodeFfnovaArmV7TypeBits(Bits, out var decodedBits))
            Bits = decodedBits;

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
