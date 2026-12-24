namespace LibMC2IL.BinaryStructures;

public class Il2CppArrayType : ReadableClass
{
    public ulong etype;
    public byte rank;
    public byte numsizes;
    public byte numlobounds;
    public ulong sizes;
    public ulong lobounds;

    // Used only for the bounded FFNOVA 1.62.2 ARMv7 recovery placeholder
    // when its original Il2CppArrayType descriptor pointer is obfuscated.
    public Il2CppType? SyntheticElementType { get; set; }

    public Il2CppType ElementType => SyntheticElementType ?? OwningContext.Binary.GetIl2CppTypeFromPointer(etype);

    public override void Read(ClassReadingBinaryReader reader)
    {
        etype = reader.ReadNUint();
        rank = reader.ReadByte();
        numsizes = reader.ReadByte();
        numlobounds = reader.ReadByte();
        sizes = reader.ReadNUint();
        lobounds = reader.ReadNUint();
    }
}
