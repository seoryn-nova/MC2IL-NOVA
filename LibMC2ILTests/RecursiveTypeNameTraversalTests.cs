using System.Collections.Generic;
using LibMC2IL;
using LibMC2IL.BinaryStructures;
using Xunit;

namespace LibMC2ILTests;

public class RecursiveTypeNameTraversalTests
{
    [Fact]
    public void GenericInstanceTraversalRejectsRepeatedTypeIdentityOnActivePath()
    {
        var activePath = new HashSet<(Il2CppTypeEnum Type, ulong Datapoint)>();
        var outer = new Il2CppType
        {
            Type = Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST,
            Datapoint = 0x0238F74CUL
        };
        var nested = new Il2CppType
        {
            Type = Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST,
            Datapoint = 0x0238F74CUL
        };

        Assert.True(LibMC2ILUtils.TryEnterTypeNamePath(activePath, outer));
        Assert.False(LibMC2ILUtils.TryEnterTypeNamePath(activePath, nested));
    }

    [Fact]
    public void GenericInstanceTraversalAllowsSameTypeAfterPreviousBranchReturns()
    {
        var activePath = new HashSet<(Il2CppTypeEnum Type, ulong Datapoint)>();
        var type = new Il2CppType
        {
            Type = Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST,
            Datapoint = 0x0238F74CUL
        };

        Assert.True(LibMC2ILUtils.TryEnterTypeNamePath(activePath, type));
        activePath.Remove((type.Type, type.Datapoint));
        Assert.True(LibMC2ILUtils.TryEnterTypeNamePath(activePath, type));
    }

    [Fact]
    public void TypeNameTraversalTreatsDifferentMetadataTypeIdentityAsDistinct()
    {
        var activePath = new HashSet<(Il2CppTypeEnum Type, ulong Datapoint)>();
        var generic = new Il2CppType
        {
            Type = Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST,
            Datapoint = 0x0238F74CUL
        };
        var array = new Il2CppType
        {
            Type = Il2CppTypeEnum.IL2CPP_TYPE_ARRAY,
            Datapoint = 0x0238F74CUL
        };

        Assert.True(LibMC2ILUtils.TryEnterTypeNamePath(activePath, generic));
        Assert.True(LibMC2ILUtils.TryEnterTypeNamePath(activePath, array));
    }
}
