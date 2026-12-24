using LibMC2IL;
using LibMC2IL.BinaryStructures;
using Xunit;

namespace LibMC2ILTests;

public class RecoveryWarningDeduplicationTests
{
    private static LibMC2ILContext CreateContext()
        => new(new LibMC2ILMain.LibMC2ILSettings());

    [Fact]
    public void MissingPrimitiveWarningIsEmittedOncePerContextAndType()
    {
        var context = CreateContext();

        Assert.True(context.TryMarkMissingPrimitiveTypeWarning(Il2CppTypeEnum.IL2CPP_TYPE_R4));
        Assert.False(context.TryMarkMissingPrimitiveTypeWarning(Il2CppTypeEnum.IL2CPP_TYPE_R4));
        Assert.True(context.TryMarkMissingPrimitiveTypeWarning(Il2CppTypeEnum.IL2CPP_TYPE_R8));
    }

    [Fact]
    public void FunctionPointerWarningIsEmittedOncePerContextAndDatapoint()
    {
        var context = CreateContext();

        Assert.True(context.TryMarkFunctionPointerWarning(0x1F1F1F0C));
        Assert.False(context.TryMarkFunctionPointerWarning(0x1F1F1F0C));
        Assert.True(context.TryMarkFunctionPointerWarning(0x1F1F1F0D));
    }

    [Fact]
    public void RecursiveTypeWarningIsEmittedOncePerContextAndTypeIdentity()
    {
        var context = CreateContext();
        var key = (Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST, 0x1F1F1F11UL);

        Assert.True(context.TryMarkRecursiveTypeWarning(key));
        Assert.False(context.TryMarkRecursiveTypeWarning(key));
        Assert.True(context.TryMarkRecursiveTypeWarning((Il2CppTypeEnum.IL2CPP_TYPE_GENERICINST, 0x1F1F1F12UL)));
        Assert.True(context.TryMarkRecursiveTypeWarning((Il2CppTypeEnum.IL2CPP_TYPE_ARRAY, 0x1F1F1F11UL)));
    }
}
