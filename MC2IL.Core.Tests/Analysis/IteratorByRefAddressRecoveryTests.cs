using MC2IL.Core.Analysis;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class IteratorByRefAddressRecoveryTests
{
    private ApplicationAnalysisContext _context = null!;

    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2022Game();
    }

    [TestCase("System.Int32")]
    [TestCase("System.UInt32")]
    [TestCase("System.IntPtr")]
    [TestCase("System.UIntPtr")]
    public void AcceptsOnlyArmV7WordSizedPointerCarriers(string name)
    {
        var type = name switch
        {
            "System.Int32" => _context.SystemTypes.SystemInt32Type,
            "System.UInt32" => _context.SystemTypes.SystemUInt32Type,
            "System.IntPtr" => _context.SystemTypes.SystemIntPtrType,
            "System.UIntPtr" => _context.SystemTypes.SystemUIntPtrType,
            _ => throw new System.ArgumentOutOfRangeException(nameof(name))
        };

        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            type, _context.SystemTypes.SystemStringType), Is.True);
    }

    [Test]
    public void AcceptsMatchingManagedByRefType()
    {
        var type = new ByRefTypeAnalysisContext(_context.SystemTypes.SystemStringType);

        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            type, _context.SystemTypes.SystemStringType), Is.True);
    }

    [Test]
    public void RejectsMismatchedManagedByRefElementType()
    {
        var type = new ByRefTypeAnalysisContext(_context.SystemTypes.SystemBooleanType);

        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            type, _context.SystemTypes.SystemStringType), Is.False);
    }

    [Test]
    public void RejectsUnrelatedNonPointerType()
    {
        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            _context.SystemTypes.SystemBooleanType,
            _context.SystemTypes.SystemStringType), Is.False);
    }

    [Test]
    public void AllowsUnresolvedCarrierOnlyBecauseCallSignatureSuppliesByRefContract()
    {
        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            null, _context.SystemTypes.SystemStringType), Is.True);
    }
}
