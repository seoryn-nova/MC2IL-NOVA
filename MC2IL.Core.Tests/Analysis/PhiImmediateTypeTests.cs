using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class PhiImmediateTypeTests
{
    private static readonly SystemTypesContext Types = TestGameLoader.LoadSimple2019Game().SystemTypes;

    private static (bool Changed, LocalVariable Destination) Infer(TypeAnalysisContext inputType, long immediateValue)
    {
        var destination = new LocalVariable("merged", new Register(null, "merged"));
        var source = new LocalVariable("typed", new Register(null, "typed"), inputType);
        var phi = new Instruction(-1, OpCode.Phi, Ops(destination, new Immediate(immediateValue), source));
        var changed = LocalVariables.PropagatePhi(phi, new Dictionary<LocalVariable, Instruction?>());
        return (changed, destination);
    }

    [Test]
    public void Int32PhiInfersTypeFromImmediateOne()
    {
        var expected = Types.SystemInt32Type;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiInfersTypeFromImmediateOne()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiAcceptsMaximumUnsignedValue()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, uint.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt32PhiAcceptsSignExtended32BitPattern()
    {
        var expected = Types.SystemUInt32Type;
        var (changed, destination) = Infer(expected, -1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void Int32PhiRejectsPositiveValueOutsideItsRange()
    {
        var (changed, destination) = Infer(Types.SystemInt32Type, (long)int.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void UInt32PhiRejectsValueOutsideItsBitWidth()
    {
        var (changed, destination) = Infer(Types.SystemUInt32Type, (long)uint.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void ReferencePhiRejectsNonZeroImmediate()
    {
        var (changed, destination) = Infer(Types.SystemStringType, 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void ReferencePhiRetainsNullImmediateCompatibility()
    {
        var expected = Types.SystemStringType;
        var (changed, destination) = Infer(expected, 0);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BooleanPhiAcceptsOneAsTrue()
    {
        var expected = Types.SystemBooleanType;
        var (changed, destination) = Infer(expected, 1);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void SBytePhiAcceptsMaximumValue()
    {
        var expected = Types.SystemSByteType;
        var (changed, destination) = Infer(expected, sbyte.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void SBytePhiRejectsValueAboveItsRange()
    {
        var (changed, destination) = Infer(Types.SystemSByteType, (long)sbyte.MaxValue + 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void BytePhiAcceptsMaximumValue()
    {
        var expected = Types.SystemByteType;
        var (changed, destination) = Infer(expected, byte.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BytePhiRejectsNegativeValue()
    {
        var (changed, destination) = Infer(Types.SystemByteType, -1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void Int16PhiAcceptsMinimumValue()
    {
        var expected = Types.SystemInt16Type;
        var (changed, destination) = Infer(expected, short.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void Int16PhiRejectsValueBelowItsRange()
    {
        var (changed, destination) = Infer(Types.SystemInt16Type, (long)short.MinValue - 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void UInt16PhiAcceptsMaximumValue()
    {
        var expected = Types.SystemUInt16Type;
        var (changed, destination) = Infer(expected, ushort.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt16PhiRejectsNegativeValue()
    {
        var (changed, destination) = Infer(Types.SystemUInt16Type, -1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void CharPhiAcceptsMaximumCodeUnit()
    {
        var expected = Types.SystemCharType;
        var (changed, destination) = Infer(expected, char.MaxValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void BooleanPhiRejectsValuesOtherThanZeroOrOne()
    {
        var (changed, destination) = Infer(Types.SystemBooleanType, 2);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void Int64PhiAcceptsMinimumSignedValue()
    {
        var expected = Types.SystemInt64Type;
        var (changed, destination) = Infer(expected, long.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void UInt64PhiAcceptsSignBitPatternStoredInSignedImmediate()
    {
        var expected = Types.SystemUInt64Type;
        var (changed, destination) = Infer(expected, long.MinValue);

        Assert.That(changed, Is.True);
        Assert.That(destination.Type, Is.SameAs(expected));
    }

    [Test]
    public void NativePointerPhiDoesNotGuessFromNonZeroImmediate()
    {
        var (changed, destination) = Infer(Types.SystemIntPtrType, 1);

        Assert.That(changed, Is.False);
        Assert.That(destination.Type, Is.Null);
    }
}
