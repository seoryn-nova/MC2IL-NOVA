using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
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

    [Test]
    public void ReferenceTypedByRefFieldsUsePointerSizeOnArmV7()
    {
        Assert.That(MetadataResolver.GetArmV7ByRefFieldStorageSize(
            _context.SystemTypes.SystemStringType, pointerSize: 4), Is.EqualTo(4));
    }

    [Test]
    public void ValueTypedByRefFieldsUseUnboxedStorageSize()
    {
        var expected = TypeSizes.UnboxedSize(_context.SystemTypes.SystemBooleanType, pointerSize: 4);
        Assert.That(MetadataResolver.GetArmV7ByRefFieldStorageSize(
            _context.SystemTypes.SystemBooleanType, pointerSize: 4), Is.EqualTo(expected));
    }

    [Test]
    public void ResolvesLoadAndRunPhiWhenOnlyEntrySlArmIsUnversioned()
    {
        var declaringType = _context.SystemTypes.SystemObjectType;
        var thisLocal = new LocalVariable("this", new Register(0, "r0"), declaringType)
        {
            IsThis = true
        };
        var addressFromFirstArm = new LocalVariable("sl_v4", new Register(null, "sl", 4));
        var addressFromSecondArm = new LocalVariable("sl_v7", new Register(null, "sl", 7));
        var innerPhi = new LocalVariable("sl_v5", new Register(null, "sl", 5));
        var outerPhi = new LocalVariable("sl_v3", new Register(null, "sl", 3));
        var entrySl = new LocalVariable("sl", new Register(null, "sl"));

        var addFirstArm = new Instruction(188, OpCode.Add,
            addressFromFirstArm, thisLocal, new Immediate(24)) { OperandWidth = 32 };
        var addSecondArm = new Instruction(86, OpCode.Add,
            addressFromSecondArm, thisLocal, new Immediate(24)) { OperandWidth = 32 };
        var innerPhiInstruction = new Instruction(-1, OpCode.Phi,
            innerPhi, addressFromSecondArm, entrySl);
        var outerPhiInstruction = new Instruction(-1, OpCode.Phi,
            outerPhi, addressFromFirstArm, innerPhi);

        var definitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [addressFromFirstArm] = [addFirstArm],
            [addressFromSecondArm] = [addSecondArm],
            [innerPhi] = [innerPhiInstruction],
            [outerPhi] = [outerPhiInstruction]
        };

        var resolved = MetadataResolver.TryResolveArmV7ThisAddressWithEntryRegister(
            outerPhi, definitions, declaringType, "sl",
            out var receiver, out var offset, out var usedEntryRegister);

        Assert.That(resolved, Is.True);
        Assert.That(receiver, Is.SameAs(thisLocal));
        Assert.That(offset, Is.EqualTo(24));
        Assert.That(usedEntryRegister, Is.True);
    }

    [Test]
    public void RejectsConflictingConcreteLoadAndRunPhiArms()
    {
        var declaringType = _context.SystemTypes.SystemObjectType;
        var thisLocal = new LocalVariable("this", new Register(0, "r0"), declaringType)
        {
            IsThis = true
        };
        var first = new LocalVariable("sl_v4", new Register(null, "sl", 4));
        var second = new LocalVariable("sl_v7", new Register(null, "sl", 7));
        var phi = new LocalVariable("sl_v3", new Register(null, "sl", 3));
        var entrySl = new LocalVariable("sl", new Register(null, "sl"));

        var addFirst = new Instruction(188, OpCode.Add, first, thisLocal, new Immediate(24)) { OperandWidth = 32 };
        var addSecond = new Instruction(86, OpCode.Add, second, thisLocal, new Immediate(28)) { OperandWidth = 32 };
        var phiInstruction = new Instruction(-1, OpCode.Phi, phi, first, second, entrySl);
        var definitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [first] = [addFirst],
            [second] = [addSecond],
            [phi] = [phiInstruction]
        };

        var resolved = MetadataResolver.TryResolveArmV7ThisAddressWithEntryRegister(
            phi, definitions, declaringType, "sl",
            out _, out _, out _);

        Assert.That(resolved, Is.False);
    }

    [Test]
    public void RejectsUnapprovedUnversionedRegisterInAddressPhi()
    {
        var declaringType = _context.SystemTypes.SystemObjectType;
        var thisLocal = new LocalVariable("this", new Register(0, "r0"), declaringType)
        {
            IsThis = true
        };
        var first = new LocalVariable("sl_v4", new Register(null, "sl", 4));
        var phi = new LocalVariable("sl_v3", new Register(null, "sl", 3));
        var unknown = new LocalVariable("r8", new Register(null, "r8"));

        var addFirst = new Instruction(188, OpCode.Add, first, thisLocal, new Immediate(24)) { OperandWidth = 32 };
        var phiInstruction = new Instruction(-1, OpCode.Phi, phi, first, unknown);
        var definitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [first] = [addFirst],
            [phi] = [phiInstruction]
        };

        var resolved = MetadataResolver.TryResolveArmV7ThisAddressWithEntryRegister(
            phi, definitions, declaringType, "sl",
            out _, out _, out _);

        Assert.That(resolved, Is.False);
    }

    [Test]
    public void AcceptsExactManagedByRefElementType()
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

    [TestCase("System.Int32")]
    [TestCase("System.UInt32")]
    [TestCase("System.IntPtr")]
    [TestCase("System.UIntPtr")]
    public void RejectsUnprovenRawPointerCarrier(string name)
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
            type, _context.SystemTypes.SystemStringType), Is.False);
    }

    [Test]
    public void RejectsUnresolvedCarrier()
    {
        Assert.That(MetadataResolver.IsCompatibleArmV7ByRefAddressCarrier(
            null, _context.SystemTypes.SystemStringType), Is.False);
    }
}
