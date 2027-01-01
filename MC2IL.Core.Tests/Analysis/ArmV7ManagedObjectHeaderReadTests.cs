using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ManagedObjectHeaderReadTests
{
    private static readonly SystemTypesContext Types = TestGameLoader.LoadSimple2019Game().SystemTypes;

    private static Instruction Read(IOperand receiver, long addend = 0, IOperand? index = null, int scale = 0, int width = 4)
    {
        var destination = new LocalVariable("classPointer", new Register(null, "r1"));
        return new Instruction(0, OpCode.Move, destination, new MemoryOperand(receiver, index, addend, scale))
        {
            MemoryAccessSize = width,
            OperandWidth = width * 8
        };
    }

    [Test]
    public void RecognizesPointerSizedOffsetZeroReadFromManagedObject()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemObjectType);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver), 4), Is.True);
    }

    [Test]
    public void RecognizesPointerSizedOffsetZeroReadFromManagedString()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemStringType);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver), 4), Is.True);
    }

    [Test]
    public void RejectsNonzeroObjectFieldOffset()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemObjectType);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver, addend: 4), 4), Is.False);
    }

    [Test]
    public void RejectsIndexedObjectMemoryRead()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemObjectType);
        var index = new LocalVariable("index", new Register(null, "r2"), Types.SystemInt32Type);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(
            Read(receiver, index: index), 4), Is.False);
    }

    [Test]
    public void RejectsWrongMemoryAccessWidth()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemObjectType);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver, width: 2), 4), Is.False);
    }

    [Test]
    public void RejectsValueTypeBase()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemInt32Type);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver), 4), Is.False);
    }

    [Test]
    public void UsesPointerSizeRatherThanAssumingFourBytes()
    {
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), Types.SystemObjectType);

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver, width: 8), 8), Is.True);
        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(Read(receiver, width: 4), 8), Is.False);
    }
}
