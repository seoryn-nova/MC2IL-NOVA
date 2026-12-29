using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class MetadataResolverArmV7StaticFieldsTests
{
    private TypeAnalysisContext _owner = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _owner = TestGameLoader.LoadSimple2019Game().SystemTypes.SystemObjectType;
    }

    [Test]
    public void TypesTheVerifiedIl2CppClassStaticFieldsPointer()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(_owner, _owner.DeclaringAssembly);
        var classPointer = new LocalVariable("klass", new Register(0, "r0"), runtimeClass);
        var staticFields = new LocalVariable("staticFields", new Register(1, "r1"));
        var memory = new MemoryOperand(classPointer, addend: 0x5C);
        var load = new Instruction(0, OpCode.Move, staticFields, memory)
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(
            isSupportedArmV7Metadata241: true, load, memory);

        Assert.That(success, Is.True);
        Assert.That(staticFields.Type, Is.TypeOf<StaticFieldStorageTypeAnalysisContext>());
        Assert.That(((StaticFieldStorageTypeAnalysisContext)staticFields.Type!).OwnerType, Is.SameAs(_owner));
    }

    [Test]
    public void DoesNotTypeStaticFieldsForUnsupportedTarget()
    {
        var (load, memory, destination) = CreateLoad(
            new RuntimeClassTypeAnalysisContext(_owner, _owner.DeclaringAssembly), 0x5C, 4);

        var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(false, load, memory);

        Assert.That(success, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void DoesNotTreatOrdinaryObjectOffsetAsStaticFields()
    {
        var (load, memory, destination) = CreateLoad(_owner, 0x5C, 4);

        var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(true, load, memory);

        Assert.That(success, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void DoesNotTypeOtherIl2CppClassOffsetsAsStaticFields()
    {
        var (load, memory, destination) = CreateLoad(
            new RuntimeClassTypeAnalysisContext(_owner, _owner.DeclaringAssembly), 0x70, 4);

        var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(true, load, memory);

        Assert.That(success, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    [Test]
    public void DoesNotTypeNarrowOrWideNonPointerLoadsAsStaticFields()
    {
        foreach (var width in new[] { 1, 2, 8 })
        {
            var (load, memory, destination) = CreateLoad(
                new RuntimeClassTypeAnalysisContext(_owner, _owner.DeclaringAssembly), 0x5C, width);

            var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(true, load, memory);

            Assert.That(success, Is.False, $"Unexpectedly accepted access width {width}");
            Assert.That(destination.Type, Is.Null);
        }
    }

    [Test]
    public void DoesNotTypeIndexedOrScaledClassLoadsAsStaticFields()
    {
        var runtimeClass = new RuntimeClassTypeAnalysisContext(_owner, _owner.DeclaringAssembly);
        var classPointer = new LocalVariable("klass", new Register(0, "r0"), runtimeClass);
        var index = new LocalVariable("index", new Register(2, "r2"));
        var destination = new LocalVariable("staticFields", new Register(1, "r1"));
        var memory = new MemoryOperand(classPointer, index, 0x5C, 1);
        var load = new Instruction(0, OpCode.Move, destination, memory)
        {
            MemoryAccessSize = 4,
            OperandWidth = 32
        };

        var success = MetadataResolver.TryTypeArmV7StaticFieldsPointer(true, load, memory);

        Assert.That(success, Is.False);
        Assert.That(destination.Type, Is.Null);
    }

    private static (Instruction Load, MemoryOperand Memory, LocalVariable Destination) CreateLoad(
        TypeAnalysisContext baseType, long offset, int accessSize)
    {
        var classPointer = new LocalVariable("base", new Register(0, "r0"), baseType);
        var destination = new LocalVariable("value", new Register(1, "r1"));
        var memory = new MemoryOperand(classPointer, addend: offset);
        var load = new Instruction(0, OpCode.Move, destination, memory)
        {
            MemoryAccessSize = accessSize,
            OperandWidth = accessSize * 8
        };
        return (load, memory, destination);
    }
}
