using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class MetadataResolverStaticFieldIndexTests
{
    private ApplicationAnalysisContext _appContext = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
    }

    [Test]
    public void FoldsImmediateRegisterOffsetForProvenStaticFieldStorage()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var index = new LocalVariable("fieldOffset", new Register(1, "r1"));
        var definition = new Instruction(0, OpCode.Move, index, new Immediate(0x1D14));
        var definitions = new Dictionary<LocalVariable, Instruction> { [index] = definition };
        var memory = new MemoryOperand(staticBase, index);

        var success = MetadataResolver.TryFoldStaticFieldStorageIndex(memory, definitions, out var folded);

        Assert.That(success, Is.True);
        Assert.That(folded.Base, Is.SameAs(staticBase));
        Assert.That(folded.Index, Is.Null);
        Assert.That(folded.Scale, Is.Zero);
        Assert.That(folded.Addend, Is.EqualTo(0x1D14));
    }

    [Test]
    public void PreservesNonConstantStaticFieldIndex()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var index = new LocalVariable("dynamicIndex", new Register(1, "r1"));

        var success = MetadataResolver.TryFoldStaticFieldStorageIndex(
            new MemoryOperand(staticBase, index),
            new Dictionary<LocalVariable, Instruction>(),
            out var folded);

        Assert.That(success, Is.False);
        Assert.That(folded.Index, Is.SameAs(index));
    }

    [Test]
    public void DoesNotFoldIndexedLoadsFromOrdinaryManagedObjects()
    {
        var ordinaryObject = new LocalVariable("object", new Register(0, "r0"),
            _appContext.SystemTypes.SystemObjectType);
        var index = new LocalVariable("fieldOffset", new Register(1, "r1"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [index] = new Instruction(0, OpCode.Move, index, new Immediate(0x1D14))
        };

        var success = MetadataResolver.TryFoldStaticFieldStorageIndex(
            new MemoryOperand(ordinaryObject, index),
            definitions,
            out var folded);

        Assert.That(success, Is.False);
        Assert.That(folded.Index, Is.SameAs(index));
    }

    [Test]
    public void DoesNotFoldScaledStaticFieldIndices()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var index = new LocalVariable("fieldOffset", new Register(1, "r1"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [index] = new Instruction(0, OpCode.Move, index, new Immediate(7))
        };

        var success = MetadataResolver.TryFoldStaticFieldStorageIndex(
            new MemoryOperand(staticBase, index, 0, 2),
            definitions,
            out var folded);

        Assert.That(success, Is.False);
        Assert.That(folded.Scale, Is.EqualTo(2));
    }
}
