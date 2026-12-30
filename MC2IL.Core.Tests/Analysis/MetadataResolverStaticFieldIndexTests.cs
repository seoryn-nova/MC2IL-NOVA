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
    public void ResolvesArmV7StaticFieldAddressFromConstantAdd()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var offset = new LocalVariable("offset", new Register(1, "r1"));
        var address = new LocalVariable("address", new Register(2, "r2"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [offset] = new Instruction(0, OpCode.Move, offset, new Immediate(0x648)),
            [address] = new Instruction(1, OpCode.Add, address, staticBase, offset)
            {
                OperandWidth = 32
            }
        };

        var success = MetadataResolver.TryResolveArmV7StaticFieldAddress(
            address, definitions, out var resolvedBase, out var resolvedOffset);

        Assert.That(success, Is.True);
        Assert.That(resolvedBase, Is.SameAs(staticBase));
        Assert.That(resolvedOffset, Is.EqualTo(0x648));
    }

    [Test]
    public void ResolvesArmV7StaticFieldAddressThroughCopyAndAddChain()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var firstOffset = new LocalVariable("firstOffset", new Register(1, "r1"));
        var secondOffset = new LocalVariable("secondOffset", new Register(2, "r2"));
        var firstAddress = new LocalVariable("firstAddress", new Register(3, "r3"));
        var address = new LocalVariable("address", new Register(4, "r4"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [firstOffset] = new Instruction(0, OpCode.Move, firstOffset, new Immediate(0x600)),
            [secondOffset] = new Instruction(1, OpCode.Move, secondOffset, new Immediate(0x48)),
            [firstAddress] = new Instruction(2, OpCode.Add, firstAddress, staticBase, firstOffset)
            {
                OperandWidth = 32
            },
            [address] = new Instruction(3, OpCode.Add, address, firstAddress, secondOffset)
            {
                OperandWidth = 32
            }
        };

        var success = MetadataResolver.TryResolveArmV7StaticFieldAddress(
            address, definitions, out var resolvedBase, out var resolvedOffset);

        Assert.That(success, Is.True);
        Assert.That(resolvedBase, Is.SameAs(staticBase));
        Assert.That(resolvedOffset, Is.EqualTo(0x648));
    }

    [Test]
    public void DoesNotResolveArmV7StaticAddressFromOrdinaryObject()
    {
        var ordinaryObject = new LocalVariable("object", new Register(0, "r0"),
            _appContext.SystemTypes.SystemObjectType);
        var offset = new LocalVariable("offset", new Register(1, "r1"));
        var address = new LocalVariable("address", new Register(2, "r2"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [offset] = new Instruction(0, OpCode.Move, offset, new Immediate(0x648)),
            [address] = new Instruction(1, OpCode.Add, address, ordinaryObject, offset)
            {
                OperandWidth = 32
            }
        };

        var success = MetadataResolver.TryResolveArmV7StaticFieldAddress(
            address, definitions, out _, out _);

        Assert.That(success, Is.False);
    }

    [Test]
    public void DoesNotResolveDynamicOrNegativeArmV7StaticAddressOffsets()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var dynamicOffset = new LocalVariable("dynamicOffset", new Register(1, "r1"));
        var dynamicAddress = new LocalVariable("dynamicAddress", new Register(2, "r2"));
        var dynamicDefinitions = new Dictionary<LocalVariable, Instruction>
        {
            [dynamicAddress] = new Instruction(0, OpCode.Add, dynamicAddress, staticBase, dynamicOffset)
            {
                OperandWidth = 32
            }
        };
        Assert.That(MetadataResolver.TryResolveArmV7StaticFieldAddress(
            dynamicAddress, dynamicDefinitions, out _, out _), Is.False);

        var negativeOffset = new LocalVariable("negativeOffset", new Register(3, "r3"));
        var negativeAddress = new LocalVariable("negativeAddress", new Register(4, "r4"));
        var negativeDefinitions = new Dictionary<LocalVariable, Instruction>
        {
            [negativeOffset] = new Instruction(1, OpCode.Move, negativeOffset, new Immediate(-4)),
            [negativeAddress] = new Instruction(2, OpCode.Add, negativeAddress, staticBase, negativeOffset)
            {
                OperandWidth = 32
            }
        };
        Assert.That(MetadataResolver.TryResolveArmV7StaticFieldAddress(
            negativeAddress, negativeDefinitions, out _, out _), Is.False);
    }

    [Test]
    public void DoesNotResolveNonArmV7WidthStaticAddressArithmetic()
    {
        var owner = _appContext.SystemTypes.SystemObjectType;
        var storage = new StaticFieldStorageTypeAnalysisContext(owner, owner.DeclaringAssembly);
        var staticBase = new LocalVariable("staticBase", new Register(0, "r0"), storage);
        var offset = new LocalVariable("offset", new Register(1, "r1"));
        var address = new LocalVariable("address", new Register(2, "r2"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [offset] = new Instruction(0, OpCode.Move, offset, new Immediate(0x648)),
            [address] = new Instruction(1, OpCode.Add, address, staticBase, offset)
            {
                OperandWidth = 64
            }
        };

        var success = MetadataResolver.TryResolveArmV7StaticFieldAddress(
            address, definitions, out _, out _);

        Assert.That(success, Is.False);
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
    [Test]
    public void ResolvesArmV7PcRelativeIndexedGotAddressFromConstantRegister()
    {
        var offset = new LocalVariable("gotOffset", new Register(0, "r0"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [offset] = new Instruction(1, OpCode.Move, offset, new Immediate(0x020C7838))
        };
        var memory = new MemoryOperand(
            indexRegister: offset,
            addend: 0x01F84C6C,
            scale: 1);

        var success = MetadataResolver.TryResolveArmV7PcRelativeAddress(
            memory, definitions, out var effectiveAddress);

        Assert.That(success, Is.True);
        Assert.That(effectiveAddress, Is.EqualTo(0x0404C4A4));
    }

    [Test]
    public void ResolvesArmV7PcRelativeIndexedAddressThroughConstantCopies()
    {
        var seed = new LocalVariable("gotOffsetSeed", new Register(0, "r0"));
        var copied = new LocalVariable("gotOffsetCopy", new Register(1, "r1"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [seed] = new Instruction(1, OpCode.Move, seed, new Immediate(0x020C7838)),
            [copied] = new Instruction(2, OpCode.Move, copied, seed)
        };
        var memory = new MemoryOperand(
            indexRegister: copied,
            addend: 0x01F84C6C,
            scale: 0);

        Assert.That(MetadataResolver.TryResolveArmV7PcRelativeAddress(
            memory, definitions, out var effectiveAddress), Is.True);
        Assert.That(effectiveAddress, Is.EqualTo(0x0404C4A4));
    }

    [Test]
    public void RejectsDynamicShiftedNegativeAndOverflowingPcRelativeAddresses()
    {
        var dynamic = new LocalVariable("dynamicOffset", new Register(0, "r0"));
        var constant = new LocalVariable("constantOffset", new Register(1, "r1"));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [constant] = new Instruction(1, OpCode.Move, constant, new Immediate(0x20))
        };

        Assert.That(MetadataResolver.TryResolveArmV7PcRelativeAddress(
            new MemoryOperand(indexRegister: dynamic, addend: 0x1000, scale: 1),
            definitions, out _), Is.False);
        Assert.That(MetadataResolver.TryResolveArmV7PcRelativeAddress(
            new MemoryOperand(indexRegister: constant, addend: 0x1000, scale: 2),
            definitions, out _), Is.False);

        var negative = new LocalVariable("negativeOffset", new Register(2, "r2"));
        definitions[negative] = new Instruction(2, OpCode.Move, negative, new Immediate(-4));
        Assert.That(MetadataResolver.TryResolveArmV7PcRelativeAddress(
            new MemoryOperand(indexRegister: negative, addend: 0x1000, scale: 1),
            definitions, out _), Is.False);

        var large = new LocalVariable("largeOffset", new Register(3, "r3"));
        definitions[large] = new Instruction(3, OpCode.Move, large,
            new Immediate((long)uint.MaxValue));
        Assert.That(MetadataResolver.TryResolveArmV7PcRelativeAddress(
            new MemoryOperand(indexRegister: large, addend: 0x1000, scale: 1),
            definitions, out _), Is.False);
    }

    [Test]
    public void ComparesIndependentSzArrayContextsByElementType()
    {
        var stringType = _appContext.SystemTypes.SystemStringType;
        var first = new SzArrayTypeAnalysisContext(stringType);
        var second = new SzArrayTypeAnalysisContext(stringType);
        var integers = new SzArrayTypeAnalysisContext(_appContext.SystemTypes.SystemInt32Type);

        Assert.That(first, Is.Not.SameAs(second));
        Assert.That(MetadataResolver.IsSameType(first, second), Is.True);
        Assert.That(MetadataResolver.IsSameType(first, integers), Is.False);
    }

    [Test]
    public void KeepsRankedArrayContextsIdentityBased()
    {
        var stringType = _appContext.SystemTypes.SystemStringType;
        var rankOneA = new ArrayTypeAnalysisContext(stringType, 1);
        var rankOneB = new ArrayTypeAnalysisContext(stringType, 1);
        var rankTwo = new ArrayTypeAnalysisContext(stringType, 2);
        var integerArray = new ArrayTypeAnalysisContext(_appContext.SystemTypes.SystemInt32Type, 1);

        Assert.That(MetadataResolver.IsSameType(rankOneA, rankOneB), Is.False);
        Assert.That(MetadataResolver.IsSameType(rankOneA, rankTwo), Is.False);
        Assert.That(MetadataResolver.IsSameType(rankOneA, integerArray), Is.False);
        Assert.That(MetadataResolver.IsSameType(
            rankOneA, new SzArrayTypeAnalysisContext(stringType)), Is.False);
    }

    [Test]
    public void KeepsPointerAndByRefWrapperContextsIdentityBased()
    {
        var stringType = _appContext.SystemTypes.SystemStringType;
        var pointerA = new PointerTypeAnalysisContext(stringType);
        var pointerB = new PointerTypeAnalysisContext(stringType);
        var pointerToInt = new PointerTypeAnalysisContext(_appContext.SystemTypes.SystemInt32Type);
        var byRefA = new ByRefTypeAnalysisContext(stringType);
        var byRefB = new ByRefTypeAnalysisContext(stringType);
        var byRefToInt = new ByRefTypeAnalysisContext(_appContext.SystemTypes.SystemInt32Type);

        Assert.That(MetadataResolver.IsSameType(pointerA, pointerB), Is.False);
        Assert.That(MetadataResolver.IsSameType(pointerA, pointerToInt), Is.False);
        Assert.That(MetadataResolver.IsSameType(byRefA, byRefB), Is.False);
        Assert.That(MetadataResolver.IsSameType(byRefA, byRefToInt), Is.False);
        Assert.That(MetadataResolver.IsSameType(pointerA, byRefA), Is.False);
    }

    [Test]
    public void ResolvesStaleArmV7IteratorPhiWhenAllUniqueInputsAgree()
    {
        var app = _appContext;
        var systemTypes = app.SystemTypes;
        var assembly = new AssemblyAnalysisContext(null, app);
        var iteratorType = new InjectedTypeAnalysisContext(
            assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            systemTypes.SystemObjectType,
            System.Reflection.TypeAttributes.Public | System.Reflection.TypeAttributes.Class);
        var receiver = new LocalVariable("this", new Register(0, "r0"), iteratorType)
        {
            IsThis = true
        };
        var seed = new LocalVariable("seed", new Register(6, "r6_v0"));
        var merged = new LocalVariable("merged", new Register(6, "r6_v1"));
        var loopBack = new LocalVariable("loopBack", new Register(6, "r6_v2"));

        var seedDefinition = new Instruction(1, OpCode.Add, seed, receiver, new Immediate(32))
        {
            OperandWidth = 32
        };
        var phiDefinition = new Instruction(-1, OpCode.Phi, merged, seed, loopBack);
        var loopDefinition = new Instruction(2, OpCode.Move, loopBack, merged);
        var definitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [seed] = [seedDefinition],
            [merged] = [phiDefinition],
            [loopBack] = [loopDefinition]
        };

        var resolved = MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
            merged, definitions, iteratorType, out var resolvedReceiver, out var offset);

        Assert.That(resolved, Is.True);
        Assert.That(resolvedReceiver, Is.SameAs(receiver));
        Assert.That(offset, Is.EqualTo(32));
    }

    [Test]
    public void RejectsStaleArmV7IteratorPhiWhenInputsDisagreeOrAreAmbiguous()
    {
        var app = _appContext;
        var systemTypes = app.SystemTypes;
        var assembly = new AssemblyAnalysisContext(null, app);
        var iteratorType = new InjectedTypeAnalysisContext(
            assembly, "GCommon", "<LoadPreloadResource>c__Iterator2",
            systemTypes.SystemObjectType,
            System.Reflection.TypeAttributes.Public | System.Reflection.TypeAttributes.Class);
        var receiver = new LocalVariable("this", new Register(0, "r0"), iteratorType)
        {
            IsThis = true
        };
        var firstSeed = new LocalVariable("firstSeed", new Register(6, "r6_v0"));
        var differentSeed = new LocalVariable("differentSeed", new Register(6, "r6_v1"));
        var merged = new LocalVariable("merged", new Register(6, "r6_v2"));
        var firstDefinition = new Instruction(1, OpCode.Add, firstSeed, receiver, new Immediate(32))
        {
            OperandWidth = 32
        };
        var differentDefinition = new Instruction(2, OpCode.Add, differentSeed, receiver, new Immediate(52))
        {
            OperandWidth = 32
        };
        var phiDefinition = new Instruction(-1, OpCode.Phi, merged, firstSeed, differentSeed);
        var conflictingDefinitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [firstSeed] = [firstDefinition],
            [differentSeed] = [differentDefinition],
            [merged] = [phiDefinition]
        };

        Assert.That(
            MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
                merged, conflictingDefinitions, iteratorType, out _, out _),
            Is.False);

        var ambiguousDefinitions = new Dictionary<LocalVariable, Instruction[]>
        {
            [firstSeed] = [firstDefinition, differentDefinition],
            [differentSeed] = [differentDefinition],
            [merged] = [phiDefinition]
        };
        Assert.That(
            MetadataResolver.TryResolveArmV7ThisAddressFromUniqueDefinitions(
                merged, ambiguousDefinitions, iteratorType, out _, out _),
            Is.False);
    }

}
