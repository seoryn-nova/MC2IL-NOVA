using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7FieldAddressPhiTests
{
    private ApplicationAnalysisContext _appContext = null!;
    private AssemblyAnalysisContext _assembly = null!;

    [OneTimeSetUp]
    public void OneTimeSetup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
        _assembly = new AssemblyAnalysisContext(null, _appContext);
    }

    private (InjectedTypeAnalysisContext Owner, InjectedMethodAnalysisContext Method,
        LocalVariable Receiver, Instruction Load, Block Merge) CreateMethod(
            bool includeSecondField = true, bool mismatchedFieldType = false,
            int secondOffset = 36)
    {
        var types = _appContext.SystemTypes;
        var owner = new InjectedTypeAnalysisContext(
            _assembly, "COW", "RoomCreateRuleDataManager", types.SystemObjectType,
            TypeAttributes.Public | TypeAttributes.Class);
        owner.InjectFieldContext("m_DropListConfigList", types.SystemStringType,
            FieldAttributes.Public, owner, offset: 32);
        if (includeSecondField)
            owner.InjectFieldContext("m_DropListConfigListCS",
                mismatchedFieldType ? types.SystemObjectType : types.SystemStringType,
                FieldAttributes.Public, owner, offset: secondOffset);

        var method = new InjectedMethodAnalysisContext(owner, "GetDropListConfigList",
            types.SystemStringType, MethodAttributes.Public, ReadOnlySpan<TypeAnalysisContext>.Empty);

        var receiver = new LocalVariable("this", new Register(0, "R0"), owner)
        {
            IsThis = true
        };
        var addressA = new LocalVariable("fieldAddressA", new Register(4, "R4", 1));
        var addressB = new LocalVariable("fieldAddressB", new Register(4, "R4", 2));
        var selectedAddress = new LocalVariable("selectedFieldAddress", new Register(4, "R4", 3));
        var result = new LocalVariable("selectedList", new Register(0, "R0", 4), types.SystemStringType);

        var addA = new Instruction(0, OpCode.Add, addressA, receiver, new Immediate(32))
        {
            OperandWidth = 32
        };
        var addB = new Instruction(1, OpCode.Add, addressB, receiver, new Immediate(secondOffset))
        {
            OperandWidth = 32
        };
        var phi = new Instruction(2, OpCode.Phi, selectedAddress, addressA, addressB);
        var load = new Instruction(3, OpCode.Move, result,
            new MemoryOperand(selectedAddress, null, 0, 0))
        {
            MemoryAccessSize = _appContext.Binary.PointerSizeBytes,
            OperandWidth = 32
        };

        var graph = new ISILControlFlowGraph(new List<Instruction>());
        var left = new Block { ID = graph.Blocks.Count };
        var right = new Block { ID = graph.Blocks.Count + 1 };
        var merge = new Block { ID = graph.Blocks.Count + 2 };

        graph.Blocks.Add(left);
        graph.Blocks.Add(right);
        graph.Blocks.Add(merge);
        graph.EntryBlock.Successors.Add(left);
        graph.EntryBlock.Successors.Add(right);
        left.Predecessors.Add(graph.EntryBlock);
        right.Predecessors.Add(graph.EntryBlock);
        left.Successors.Add(merge);
        right.Successors.Add(merge);
        merge.Predecessors.Add(left);
        merge.Predecessors.Add(right);
        merge.Successors.Add(graph.ExitBlock);
        graph.ExitBlock.Predecessors.Add(merge);

        left.Instructions.Add(addA);
        right.Instructions.Add(addB);
        merge.Instructions.Add(phi);
        merge.Instructions.Add(load);

        method.ControlFlowGraph = graph;
        method.Locals.AddRange([receiver, addressA, addressB, selectedAddress, result]);
        return (owner, method, receiver, load, merge);
    }

    [Test]
    public void ResolvesPhiOfThisPlusTwoVerifiedDropListFieldOffsetsToFieldValuePhi()
    {
        var (_, method, receiver, load, merge) = CreateMethod();

        var changed = MetadataResolver.ResolveArmV7PhiFieldAddressLoads(
            method, method.ControlFlowGraph!.Instructions);

        Assert.That(changed, Is.True);
        Assert.That(load.Operands[1], Is.TypeOf<LocalVariable>());
        Assert.That(load.Operands[1], Is.SameAs(method.Locals.Last()));
        Assert.That(load.MemoryAccessSize, Is.Null);
        Assert.That(load.OperandWidth, Is.Null);

        var valuePhi = merge.Instructions.Single(i =>
            i.OpCode == OpCode.Phi && i.Destination is LocalVariable destination
            && !ReferenceEquals(destination, method.Locals.First(l => l.IsThis)));

        Assert.That(valuePhi.Operands.Count, Is.EqualTo(3));
        Assert.That(valuePhi.Operands[1], Is.TypeOf<FieldReference>());
        Assert.That(valuePhi.Operands[2], Is.TypeOf<FieldReference>());

        var first = (FieldReference)valuePhi.Operands[1];
        var second = (FieldReference)valuePhi.Operands[2];
        Assert.That(first.Field.Name, Is.EqualTo("m_DropListConfigList"));
        Assert.That(second.Field.Name, Is.EqualTo("m_DropListConfigListCS"));
        Assert.That(first.Local, Is.SameAs(receiver));
        Assert.That(second.Local, Is.SameAs(receiver));
        Assert.That(first.Field.FieldType.FullName, Is.EqualTo("System.String"));
        Assert.That(second.Field.FieldType.FullName, Is.EqualTo("System.String"));
    }

    [TestCase(false, false, 36)]
    [TestCase(true, true, 36)]
    [TestCase(true, false, 40)]
    public void KeepsUnverifiedOrIncompatibleFieldAddressPhisAsRawMemory(
        bool includeSecondField, bool mismatchedFieldType, int secondOffset)
    {
        var (_, method, _, load, _) = CreateMethod(
            includeSecondField, mismatchedFieldType, secondOffset);

        var changed = MetadataResolver.ResolveArmV7PhiFieldAddressLoads(
            method, method.ControlFlowGraph!.Instructions);

        Assert.That(changed, Is.False);
        Assert.That(load.Operands[1], Is.TypeOf<MemoryOperand>());
        Assert.That(load.MemoryAccessSize, Is.EqualTo(_appContext.Binary.PointerSizeBytes));
        Assert.That(load.OperandWidth, Is.EqualTo(32));
    }
}
