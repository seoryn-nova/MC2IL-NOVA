using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class VirtualDispatchLoadRecoveryTests
{
    private static LocalVariable Local(string name)
        => new(name, new Register(null, name));

    private static Immediate Imm(long value) => new(value);

    private static (ISILControlFlowGraph Graph, Instruction ClassRead, Instruction Call,
        LocalVariable Receiver, Dictionary<LocalVariable, Instruction> Definitions) BuildSplitBlock(
            bool nonNullEdge, bool classReadAfterGuard)
    {
        var receiver = Local("receiver");
        var classPointer = Local("classPointer");
        var guardCondition = Local("guardCondition");
        var dispatchFlag = Local("dispatchFlag");
        var dispatchCondition = Local("dispatchCondition");
        var targetPointer = Local("targetPointer");
        var methodInfo = Local("methodInfo");

        var guardLabel = new Instruction(2, OpCode.Nop);
        var classLabel = new Instruction(5, OpCode.Nop);
        var callLabel = new Instruction(10, OpCode.Nop);
        var classRead = new Instruction(0, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0));
        var comparison = new Instruction(3,
            nonNullEdge ? OpCode.CheckNotEqual : OpCode.CheckEqual,
            guardCondition, receiver, Imm(0));
        var call = new Instruction(13, OpCode.CallVoid, Imm(0x12345678), receiver, Imm(1));

        var instructions = new List<Instruction>();
        if (!classReadAfterGuard)
        {
            instructions.Add(classRead);
            instructions.Add(new Instruction(1, OpCode.Jump, guardLabel));
        }

        instructions.Add(guardLabel);
        instructions.Add(comparison);
        instructions.Add(new Instruction(4, OpCode.ConditionalJump, classLabel, guardCondition));
        instructions.Add(new Instruction(5, OpCode.Return));
        instructions.Add(classLabel);

        if (classReadAfterGuard)
            instructions.Add(classRead);

        instructions.Add(new Instruction(6, OpCode.Move, dispatchFlag, Imm(1)));
        var dispatchCompare = new Instruction(7, OpCode.CheckEqual, dispatchCondition, dispatchFlag, Imm(0));
        instructions.Add(dispatchCompare);
        instructions.Add(new Instruction(8, OpCode.ConditionalJump, callLabel, dispatchCondition));
        instructions.Add(new Instruction(9, OpCode.Jump, callLabel));
        instructions.Add(callLabel);
        var targetLoad = new Instruction(11, OpCode.Move, targetPointer,
            new MemoryOperand(classPointer, null, 0x1A0)) { MemoryAccessSize = 4 };
        var methodInfoLoad = new Instruction(12, OpCode.Move, methodInfo,
            new MemoryOperand(classPointer, null, 0x1A4)) { MemoryAccessSize = 4 };
        instructions.Add(targetLoad);
        instructions.Add(methodInfoLoad);
        instructions.Add(call);
        instructions.Add(new Instruction(14, OpCode.Return));

        var graph = new ISILControlFlowGraph(instructions);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [classPointer] = classRead,
            [guardCondition] = comparison,
            [dispatchFlag] = instructions[ instructions.IndexOf(dispatchCompare) - 1 ],
            [dispatchCondition] = dispatchCompare,
            [targetPointer] = targetLoad,
            [methodInfo] = methodInfoLoad,
        };
        return (graph, classRead, call, receiver, definitions);
    }

    [Test]
    public void FollowsNotWhenProvingNonNullBranchFromEqualNullComparison()
    {
        var receiver = Local("receiver");
        var comparisonResult = Local("comparison");
        var invertedResult = Local("inverted");
        var comparison = new Instruction(1, OpCode.CheckEqual, comparisonResult, receiver, Imm(0));
        var not = new Instruction(2, OpCode.Not, invertedResult, comparisonResult);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [comparisonResult] = comparison,
            [invertedResult] = not,
        };

        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            not, receiver, predicateTrueEdge: true, definitions), Is.True);
        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            not, receiver, predicateTrueEdge: false, definitions), Is.False);
    }

    [Test]
    public void FollowsNotAndMoveWithoutInvertingTheCopiedEdgeTwice()
    {
        var receiver = Local("receiver");
        var comparisonResult = Local("comparison");
        var invertedResult = Local("inverted");
        var copiedResult = Local("copied");
        var comparison = new Instruction(1, OpCode.CheckNotEqual, comparisonResult, receiver, Imm(0));
        var not = new Instruction(2, OpCode.Not, invertedResult, comparisonResult);
        var move = new Instruction(3, OpCode.Move, copiedResult, invertedResult);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [comparisonResult] = comparison,
            [invertedResult] = not,
            [copiedResult] = move,
        };

        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            move, receiver, predicateTrueEdge: false, definitions), Is.True);
        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            move, receiver, predicateTrueEdge: true, definitions), Is.False);
    }

    private static (ISILControlFlowGraph Graph, Instruction ClassRead, Instruction Call,
        LocalVariable Receiver, Dictionary<LocalVariable, Instruction> Definitions)
        BuildTwoGuardedIncomingPaths(bool guardSecondPath)
    {
        var receiver = Local("receiver");
        var entryCondition = Local("entryCondition");
        var firstCondition = Local("firstCondition");
        var secondCondition = Local("secondCondition");
        var classPointer = Local("classPointer");
        var methodPointer = Local("methodPointer");
        var call = new Instruction(15, OpCode.CallVoid, Imm(0x12345678), receiver);
        var dispatchLabel = new Instruction(12, OpCode.Nop);
        var firstGood = new Instruction(5, OpCode.Nop);
        var secondStart = new Instruction(7, OpCode.Nop);
        var secondGood = new Instruction(10, OpCode.Nop);
        var firstCompare = new Instruction(1, OpCode.CheckNotEqual, firstCondition, receiver, Imm(0));
        var secondCompare = new Instruction(8, OpCode.CheckNotEqual, secondCondition, receiver, Imm(0));
        var classRead = new Instruction(13, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0)) { MemoryAccessSize = 4 };
        var methodPointerRead = new Instruction(14, OpCode.Move, methodPointer,
            new MemoryOperand(classPointer, null, 0x1C8)) { MemoryAccessSize = 4 };

        var instructions = new List<Instruction>
        {
            new(0, OpCode.Move, entryCondition, Imm(0)),
            new(2, OpCode.ConditionalJump, secondStart, entryCondition),
            firstCompare,
            new(3, OpCode.ConditionalJump, firstGood, firstCondition),
            new(4, OpCode.Return),
            firstGood,
            new(6, OpCode.Jump, dispatchLabel),
            secondStart
        };

        if (guardSecondPath)
        {
            instructions.Add(secondCompare);
            instructions.Add(new Instruction(9, OpCode.ConditionalJump, secondGood, secondCondition));
            instructions.Add(new Instruction(9, OpCode.Return));
            instructions.Add(secondGood);
        }
        instructions.Add(new Instruction(11, OpCode.Jump, dispatchLabel));
        instructions.Add(dispatchLabel);
        instructions.Add(classRead);
        instructions.Add(methodPointerRead);
        instructions.Add(call);
        instructions.Add(new Instruction(16, OpCode.Return));

        var graph = new ISILControlFlowGraph(instructions);
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [entryCondition] = instructions[0],
            [firstCondition] = firstCompare,
            [classPointer] = classRead,
            [methodPointer] = methodPointerRead
        };
        if (guardSecondPath)
            definitions[secondCondition] = secondCompare;
        return (graph, classRead, call, receiver, definitions);
    }

    [Test]
    public void AcceptsMergeWhenEveryIncomingPathHasItsOwnNonNullGuard()
    {
        var (graph, classRead, call, receiver, definitions) = BuildTwoGuardedIncomingPaths(
            guardSecondPath: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7NonNullGuardCoverage(
            graph, classRead, call, receiver, definitions), Is.True);
    }

    [Test]
    public void RejectsMergeWhenOneIncomingPathBypassesTheNonNullGuard()
    {
        var (graph, classRead, call, receiver, definitions) = BuildTwoGuardedIncomingPaths(
            guardSecondPath: false);

        Assert.That(MetadataResolver.IsVerifiedArmV7NonNullGuardCoverage(
            graph, classRead, call, receiver, definitions), Is.False);
    }

    [Test]
    public void AllowsOnlyNonStaticFieldStoresToTheSameManagedReceiver()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var ownerType = context.SystemTypes.SystemObjectType;
        var boolType = context.SystemTypes.SystemBooleanType;
        var receiver = new LocalVariable("receiver", new Register(null, "r0"), ownerType);
        var alias = Local("receiverAlias");
        var other = new LocalVariable("other", new Register(null, "r1"), ownerType);
        var field = new FieldAnalysisContext(null, ownerType)
        {
            OverrideAttributes = FieldAttributes.Public,
            OverrideFieldType = boolType
        };
        var store = new Instruction(1, OpCode.Move,
            new FieldReference(field, alias, 0x1C), Imm(1));
        var headerStore = new Instruction(2, OpCode.Move,
            new FieldReference(field, receiver, 0), Imm(1));
        var foreignStore = new Instruction(3, OpCode.Move,
            new FieldReference(field, other, 0x1C), Imm(1));
        var staticField = new FieldAnalysisContext(null, ownerType)
        {
            OverrideAttributes = FieldAttributes.Public | FieldAttributes.Static,
            OverrideFieldType = boolType
        };
        var staticStore = new Instruction(4, OpCode.Move,
            new FieldReference(staticField, receiver, 0x1C), Imm(1));
        var memoryStore = new Instruction(5, OpCode.Move,
            new MemoryOperand(alias, null, 0x1C), Imm(1)) { MemoryAccessSize = 1 };
        var memoryHeaderStore = new Instruction(6, OpCode.Move,
            new MemoryOperand(receiver, null, 0), Imm(1)) { MemoryAccessSize = 1 };
        var memoryForeignStore = new Instruction(7, OpCode.Move,
            new MemoryOperand(other, null, 0x1C), Imm(1)) { MemoryAccessSize = 1 };
        var indexedStore = new Instruction(8, OpCode.Move,
            new MemoryOperand(receiver, Local("index"), 0x1C, 4), Imm(1)) { MemoryAccessSize = 4 };
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [alias] = new Instruction(0, OpCode.Move, alias, receiver)
        };

        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            store, receiver, 4, definitions), Is.True);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            headerStore, receiver, 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            foreignStore, receiver, 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            staticStore, receiver, 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            memoryStore, receiver, 4, definitions), Is.True);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            memoryHeaderStore, receiver, 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            memoryForeignStore, receiver, 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SameReceiverFieldStore(
            indexedStore, receiver, 4, definitions), Is.False);
    }

    [Test]
    public void RecognizesNullGuardOnCopiedAndUniformPhiReceiverAliases()
    {
        var receiver = Local("receiver");
        var copied = Local("copied");
        var uniformPhi = Local("uniformPhi");
        var foreign = Local("foreign");
        var mixedPhi = Local("mixedPhi");
        var condition = Local("condition");
        var negativeCondition = Local("negativeCondition");
        var copy = new Instruction(1, OpCode.Move, copied, receiver);
        var phi = new Instruction(2, OpCode.Phi, uniformPhi, receiver, copied);
        var mixed = new Instruction(3, OpCode.Phi, mixedPhi, receiver, foreign);
        var comparison = new Instruction(4, OpCode.CheckNotEqual, condition, uniformPhi, Imm(0));
        var negativeComparison = new Instruction(5, OpCode.CheckNotEqual, negativeCondition, mixedPhi, Imm(0));
        var definitions = new Dictionary<LocalVariable, Instruction>
        {
            [copied] = copy,
            [uniformPhi] = phi,
            [mixedPhi] = mixed,
            [condition] = comparison,
            [negativeCondition] = negativeComparison
        };

        Assert.That(MetadataResolver.IsSameManagedReference(copied, receiver, definitions), Is.True);
        Assert.That(MetadataResolver.IsSameManagedReference(uniformPhi, receiver, definitions), Is.True);
        Assert.That(MetadataResolver.IsSameManagedReference(mixedPhi, receiver, definitions), Is.False);
        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            comparison, receiver, predicateTrueEdge: true, definitions), Is.True);
        Assert.That(MetadataResolver.IsNonNullGuardEdge(
            negativeComparison, receiver, predicateTrueEdge: true, definitions), Is.False);
    }

    [Test]
    public void AllowsPreservedFieldReadOnThisBeforeUncheckedVirtualDispatch()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var field = new FieldAnalysisContext(null, context.SystemTypes.SystemObjectType)
        {
            OverrideAttributes = System.Reflection.FieldAttributes.Public,
            OverrideFieldType = context.SystemTypes.SystemInt32Type
        };
        var thisLocal = Local("this");
        thisLocal.IsThis = true;
        var alias = Local("thisAlias");
        var value = Local("fieldValue");
        var copy = new Instruction(0, OpCode.Move, alias, thisLocal);
        var read = new Instruction(1, OpCode.Move, value, new FieldReference(field, alias, 0x18));
        var definitions = new Dictionary<LocalVariable, Instruction> { [alias] = copy };

        Assert.That(MetadataResolver.IsArmV7SafeDispatchFieldLoad(
            read, Local("currentGame"), dispatchReceiverNonNull: false,
            pointerSize: 4, definitions), Is.True);
    }

    [Test]
    public void RejectsFieldReadOnUnrelatedPotentiallyNullObjectBeforeDispatch()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var field = new FieldAnalysisContext(null, context.SystemTypes.SystemObjectType)
        {
            OverrideAttributes = System.Reflection.FieldAttributes.Public,
            OverrideFieldType = context.SystemTypes.SystemInt32Type
        };
        var unrelated = Local("unrelated");
        var dispatchReceiver = Local("currentGame");
        var value = Local("fieldValue");
        var read = new Instruction(1, OpCode.Move, value, new FieldReference(field, unrelated, 0x18));
        var definitions = new Dictionary<LocalVariable, Instruction>();

        Assert.That(MetadataResolver.IsArmV7SafeDispatchFieldLoad(
            read, dispatchReceiver, dispatchReceiverNonNull: false,
            pointerSize: 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SafeDispatchFieldLoad(
            read, dispatchReceiver, dispatchReceiverNonNull: true,
            pointerSize: 4, definitions), Is.False);
    }

    [Test]
    public void AllowsFieldReadOnDispatchReceiverOnlyWhenReceiverWasAlreadyChecked()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var field = new FieldAnalysisContext(null, context.SystemTypes.SystemObjectType)
        {
            OverrideAttributes = System.Reflection.FieldAttributes.Public,
            OverrideFieldType = context.SystemTypes.SystemInt32Type
        };
        var receiver = Local("receiver");
        var value = Local("fieldValue");
        var read = new Instruction(1, OpCode.Move, value, new FieldReference(field, receiver, 0x18));
        var definitions = new Dictionary<LocalVariable, Instruction>();

        Assert.That(MetadataResolver.IsArmV7SafeDispatchFieldLoad(
            read, receiver, dispatchReceiverNonNull: false,
            pointerSize: 4, definitions), Is.False);
        Assert.That(MetadataResolver.IsArmV7SafeDispatchFieldLoad(
            read, receiver, dispatchReceiverNonNull: true,
            pointerSize: 4, definitions), Is.True);
    }

    [Test]
    public void RewritesIsInstanceWhenSourceAndTargetAreTheSameReferenceType()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var stringType = context.SystemTypes.SystemStringType;
        var source = new LocalVariable("source", new Register(null, "r0"), stringType);
        var destination = Local("castResult");
        var cast = new Instruction(1, OpCode.IsInstance, destination, source, stringType);

        Assert.That(MetadataResolver.TryRewriteIdentityIsInstance(cast), Is.True);
        Assert.That(cast.OpCode, Is.EqualTo(OpCode.Move));
        Assert.That(cast.Operands[0], Is.SameAs(destination));
        Assert.That(cast.Operands[1], Is.SameAs(source));
    }

    [Test]
    public void DoesNotRewriteIsInstanceForDifferentOrValueTypes()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var source = new LocalVariable("source", new Register(null, "r0"),
            context.SystemTypes.SystemObjectType);
        var destination = Local("castResult");
        var differentType = new Instruction(1, OpCode.IsInstance, destination, source,
            context.SystemTypes.SystemStringType);
        var valueSource = new LocalVariable("value", new Register(null, "r1"),
            context.SystemTypes.SystemInt32Type);
        var valueCast = new Instruction(2, OpCode.IsInstance, Local("valueCast"),
            valueSource, context.SystemTypes.SystemInt32Type);

        Assert.That(MetadataResolver.TryRewriteIdentityIsInstance(differentType), Is.False);
        Assert.That(MetadataResolver.TryRewriteIdentityIsInstance(valueCast), Is.False);
        Assert.That(differentType.OpCode, Is.EqualTo(OpCode.IsInstance));
        Assert.That(valueCast.OpCode, Is.EqualTo(OpCode.IsInstance));
    }

    private static (ISILControlFlowGraph Graph, Instruction LaterBranch, Block InvalidCastBlock)
        BuildDominatedRepeatedNullCheck(bool hasNonNullGuard)
    {
        var receiver = Local("createdView");
        var firstCondition = Local("createdViewNotNull");
        var castResult = Local("castResult");
        var laterCondition = Local("castResultIsNull");
        var nonNullBlock = new Instruction(3, OpCode.Nop);
        var invalidCastLabel = new Instruction(8, OpCode.Nop);
        var firstComparison = new Instruction(1, OpCode.CheckNotEqual,
            firstCondition, receiver, Imm(0));
        var laterBranch = new Instruction(6, OpCode.ConditionalJump,
            invalidCastLabel, laterCondition);
        var laterComparison = new Instruction(5, OpCode.CheckEqual,
            laterCondition, castResult, Imm(0));

        var instructions = new List<Instruction>();
        if (hasNonNullGuard)
        {
            instructions.Add(firstComparison);
            instructions.Add(new Instruction(2, OpCode.ConditionalJump, nonNullBlock, firstCondition));
            instructions.Add(new Instruction(2, OpCode.Throw));
        }
        else
        {
            instructions.Add(new Instruction(2, OpCode.Jump, nonNullBlock));
        }

        instructions.Add(nonNullBlock);
        instructions.Add(new Instruction(4, OpCode.Move, castResult, receiver));
        instructions.Add(laterComparison);
        instructions.Add(laterBranch);
        instructions.Add(new Instruction(7, OpCode.Return, castResult));
        instructions.Add(invalidCastLabel);
        var classPointer = Local("runtimeClass");
        instructions.Add(new Instruction(9, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0)) { MemoryAccessSize = 4 });
        instructions.Add(new Instruction(10, OpCode.Throw));

        var graph = new ISILControlFlowGraph(instructions);
        var invalidBlock = graph.Blocks.First(block => block.Instructions.Contains(invalidCastLabel));
        return (graph, laterBranch, invalidBlock);
    }

    [Test]
    public void RemovesNullFailureBranchAfterDominatingNonNullGuardAndIdentityCopy()
    {
        var (graph, laterBranch, invalidBlock) = BuildDominatedRepeatedNullCheck(
            hasNonNullGuard: true);

        Assert.That(MetadataResolver.SimplifyDominatedNullCheckBranches(graph), Is.EqualTo(1));
        Assert.That(laterBranch.OpCode, Is.EqualTo(OpCode.Jump));
        Assert.That(graph.Blocks, Does.Not.Contain(invalidBlock));
    }

    [Test]
    public void KeepsNullFailureBranchWhenNoNonNullGuardDominates()
    {
        var (graph, laterBranch, invalidBlock) = BuildDominatedRepeatedNullCheck(
            hasNonNullGuard: false);

        Assert.That(MetadataResolver.SimplifyDominatedNullCheckBranches(graph), Is.EqualTo(0));
        Assert.That(laterBranch.OpCode, Is.EqualTo(OpCode.ConditionalJump));
        Assert.That(graph.Blocks, Does.Contain(invalidBlock));
    }

    [Test]
    public void RecognizesOnlyPointerSizedReadsFromVirtualInvokeDataPairs()
    {
        var klass = Local("klass");
        var otherClass = Local("otherClass");
        var methodPointer = new Instruction(1, OpCode.Move, Local("methodPointer"),
            new MemoryOperand(klass, null, 0x1C8)) { MemoryAccessSize = 4 };
        var methodInfo = new Instruction(2, OpCode.Move, Local("methodInfo"),
            new MemoryOperand(klass, null, 0x1CC)) { MemoryAccessSize = 4 };
        var ordinaryField = new Instruction(3, OpCode.Move, Local("field"),
            new MemoryOperand(klass, null, 0x1CA)) { MemoryAccessSize = 4 };
        var wrongBase = new Instruction(4, OpCode.Move, Local("wrongBase"),
            new MemoryOperand(otherClass, null, 0x1C8)) { MemoryAccessSize = 4 };
        var byteRead = new Instruction(5, OpCode.Move, Local("byteRead"),
            new MemoryOperand(klass, null, 0x1C8)) { MemoryAccessSize = 1 };

        Assert.That(MetadataResolver.IsArmV7VTableEntryLoad(methodPointer, klass, 4, 0xC0), Is.True);
        Assert.That(MetadataResolver.IsArmV7VTableEntryLoad(methodInfo, klass, 4, 0xC0), Is.True);
        Assert.That(MetadataResolver.IsArmV7VTableEntryLoad(ordinaryField, klass, 4, 0xC0), Is.False);
        Assert.That(MetadataResolver.IsArmV7VTableEntryLoad(wrongBase, klass, 4, 0xC0), Is.False);
        Assert.That(MetadataResolver.IsArmV7VTableEntryLoad(byteRead, klass, 4, 0xC0), Is.False);
    }

    [Test]
    public void TreatsVTableLoadAsDeadWhenItOnlyFeedsUnusedMoveCopies()
    {
        var klass = Local("klass");
        var methodPointer = Local("methodPointer");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_4"));
        var finalCopy = Local("finalCopy");
        var source = new Instruction(10, OpCode.Move, methodPointer, new MemoryOperand(klass, null, 0x1A0));
        var copy1 = new Instruction(11, OpCode.Move, stackCopy, methodPointer);
        var copy2 = new Instruction(12, OpCode.Move, finalCopy, stackCopy);
        var ret = new Instruction(13, OpCode.Return);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy1, copy2, ret], source, methodPointer), Is.True);
    }

    [Test]
    public void TreatsVTableLoadAsDeadWhenCopiesFlowOnlyThroughUnusedPhi()
    {
        var klass = Local("klass");
        var methodPointer = Local("methodPointer");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_4"));
        var other = Local("other");
        var merged = Local("merged");
        var source = new Instruction(10, OpCode.Move, methodPointer,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var copy = new Instruction(11, OpCode.Move, stackCopy, methodPointer);
        var phi = new Instruction(12, OpCode.Phi, merged, stackCopy, other);
        var ret = new Instruction(13, OpCode.Return);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy, phi, ret], source, methodPointer), Is.True);
    }

    [Test]
    public void TreatsVerifiedClassInitHelperTrailingStackWordAsUnused()
    {
        var klass = Local("klass");
        var methodInfo = Local("methodInfo");
        var stackCopy = new LocalVariable("methodInfoStack", new Register(null, "stack_44"));
        var merged = Local("methodInfoPhi");
        var other = Local("other");
        var result = Local("classInitResult");
        var classArgument = Local("classArgument");
        var source = new Instruction(10, OpCode.Move, methodInfo,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var spill = new Instruction(11, OpCode.Move, stackCopy, methodInfo);
        var phi = new Instruction(12, OpCode.Phi, merged, stackCopy, other);
        var call = new Instruction(13, OpCode.Call, Imm(0x00775150), result,
            classArgument, Local("staleR1"), Local("staleR2"), merged);

        Assert.That(MetadataResolver.IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(
            call, merged), Is.True);
        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, spill, phi, call], source, methodInfo,
            allowVerifiedArmV7ClassInitHelperTrailingArguments: true), Is.True);
    }

    [Test]
    public void KeepsClassInitHelperFirstArgumentAndAliasedFirstArgumentLive()
    {
        var klass = Local("klass");
        var classInfo = Local("classInfo");
        var methodInfo = Local("methodInfo");
        var result = Local("result");
        var source = new Instruction(10, OpCode.Move, methodInfo,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var firstArgumentCall = new Instruction(11, OpCode.Call, Imm(0x00775150),
            result, methodInfo);
        var aliasedCall = new Instruction(12, OpCode.Call, Imm(0x00775150),
            Local("result2"), methodInfo, methodInfo);

        Assert.That(MetadataResolver.IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(
            firstArgumentCall, methodInfo), Is.False);
        Assert.That(MetadataResolver.IsUnusedVerifiedArmV7ClassInitHelperTrailingArgument(
            aliasedCall, methodInfo), Is.False);
        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, firstArgumentCall], source, methodInfo,
            allowVerifiedArmV7ClassInitHelperTrailingArguments: true), Is.False);
    }

    [Test]
    public void KeepsTrailingClassInitHelperWordWhenFingerprintWasNotVerified()
    {
        var klass = Local("klass");
        var methodInfo = Local("methodInfo");
        var call = new Instruction(11, OpCode.Call, Imm(0x00775150),
            Local("result"), Local("classArgument"), methodInfo);
        var source = new Instruction(10, OpCode.Move, methodInfo,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, call], source, methodInfo,
            allowVerifiedArmV7ClassInitHelperTrailingArguments: false), Is.False);
    }

    [Test]
    public void TreatsVTableLoadAsDeadWhenMovePhiCycleHasNoObservableConsumer()
    {
        var klass = Local("klass");
        var methodInfo = Local("methodInfo");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_44"));
        var mergedA = Local("mergedA");
        var mergedB = Local("mergedB");
        var otherA = Local("otherA");
        var otherB = Local("otherB");
        var source = new Instruction(10, OpCode.Move, methodInfo,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var copy = new Instruction(11, OpCode.Move, stackCopy, methodInfo);
        var phiA = new Instruction(12, OpCode.Phi, mergedA, stackCopy, mergedB, otherA);
        var phiB = new Instruction(13, OpCode.Phi, mergedB, mergedA, otherB);
        var ret = new Instruction(14, OpCode.Return);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy, phiA, phiB, ret], source, methodInfo), Is.True);
    }

    [Test]
    public void KeepsVTableLoadWhenMovePhiCycleReachesAnObservableCall()
    {
        var klass = Local("klass");
        var methodInfo = Local("methodInfo");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_44"));
        var mergedA = Local("mergedA");
        var mergedB = Local("mergedB");
        var otherA = Local("otherA");
        var otherB = Local("otherB");
        var source = new Instruction(10, OpCode.Move, methodInfo,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var copy = new Instruction(11, OpCode.Move, stackCopy, methodInfo);
        var phiA = new Instruction(12, OpCode.Phi, mergedA, stackCopy, mergedB, otherA);
        var phiB = new Instruction(13, OpCode.Phi, mergedB, mergedA, otherB);
        var call = new Instruction(14, OpCode.CallVoid, Imm(0x1000), mergedB);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy, phiA, phiB, call], source, methodInfo), Is.False);
    }

    [Test]
    public void KeepsVTableLoadWhenPhiValueReachesAnObservableCall()
    {
        var klass = Local("klass");
        var methodPointer = Local("methodPointer");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_4"));
        var other = Local("other");
        var merged = Local("merged");
        var source = new Instruction(10, OpCode.Move, methodPointer,
            new MemoryOperand(klass, null, 0x1A4)) { MemoryAccessSize = 4 };
        var copy = new Instruction(11, OpCode.Move, stackCopy, methodPointer);
        var phi = new Instruction(12, OpCode.Phi, merged, stackCopy, other);
        var call = new Instruction(13, OpCode.CallVoid, Imm(0x1000), merged);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy, phi, call], source, methodPointer), Is.False);
    }

    [Test]
    public void KeepsVTableLoadWhenMoveCopyReachesAnObservableCall()
    {
        var klass = Local("klass");
        var methodPointer = Local("methodPointer");
        var stackCopy = new LocalVariable("stackCopy", new Register(null, "stack_4"));
        var source = new Instruction(10, OpCode.Move, methodPointer, new MemoryOperand(klass, null, 0x1A0));
        var copy = new Instruction(11, OpCode.Move, stackCopy, methodPointer);
        var call = new Instruction(12, OpCode.CallVoid, Imm(0x1000), stackCopy);

        Assert.That(MetadataResolver.HasOnlyRemovableMoveConsumers(
            [source, copy, call], source, methodPointer), Is.False);
    }

    [Test]
    public void RecognizesOnlyPointerSizedManagedObjectHeaderReads()
    {
        var context = TestGameLoader.LoadSimple2022Game();
        var receiver = new LocalVariable(
            "typeObject", new Register(null, "r6"), context.SystemTypes.SystemObjectType);
        var classPointer = new LocalVariable("classPointer", new Register(null, "r0"));
        var header = new Instruction(1, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0)) { MemoryAccessSize = 4 };
        var field = new Instruction(2, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 4)) { MemoryAccessSize = 4 };
        var byteRead = new Instruction(3, OpCode.Move, classPointer,
            new MemoryOperand(receiver, null, 0)) { MemoryAccessSize = 1 };

        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(header, pointerSize: 4), Is.True);
        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(field, pointerSize: 4), Is.False);
        Assert.That(MetadataResolver.IsArmV7ManagedObjectHeaderRead(byteRead, pointerSize: 4), Is.False);
    }

    [Test]
    public void AcceptsGuardedClassReadThatDominatesCallAcrossSplitBlocks()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadAfterGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.True);
    }

    [Test]
    public void RejectsWhenClassReadIsOnNullEdge()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: false, classReadAfterGuard: true);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }

    [Test]
    public void RejectsWhenClassReadOccursBeforeTheNullGuard()
    {
        var (graph, classRead, call, receiver, definitions) = BuildSplitBlock(
            nonNullEdge: true, classReadAfterGuard: false);

        Assert.That(MetadataResolver.IsVerifiedArmV7SplitBlockDispatchRead(
            graph, classRead, call, receiver, definitions), Is.False);
    }
}
