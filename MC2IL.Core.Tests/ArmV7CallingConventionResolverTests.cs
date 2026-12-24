using System;
using System.Linq;
using System.Reflection;
using AsmResolver.DotNet;
using MC2IL.Core;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class ArmV7CallingConventionResolverTests
{
    private ApplicationAnalysisContext _appContext = null!;
    private ArmV7CallingConventionResolver _resolver = null!;

    [SetUp]
    public void Setup()
    {
        MC2ILApi.ResetInternalState();
        _appContext = TestGameLoader.LoadSimple2019Game();
        _resolver = new ArmV7CallingConventionResolver();
    }

    private InjectedMethodAnalysisContext CreateTarget(params TypeAnalysisContext[] parameters)
        => new(
            _appContext.SystemTypes.SystemObjectType,
            "Target",
            _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            parameters);

    private InjectedMethodAnalysisContext CreateCaller()
        => new(
            _appContext.SystemTypes.SystemObjectType,
            "Caller",
            _appContext.SystemTypes.SystemVoidType,
            MethodAttributes.Public | MethodAttributes.Static,
            []);

    private static Register Reg(string name) => new(null, name);

    private static LocalVariable StackValue(string name, int index)
        => new(name, Reg($"stack_{index:X}"));

    [Test]
    public void CapturesEveryStackWordUsedByAmbiguousCandidates()
    {
        var types = _appContext.SystemTypes;
        var target = CreateTarget(
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type);

        var slots = ArmV7CallingConventionResolver.GetRawStackArgumentCaptureSlots([target])
            .OfType<StackOffset>()
            .Select(slot => slot.Offset)
            .ToArray();

        // Five uint parameters overflow by one word; the following MethodInfo*
        // slot is captured too, so the resolver can later discard it explicitly.
        Assert.That(slots, Is.EqualTo(new[] { 0, 4 }));
    }

    [Test]
    public void RemapsAmbiguousCallFromPreservedStackArgumentLocals()
    {
        var types = _appContext.SystemTypes;
        var target = CreateTarget(
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type);
        var caller = CreateCaller();

        var stackArgument = StackValue("stackArgument", 0);
        var stackMethodInfo = StackValue("stackMethodInfo", 4);
        var call = new Instruction(
            0,
            OpCode.CallVoid,
            new System.Collections.Generic.List<IOperand>
            {
                target,
                Reg("r0"), Reg("r1"), Reg("r2"), Reg("r3"),
                stackArgument, stackMethodInfo
            });

        _resolver.RemapRawArguments(call, target, caller);

        Assert.That(call.Operands.Count, Is.EqualTo(6)); // target + five managed parameters
        Assert.That(call.Operands[^1], Is.SameAs(stackArgument));
        Assert.That(call.Operands.Contains(stackMethodInfo), Is.False,
            "the runtime-only MethodInfo* slot must not be passed to the managed signature");
    }

    [Test]
    public void RemapsAlignedWideStackArgumentsByTheirActualWordOffset()
    {
        var types = _appContext.SystemTypes;
        var target = CreateTarget(
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt64Type,
            types.SystemUInt32Type);
        var caller = CreateCaller();

        var words = Enumerable.Range(0, 6)
            .Select(index => StackValue($"stack{index}", index * 4))
            .ToArray();
        var wideCallOperands = new System.Collections.Generic.List<IOperand>
        {
            target,
            Reg("r0"), Reg("r1"), Reg("r2"), Reg("r3")
        };
        wideCallOperands.AddRange(words);
        var call = new Instruction(0, OpCode.CallVoid, wideCallOperands);

        _resolver.RemapRawArguments(call, target, caller);

        Assert.That(call.Operands.Count, Is.EqualTo(8)); // target + seven managed parameters
        Assert.That(call.Operands[5], Is.SameAs(words[0]));
        Assert.That(call.Operands[6], Is.SameAs(words[2]),
            "the uint64 parameter is 8-byte aligned and must read stack word offset 8");
        Assert.That(call.Operands[7], Is.SameAs(words[4]),
            "the final uint parameter must read stack word offset 16");
    }

    [Test]
    public void LeavesDirectCallWithSparseStackArgumentsInItsExistingLayout()
    {
        var types = _appContext.SystemTypes;
        var target = CreateTarget(
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt32Type,
            types.SystemUInt64Type,
            types.SystemUInt32Type);
        var caller = CreateCaller();

        // A directly resolved call carries only actual argument slots (0, 8, 16)
        // plus MethodInfo* (20), not padding words 4 and 12.
        var actualStackArguments = new[]
        {
            StackValue("arg0", 0),
            StackValue("arg8", 8),
            StackValue("arg16", 16),
            StackValue("methodInfo", 20)
        };
        var directCallOperands = new System.Collections.Generic.List<IOperand>
        {
            target,
            Reg("r0"), Reg("r1"), Reg("r2"), Reg("r3")
        };
        directCallOperands.AddRange(actualStackArguments);
        var call = new Instruction(0, OpCode.CallVoid, directCallOperands);
        var originalOperands = call.Operands.ToArray();

        _resolver.RemapRawArguments(call, target, caller);

        Assert.That(call.Operands, Is.EqualTo(originalOperands),
            "a sparse, directly resolved call must not be treated as a contiguous raw stack capture");
    }
}
