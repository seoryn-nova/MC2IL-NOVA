using System.Linq;
using MC2IL.Core.Analysis;
using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class MethodInfoArgumentSelectionTests
{
    private ApplicationAnalysisContext _context = null!;
    private MethodAnalysisContext _caller = null!;
    private MethodAnalysisContext _callee = null!;
    private AssemblyAnalysisContext _assembly = null!;

    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2022Game();
        _assembly = _context.Assemblies[0];

        var methods = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .Take(2)
            .ToArray();

        Assert.That(methods, Has.Length.EqualTo(2));
        _caller = methods[0];
        _callee = methods[1];
        Assert.That(_callee, Is.Not.SameAs(_caller));
    }

    [Test]
    public void AcceptsCalleeMethodInfoOnlyAtItsComputedHiddenArgumentSlot()
    {
        var calleeInfo = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 4, hiddenSlotMethodInfo: calleeInfo),
            Is.True);
    }

    [Test]
    public void RejectsCallerMethodInfoEvenWhenItsOwnHiddenSlotMatches()
    {
        var callerInfo = new RuntimeMethodInfoAnalysisContext(_caller, _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                callerInfo, _caller, candidateOperandIndex: 5,
                expectedHiddenOperandIndex: 5, hiddenSlotMethodInfo: callerInfo),
            Is.False);
    }

    [Test]
    public void RejectsMethodInfoOutsideExpectedSlotOrWithDifferentHiddenHandle()
    {
        var calleeInfo = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);
        var otherInfo = new RuntimeMethodInfoAnalysisContext(_context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .SelectMany(type => type.Methods)
            .First(method => !ReferenceEquals(method, _caller) && !ReferenceEquals(method, _callee)),
            _assembly);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 5, hiddenSlotMethodInfo: calleeInfo),
            Is.False);

        Assert.That(
            MetadataResolver.IsCalleeMethodInfoCandidate(
                calleeInfo, _caller, candidateOperandIndex: 4,
                expectedHiddenOperandIndex: 4, hiddenSlotMethodInfo: otherInfo),
            Is.False);
    }


}
