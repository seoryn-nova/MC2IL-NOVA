using System.Linq;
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
    public void PrefersConcreteCalleeMethodInfoOverCallerMethodInfo()
    {
        // On the Free Fire ARMv7 call site, scanning operands from the end sees
        // the caller MethodInfo in r3 before the concrete generic callee MethodInfo
        // in r2. The callee handle must win; later AAPCS32 slot validation remains
        // responsible for confirming that it occupies the callee's hidden slot.
        var callerInfo = new RuntimeMethodInfoAnalysisContext(_caller, _assembly);
        var calleeInfo = new RuntimeMethodInfoAnalysisContext(_callee, _assembly);

        var selected = MetadataResolver.SelectMethodInfoArgument(
            new[] { callerInfo, calleeInfo }, _caller);

        Assert.That(selected, Is.SameAs(calleeInfo));
        Assert.That(selected!.RepresentedMethod, Is.SameAs(_callee));
    }

    [Test]
    public void KeepsCallerMethodInfoAsFallbackForRecursiveCalls()
    {
        var callerInfo = new RuntimeMethodInfoAnalysisContext(_caller, _assembly);

        var selected = MetadataResolver.SelectMethodInfoArgument(
            new[] { callerInfo }, _caller);

        Assert.That(selected, Is.SameAs(callerInfo));
        Assert.That(selected!.RepresentedMethod, Is.SameAs(_caller));
    }

    [Test]
    public void ReturnsNullWhenNoMethodInfoOperandsAreResolved()
    {
        Assert.That(
            MetadataResolver.SelectMethodInfoArgument(
                Enumerable.Empty<RuntimeMethodInfoAnalysisContext>(), _caller),
            Is.Null);
    }
}
