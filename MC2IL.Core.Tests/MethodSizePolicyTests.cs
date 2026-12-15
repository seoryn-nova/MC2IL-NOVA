using MC2IL.Core.Model.Contexts;

namespace MC2IL.Core.Tests;

public class MethodSizePolicyTests
{
    [Test]
    public void FullRecoveryDoesNotApplyAnAutomaticMethodByteLimit()
    {
        Assert.That(MethodAnalysisContext.MaxMethodSizeBytes, Is.EqualTo(-1));
    }
}
