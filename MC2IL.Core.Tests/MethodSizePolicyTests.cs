using MC2IL.Core.Model.Contexts;
using MC2IL.Core.OutputFormats;

namespace MC2IL.Core.Tests;

public class MethodSizePolicyTests
{
    [Test]
    public void FullRecoveryDoesNotApplyAnAutomaticMethodByteLimit()
    {
        Assert.That(MethodAnalysisContext.MaxMethodSizeBytes, Is.EqualTo(-1));
    }

    [TestCase(0UL, 0, "NoNativePointer")]
    [TestCase(0x1000UL, 0, "ZeroRawBytes")]
    [TestCase(0x1000UL, 64, "NoDecodedIsil")]
    public void EmptyIsilIsClassifiedByItsActualInputState(
        ulong nativePointer,
        int rawBytes,
        string expected)
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyMissingIsil(nativePointer, rawBytes, 0),
            Is.EqualTo(expected));
    }

    [Test]
    public void GeneratedBodyWithUnsupportedIsilIsNotReportedAsClean()
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyGeneratedBody(1, 0),
            Is.EqualTo("GeneratedWithNotImplemented"));
    }

    [Test]
    public void GeneratedBodyWithAnalysisWarningsIsReportedSeparately()
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyGeneratedBody(0, 1),
            Is.EqualTo("GeneratedWithWarnings"));
    }

    [Test]
    public void GeneratedBodyWithoutUnsupportedIsilOrWarningsIsCleanlyClassified()
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyGeneratedBody(0, 0),
            Is.EqualTo("Generated"));
    }
}
