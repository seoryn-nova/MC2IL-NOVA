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

    [TestCase(0L, 0, 0, -1, "NoNativePointer")]
    [TestCase(0x1000L, 0, 0, -1, "ZeroRawBytes")]
    [TestCase(0x1000L, 64, 0, -1, "NoDecodedIsil")]
    [TestCase(0x1000L, 128, 0, 64, "SkippedByMethodSizeLimit")]
    [TestCase(0x1000L, 64, 0, 64, "NoDecodedIsil")]
    [TestCase(0x1000L, 64, 1, 64, "UnexpectedEmptyIsilState")]
    public void EmptyIsilIsClassifiedByItsActualInputState(
        long nativePointer,
        int rawBytes,
        int isilCount,
        int maxMethodSizeBytes,
        string expected)
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyMissingIsil((ulong)nativePointer, rawBytes, isilCount, maxMethodSizeBytes),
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
