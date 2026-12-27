using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Text.Json;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.OutputFormats;
using AsmResolver.PE.DotNet.Metadata.Tables;
using NUnit.Framework;

namespace MC2IL.Core.Tests;

public class MethodRecoveryAuditReportTests
{
    private ApplicationAnalysisContext _context = null!;

    [SetUp]
    public void Setup()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2019Game();
    }

    [TestCase(0UL, 0, 0, -1, "NoNativePointer")]
    [TestCase(0x1000UL, 0, 0, -1, "ZeroRawBytes")]
    [TestCase(0x1000UL, 2049, 0, 2048, "SkippedByMethodSizeLimit")]
    [TestCase(0x1000UL, 128, 0, -1, "NoDecodedIsil")]
    [TestCase(0x1000UL, 128, 1, -1, "UnexpectedEmptyIsilState")]
    [TestCase(0UL, 0, 0, -1, "GenericVariantsWithoutNativePointer", 2)]
    [TestCase(0UL, 0, 0, -1, "InternalCallWithoutNativePointer", 0, true)]
    [TestCase(0UL, 0, 0, -1, "UninstantiatedGenericMethodDefinition", 0, false, true)]
    public void MissingIsilIsClassifiedByTheFirstObservableCause(
        ulong nativePointer,
        int rawBytes,
        int isilCount,
        int maxMethodSizeBytes,
        string expected,
        int genericVariantCount = 0,
        bool isInternalCall = false,
        bool isGenericMethodDefinition = false)
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyMissingIsil(nativePointer, rawBytes, isilCount, maxMethodSizeBytes, genericVariantCount, isInternalCall, isGenericMethodDefinition),
            Is.EqualTo(expected));
    }


    [TestCase(0x0000, "IL")]
    [TestCase(0x0001, "Native")]
    [TestCase(0x0002, "OPTIL")]
    [TestCase(0x0003, "Runtime")]
    [TestCase(0x1000, "IL")]
    public void MetadataImplementationCodeTypeUsesTheMethodImplCodeTypeMask(int flags, string expected)
    {
        Assert.That(MethodRecoveryAuditReport.GetImplementationCodeType(checked((ushort)flags)), Is.EqualTo(expected));
    }

    [TestCase(0, 0, "Generated")]
    [TestCase(0, 1, "GeneratedWithWarnings")]
    [TestCase(1, 0, "GeneratedWithNotImplemented")]
    [TestCase(1, 1, "GeneratedWithNotImplemented")]
    public void GeneratedBodyClassificationNeverHidesUnsupportedInstructions(
        int notImplementedCount,
        int warningCount,
        string expected)
    {
        Assert.That(
            MethodRecoveryAuditReport.ClassifyGeneratedBody(notImplementedCount, warningCount),
            Is.EqualTo(expected));
    }


    [Test]
    public void AuditUsesFinalCilInstructionCountAfterOutputPostProcessing()
    {
        var sourceMethod = _context.AllTypes
            .Where(type => type.Definition is not null)
            .SelectMany(type => type.Methods)
            .First(method => method.Definition is not null);

        var module = new AsmResolver.DotNet.ModuleDefinition("AuditOutput.dll");
        var type = new AsmResolver.DotNet.TypeDefinition(
            "Tests",
            "AuditOutput",
            TypeAttributes.Public);
        module.TopLevelTypes.Add(type);

        var emitted = new AsmResolver.DotNet.MethodDefinition(
            "Emitted",
            MethodAttributes.Public | MethodAttributes.Static,
            AsmResolver.DotNet.Signatures.MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        type.Methods.Add(emitted);

        var body = new AsmResolver.DotNet.Code.Cil.CilMethodBody();
        body.Instructions.Add(AsmResolver.PE.DotNet.Cil.CilOpCodes.Ldc_I4_1);
        body.Instructions.Add(AsmResolver.PE.DotNet.Cil.CilOpCodes.Ret);
        emitted.CilMethodBody = body;

        var entries = new ConcurrentBag<MethodRecoveryAuditEntry>
        {
            MethodRecoveryAuditReport.Capture(
                sourceMethod,
                "Generated",
                cilInstructionCount: 99,
                emittedMethodDefinition: emitted)
        };

        var outputRoot = Path.Combine(Path.GetTempPath(), "mc2il-audit-final-" + Guid.NewGuid().ToString("N"));
        try
        {
            MethodRecoveryAuditReport.Write(_context, entries, outputRoot);

            using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(outputRoot, "recovery-audit.json")));
            var method = report.RootElement.GetProperty("Methods").EnumerateArray().Single();
            Assert.That(method.GetProperty("CilInstructionCount").GetInt32(), Is.EqualTo(2));
            Assert.That(method.GetProperty("CilInstructionCountBeforePostProcessing").GetInt32(), Is.EqualTo(99));
        }
        finally
        {
            if (Directory.Exists(outputRoot))
                Directory.Delete(outputRoot, recursive: true);
        }
    }



    [Test]
    public void AuditCountsCilStackImbalanceWarningsSeparately()
    {
        var entries = new ConcurrentBag<MethodRecoveryAuditEntry>
        {
            new()
            {
                Assembly = "Test",
                Type = "StackFailure",
                Method = "System.Void StackFailure::Run()",
                Status = "GeneratedWithWarnings",
                NativePointer = "0x00001000",
                AnalysisWarnings = ["CIL_STACK_AUDIT=FAIL Method=StackFailure RVA=0x1000"]
            },
            new()
            {
                Assembly = "Test",
                Type = "OtherWarning",
                Method = "System.Void OtherWarning::Run()",
                Status = "GeneratedWithWarnings",
                NativePointer = "0x00001004",
                AnalysisWarnings = ["A different recovery warning"]
            }
        };

        var outputRoot = Path.Combine(Path.GetTempPath(), "mc2il-audit-stack-" + Guid.NewGuid().ToString("N"));
        try
        {
            MethodRecoveryAuditReport.Write(_context, entries, outputRoot);

            using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(outputRoot, "recovery-audit.json")));
            var totals = report.RootElement.GetProperty("Totals");
            Assert.That(totals.GetProperty("MethodsWithAnalysisWarnings").GetInt32(), Is.EqualTo(2));
            Assert.That(totals.GetProperty("MethodsWithCilStackAuditFailures").GetInt32(), Is.EqualTo(1));

            var failedMethod = report.RootElement.GetProperty("Methods").EnumerateArray()
                .Single(method => method.GetProperty("Type").GetString() == "StackFailure");
            Assert.That(failedMethod.GetProperty("CilStackAuditFailed").GetBoolean(), Is.True);
        }
        finally
        {
            if (Directory.Exists(outputRoot))
                Directory.Delete(outputRoot, recursive: true);
        }
    }

    [Test]
    public void NoNativePointerTotalsSeparateAbstractAndConcreteMetadataMethods()
    {
        var entries = new ConcurrentBag<MethodRecoveryAuditEntry>
        {
            new()
            {
                Assembly = "Test",
                Type = "IExpectedAbstract",
                Method = "System.Void IExpectedAbstract::Run()",
                Status = "NoNativePointer",
                IsMetadataDefinition = true,
                MetadataToken = 0x06000001,
                IsAbstractMetadataMethod = true,
                MetadataFlagsHex = "0x05C6",
                MetadataImplementationFlagsHex = "0x0000",
                NativePointer = "0x00000000"
            },
            new()
            {
                Assembly = "Test",
                Type = "UnexpectedConcrete",
                Method = "System.Void UnexpectedConcrete::Run()",
                Status = "NoNativePointer",
                IsMetadataDefinition = true,
                MetadataToken = 0x06000002,
                IsAbstractMetadataMethod = false,
                MetadataFlagsHex = "0x0096",
                MetadataImplementationFlagsHex = "0x0000",
                NativePointer = "0x00000000"
            }
        };

        var outputRoot = Path.Combine(Path.GetTempPath(), "mc2il-audit-no-pointer-" + Guid.NewGuid().ToString("N"));
        try
        {
            MethodRecoveryAuditReport.Write(_context, entries, outputRoot);

            using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(outputRoot, "recovery-audit.json")));
            var totals = report.RootElement.GetProperty("Totals");

            Assert.That(totals.GetProperty("NoNativePointerAbstractMetadataMethods").GetInt32(), Is.EqualTo(1));
            Assert.That(totals.GetProperty("NoNativePointerConcreteMetadataMethods").GetInt32(), Is.EqualTo(1));

            var methods = report.RootElement.GetProperty("Methods").EnumerateArray().ToArray();
            Assert.That(methods.Single(method => method.GetProperty("Type").GetString() == "IExpectedAbstract")
                .GetProperty("IsAbstractMetadataMethod").GetBoolean(), Is.True);
            Assert.That(methods.Single(method => method.GetProperty("Type").GetString() == "UnexpectedConcrete")
                .GetProperty("MetadataImplementationFlagsHex").GetString(), Is.EqualTo("0x0000"));
        }
        finally
        {
            if (Directory.Exists(outputRoot))
                Directory.Delete(outputRoot, recursive: true);
        }
    }

    [Test]
    public void AuditAggregatesUnsupportedArmV7InstructionIdsAndPreservesEncodingSamples()
    {
        var entries = new ConcurrentBag<MethodRecoveryAuditEntry>
        {
            new()
            {
                Assembly = "Assembly-CSharp",
                Type = "COW.ArmAudit",
                Method = "System.Void COW.ArmAudit::Run()",
                Status = "GeneratedWithNotImplemented",
                NativePointer = "0x00001000",
                NotImplementedInstructionCount = 3,
                UnsupportedInstructionSamples =
                [
                    "ARMv7[ARM_INS_SVC]: svc #0; bytes=000000EF; address=0x1000",
                    "ARMv7[ARM_INS_SVC]: svc #1; bytes=010000EF; address=0x1004",
                    "ARMv7[ARM_INS_CLZ]: clz r0, r1; bytes=110F6FE1; address=0x1008"
                ]
            }
        };

        var outputRoot = Path.Combine(Path.GetTempPath(), "mc2il-audit-armv7-" + Guid.NewGuid().ToString("N"));
        try
        {
            MethodRecoveryAuditReport.Write(_context, entries, outputRoot);

            using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(outputRoot, "recovery-audit.json")));
            var totals = report.RootElement.GetProperty("Totals");
            Assert.That(totals.GetProperty("TotalUnsupportedInstructionSamples").GetInt64(), Is.EqualTo(3));
            var method = report.RootElement.GetProperty("Methods").EnumerateArray().Single();
            Assert.That(method.GetProperty("UnsupportedInstructionSamples").GetArrayLength(), Is.EqualTo(3));
            Assert.That(method.GetProperty("UnsupportedInstructionSamples")[0].GetString(), Does.Contain("ARM_INS_SVC"));

            var coverage = report.RootElement.GetProperty("UnsupportedInstructionCoverage").EnumerateArray().ToArray();
            Assert.That(coverage.Select(item => item.GetProperty("InstructionId").GetString()),
                Is.EquivalentTo(new[] { "ARM_INS_CLZ", "ARM_INS_SVC" }));
            Assert.That(coverage.Single(item => item.GetProperty("InstructionId").GetString() == "ARM_INS_SVC")
                .GetProperty("OccurrenceCount").GetInt32(), Is.EqualTo(2));
            Assert.That(coverage.Single(item => item.GetProperty("InstructionId").GetString() == "ARM_INS_CLZ")
                .GetProperty("Samples")[0].GetString(), Does.Contain("bytes=110F6FE1"));
        }
        finally
        {
            if (Directory.Exists(outputRoot))
                Directory.Delete(outputRoot, recursive: true);
        }
    }

    [Test]
    public void AuditTotalsSeparateMetadataDefinitionsFromSyntheticMethods()
    {
        var metadataMethods = _context.AllTypes
            .Where(type => type.Definition is not null
                && !MC2IL.Core.Utils.AsmResolver.AsmResolverAssemblyPopulator.IsTypeContextModule(type))
            .SelectMany(type => type.Methods)
            .Where(method => method.Definition is not null)
            .ToArray();

        Assert.That(metadataMethods.Length, Is.GreaterThan(0));

        var entries = new ConcurrentBag<MethodRecoveryAuditEntry>(
            metadataMethods.Select(method =>
                MethodRecoveryAuditReport.Capture(method, "Generated", cilInstructionCount: 1)));

        entries.Add(new MethodRecoveryAuditEntry
        {
            Assembly = "SyntheticHelpers",
            Type = "MC2ILInjectedHelpers",
            Method = "System.Void MC2ILInjectedHelpers::Diagnostic()",
            Status = "Generated",
            NativePointer = "0x00000000",
            IsMetadataDefinition = false
        });

        var outputRoot = Path.Combine(Path.GetTempPath(), "mc2il-audit-" + Guid.NewGuid().ToString("N"));
        try
        {
            MethodRecoveryAuditReport.Write(_context, entries, outputRoot);

            using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(outputRoot, "recovery-audit.json")));
            var totals = report.RootElement.GetProperty("Totals");

            Assert.That(report.RootElement.GetProperty("SchemaVersion").GetInt32(), Is.EqualTo(2));
            Assert.That(totals.GetProperty("MethodDefinitionsExpected").GetInt32(), Is.EqualTo(metadataMethods.Length));
            Assert.That(totals.GetProperty("MethodDefinitionsAudited").GetInt32(), Is.EqualTo(metadataMethods.Length));
            Assert.That(totals.GetProperty("AuditEntriesMissing").GetInt32(), Is.Zero);
            Assert.That(totals.GetProperty("UnexpectedAuditEntries").GetInt32(), Is.Zero);
            Assert.That(totals.GetProperty("AllMethodAuditEntries").GetInt32(), Is.EqualTo(metadataMethods.Length + 1));
            Assert.That(totals.GetProperty("SyntheticMethodsAudited").GetInt32(), Is.EqualTo(1));

            var synthetic = report.RootElement.GetProperty("Methods")
                .EnumerateArray()
                .Single(entry => entry.GetProperty("Type").GetString() == "MC2ILInjectedHelpers");
            Assert.That(synthetic.GetProperty("IsMetadataDefinition").GetBoolean(), Is.False);
            Assert.That(synthetic.GetProperty("MetadataToken").GetUInt32(), Is.Zero);
        }
        finally
        {
            if (Directory.Exists(outputRoot))
                Directory.Delete(outputRoot, recursive: true);
        }
    }
}
