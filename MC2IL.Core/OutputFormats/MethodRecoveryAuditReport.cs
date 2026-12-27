using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Text.Json;
using AsmResolver.DotNet;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils.AsmResolver;

namespace MC2IL.Core.OutputFormats;

/// <summary>
/// Captures the outcome of processing each metadata method definition during DLL IL recovery.
/// A generated body is not automatically considered complete: unsupported ISIL instructions
/// and analysis warnings are recorded separately for downstream review.
/// </summary>
internal sealed class MethodRecoveryAuditEntry
{
    public string Assembly { get; init; } = string.Empty;
    public string Type { get; init; } = string.Empty;
    public string Method { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public bool IsMetadataDefinition { get; init; }
    public uint MetadataToken { get; init; }
    public int GenericVariantCount { get; init; }
    public bool IsGenericMethodDefinition { get; init; }
    public bool IsAbstractMetadataMethod { get; init; }
    public bool IsInternalCallMetadataMethod { get; init; }
    public string MetadataImplementationCodeType { get; init; } = string.Empty;
    public string MetadataFlagsHex { get; init; } = string.Empty;
    public string MetadataImplementationFlagsHex { get; init; } = string.Empty;
    public string NativePointer { get; init; } = string.Empty;
    public int RawMachineCodeBytes { get; init; }
    public int IsilInstructionCount { get; init; }
    public int NotImplementedInstructionCount { get; init; }
    public string[] UnsupportedInstructionSamples { get; init; } = [];
    public int CilInstructionCount { get; init; }
    public MethodDefinition? EmittedMethodDefinition { get; init; }
    public int FinalCilInstructionCount => EmittedMethodDefinition?.CilMethodBody?.Instructions.Count ?? CilInstructionCount;
    public string? Detail { get; init; }
    public string[] AnalysisWarnings { get; init; } = [];
    public bool HasCilStackAuditFailure => AnalysisWarnings.Any(warning =>
        warning.StartsWith("CIL_STACK_AUDIT=FAIL", StringComparison.Ordinal));
}

/// <summary>
/// Thread-safe collector and deterministic JSON writer for a complete per-method recovery audit.
/// </summary>
public static class MethodRecoveryAuditReport
{
    public static string ClassifyMissingIsil(
        ulong nativePointer,
        int rawBytes,
        int isilCount,
        int maxMethodSizeBytes = -1,
        int genericVariantCount = 0,
        bool isInternalCall = false,
        bool isGenericMethodDefinition = false)
    {
        if (nativePointer == 0)
        {
            if (genericVariantCount > 0)
                return "GenericVariantsWithoutNativePointer";
            if (isInternalCall)
                return "InternalCallWithoutNativePointer";
            return isGenericMethodDefinition ? "UninstantiatedGenericMethodDefinition" : "NoNativePointer";
        }
        if (rawBytes == 0)
            return "ZeroRawBytes";
        if (maxMethodSizeBytes > 0 && rawBytes > maxMethodSizeBytes)
            return "SkippedByMethodSizeLimit";
        if (isilCount == 0)
            return "NoDecodedIsil";
        return "UnexpectedEmptyIsilState";
    }

    public static string ClassifyGeneratedBody(int notImplementedCount, int warningCount)
    {
        if (notImplementedCount > 0)
            return "GeneratedWithNotImplemented";
        if (warningCount > 0)
            return "GeneratedWithWarnings";
        return "Generated";
    }

    internal static int GetGenericVariantCount(MethodAnalysisContext method)
    {
        return method.Definition is { } definition
            && method.AppContext.Binary.ConcreteGenericMethods.TryGetValue(definition, out var variants)
            ? variants.Count
            : 0;
    }

    internal static bool IsInternalCall(MethodAnalysisContext method)
        => method.Definition is { } definition
            && (definition.iflags & (ushort)System.Reflection.MethodImplAttributes.InternalCall) != 0;

    internal static bool IsGenericMethodDefinition(MethodAnalysisContext method)
        => method.Definition?.GenericContainer is not null;

    internal static string GetImplementationCodeType(ushort implementationFlags)
        => (implementationFlags & 0x0003) switch
        {
            0x0000 => "IL",
            0x0001 => "Native",
            0x0002 => "OPTIL",
            0x0003 => "Runtime",
            _ => "Unknown"
        };

    internal static MethodRecoveryAuditEntry Capture(
        MethodAnalysisContext method,
        string status,
        int cilInstructionCount,
        string? detail = null,
        MethodDefinition? emittedMethodDefinition = null)
    {
        var isil = method.ConvertedIsil;
        var unsupportedCount = isil?.Count(instruction => instruction.OpCode == OpCode.NotImplemented) ?? 0;
        var metadataDefinition = method.Definition;

        return new MethodRecoveryAuditEntry
        {
            Assembly = method.DeclaringType?.DeclaringAssembly.Name ?? string.Empty,
            Type = method.Definition?.DeclaringType?.FullName
                ?? method.DeclaringType?.Definition?.FullName
                ?? string.Empty,
            Method = method.FullNameWithSignature,
            Status = status,
            IsMetadataDefinition = method.Definition is not null,
            MetadataToken = metadataDefinition?.token ?? 0,
            GenericVariantCount = GetGenericVariantCount(method),
            IsGenericMethodDefinition = IsGenericMethodDefinition(method),
            IsAbstractMetadataMethod = metadataDefinition?.Attributes.HasFlag(System.Reflection.MethodAttributes.Abstract) ?? false,
            IsInternalCallMetadataMethod = metadataDefinition is not null && (metadataDefinition.iflags & (ushort)System.Reflection.MethodImplAttributes.InternalCall) != 0,
            MetadataImplementationCodeType = metadataDefinition is null ? string.Empty : GetImplementationCodeType(metadataDefinition.iflags),
            MetadataFlagsHex = metadataDefinition is null ? string.Empty : $"0x{metadataDefinition.flags:X4}",
            MetadataImplementationFlagsHex = metadataDefinition is null ? string.Empty : $"0x{metadataDefinition.iflags:X4}",
            NativePointer = $"0x{method.UnderlyingPointer:X8}",
            RawMachineCodeBytes = method.RawBytes.Length,
            IsilInstructionCount = isil?.Count ?? 0,
            NotImplementedInstructionCount = unsupportedCount,
            UnsupportedInstructionSamples = isil == null
                ? []
                : isil.Where(instruction => instruction.OpCode == OpCode.NotImplemented)
                    .Select(instruction => instruction.Operands.FirstOrDefault() is StringLiteral detail
                        ? detail.Value
                        : instruction.ToString())
                    .ToArray(),
            CilInstructionCount = cilInstructionCount,
            EmittedMethodDefinition = emittedMethodDefinition,
            Detail = detail,
            AnalysisWarnings = method.AnalysisWarnings.ToArray()
        };
    }

    private static string GetUnsupportedInstructionKey(string sample)
    {
        const string prefix = "ARMv7[";
        if (!sample.StartsWith(prefix, StringComparison.Ordinal))
            return "Unclassified";
        var end = sample.IndexOf(']', prefix.Length);
        return end > prefix.Length ? sample.Substring(prefix.Length, end - prefix.Length) : "Unclassified";
    }

    internal static void Write(
        ApplicationAnalysisContext context,
        ConcurrentBag<MethodRecoveryAuditEntry> entries,
        string outputRoot)
    {
        Directory.CreateDirectory(outputRoot);

        var methods = entries
            .OrderBy(entry => entry.Assembly, StringComparer.Ordinal)
            .ThenBy(entry => entry.Type, StringComparer.Ordinal)
            .ThenBy(entry => entry.Method, StringComparer.Ordinal)
            .ThenBy(entry => entry.NativePointer, StringComparer.Ordinal)
            .ToArray();

        // Synthetic helper methods are included in the DLL build and the per-method list,
        // but they are not IL2CPP metadata MethodDefinition rows. Keep those populations
        // separate so the coverage ratio measures the source metadata exactly.
        var metadataMethods = methods.Where(entry => entry.IsMetadataDefinition).ToArray();
        var syntheticMethods = methods.Where(entry => !entry.IsMetadataDefinition).ToArray();
        var expectedMethodDefinitions = context.AllTypes
            .Where(type => type.Definition is not null && !AsmResolverAssemblyPopulator.IsTypeContextModule(type))
            .Sum(type => type.Methods.Count(method => method.Definition is not null));

        var statusCounts = methods
            .GroupBy(entry => entry.Status, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);

        var expectedByType = context.AllTypes
            .Where(type => type.Definition is not null
                && !string.Equals(type.Definition.FullName, "<Module>", StringComparison.Ordinal)
                && !AsmResolverAssemblyPopulator.IsTypeContextModule(type))
            .GroupBy(type => (Assembly: type.DeclaringAssembly.Name, Type: type.Definition!.FullName!))
            .ToDictionary(
                group => group.Key,
                group => group.Sum(type => type.Methods.Count(method => method.Definition is not null)));

        var auditedByType = metadataMethods
            .GroupBy(entry => (Assembly: entry.Assembly, Type: entry.Type))
            .ToDictionary(group => group.Key, group => group.Count());

        var expectedByAssembly = context.AllTypes
            .Where(type => type.Definition is not null && !AsmResolverAssemblyPopulator.IsTypeContextModule(type))
            .GroupBy(type => type.DeclaringAssembly.Name, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group => group.Sum(type => type.Methods.Count(method => method.Definition is not null)),
                StringComparer.Ordinal);

        var auditedByAssembly = metadataMethods
            .GroupBy(entry => entry.Assembly, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);

        var path = Path.Combine(outputRoot, "recovery-audit.json");
        using var stream = File.Create(path);
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Indented = true
        });

        writer.WriteStartObject();
        writer.WriteNumber("SchemaVersion", 2);
        writer.WriteString("GeneratedAtUtc", DateTime.UtcNow);

        writer.WritePropertyName("Target");
        writer.WriteStartObject();
        writer.WriteString("UnityVersion", context.UnityVersion.ToString());
        writer.WriteNumber("MetadataVersion", context.MetadataVersion);
        writer.WriteNumber("MaxMethodSizeBytes", MethodAnalysisContext.MaxMethodSizeBytes);
        writer.WriteString("InstructionSet", context.InstructionSet.GetType().FullName);
        writer.WriteEndObject();

        writer.WritePropertyName("ResolutionDiagnostics");
        writer.WriteStartObject();
        writer.WriteNumber("MissingPrimitiveTypeWarningCount", context.LibMC2ILContext.MissingPrimitiveTypeWarningCount);
        writer.WriteNumber("FunctionPointerWarningCount", context.LibMC2ILContext.FunctionPointerWarningCount);
        writer.WriteNumber("RecursiveTypeNameWarningCount", context.LibMC2ILContext.RecursiveTypeNameWarningCount);
        writer.WritePropertyName("RecursiveTypeNameWarningKeys");
        writer.WriteStartArray();
        foreach (var warning in context.LibMC2ILContext.RecursiveTypeNameWarningKeys)
            writer.WriteStringValue(warning);
        writer.WriteEndArray();
        writer.WriteEndObject();

        writer.WritePropertyName("Totals");
        writer.WriteStartObject();
        writer.WriteNumber("MethodDefinitionsExpected", expectedMethodDefinitions);
        writer.WriteNumber("MethodDefinitionsAudited", metadataMethods.Length);
        writer.WriteNumber("AuditEntriesMissing", Math.Max(0, expectedMethodDefinitions - metadataMethods.Length));
        writer.WriteNumber("UnexpectedAuditEntries", Math.Max(0, metadataMethods.Length - expectedMethodDefinitions));
        writer.WriteNumber("AllMethodAuditEntries", methods.Length);
        writer.WriteNumber("SyntheticMethodsAudited", syntheticMethods.Length);
        writer.WriteNumber("NoNativePointerAbstractMetadataMethods", metadataMethods.Count(entry =>
            entry.Status == "NoNativePointer" && entry.IsAbstractMetadataMethod));
        writer.WriteNumber("NoNativePointerConcreteMetadataMethods", metadataMethods.Count(entry =>
            entry.Status == "NoNativePointer" && !entry.IsAbstractMetadataMethod));
        writer.WriteNumber("InternalCallMetadataMethodsWithoutDirectNativePointer", metadataMethods.Count(entry =>
            entry.Status == "InternalCallWithoutNativePointer"));
        writer.WriteNumber("UninstantiatedGenericMethodDefinitionsWithoutNativePointer", metadataMethods.Count(entry =>
            entry.Status == "UninstantiatedGenericMethodDefinition"));
        writer.WriteNumber("MethodsWithGenericVariants", methods.Count(entry => entry.GenericVariantCount > 0));
        writer.WriteNumber("TotalGenericVariants", methods.Sum(entry => (long)entry.GenericVariantCount));
        writer.WriteNumber("GenericVariantMethodsWithoutDirectNativePointer", methods.Count(entry =>
            entry.Status == "GenericVariantsWithoutNativePointer"));
        writer.WriteNumber("MethodsWithNativePointers", methods.Count(entry => entry.NativePointer != "0x00000000"));
        writer.WriteNumber("MethodsWithRawMachineCode", methods.Count(entry => entry.RawMachineCodeBytes > 0));
        writer.WriteNumber("GeneratedCilBodies", methods.Count(entry =>
            entry.Status is "FrameworkPropertyGetter" or "Generated" or "GeneratedWithWarnings" or "GeneratedWithNotImplemented"));
        writer.WriteNumber("MethodsWithNotImplementedInstructions", methods.Count(entry => entry.NotImplementedInstructionCount > 0));
        writer.WriteNumber("MethodsWithAnalysisWarnings", methods.Count(entry => entry.AnalysisWarnings.Length > 0));
        writer.WriteNumber("MethodsWithCilStackAuditFailures", methods.Count(entry => entry.HasCilStackAuditFailure));
        writer.WriteNumber("TotalRawMachineCodeBytes", methods.Sum(entry => (long)entry.RawMachineCodeBytes));
        writer.WriteNumber("TotalIsilInstructions", methods.Sum(entry => (long)entry.IsilInstructionCount));
        writer.WriteNumber("TotalNotImplementedInstructions", methods.Sum(entry => (long)entry.NotImplementedInstructionCount));
        writer.WriteNumber("TotalUnsupportedInstructionSamples", methods.Sum(entry => (long)entry.UnsupportedInstructionSamples.Length));
        writer.WriteNumber("TotalCilInstructions", methods.Sum(entry => (long)entry.FinalCilInstructionCount));
        writer.WriteNumber("TotalCilInstructionsBeforePostProcessing", methods.Sum(entry => (long)entry.CilInstructionCount));
        writer.WriteEndObject();

        // This histogram is the actionable ARMv7 backlog: it preserves exact Capstone
        // instruction IDs plus representative operands/encodings from the original binary.
        var unsupportedGroups = methods
            .SelectMany(entry => entry.UnsupportedInstructionSamples)
            .GroupBy(GetUnsupportedInstructionKey, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal);
        writer.WritePropertyName("UnsupportedInstructionCoverage");
        writer.WriteStartArray();
        foreach (var group in unsupportedGroups)
        {
            writer.WriteStartObject();
            writer.WriteString("InstructionId", group.Key);
            writer.WriteNumber("OccurrenceCount", group.Count());
            writer.WritePropertyName("Samples");
            writer.WriteStartArray();
            foreach (var sample in group.Distinct(StringComparer.Ordinal).Take(5))
                writer.WriteStringValue(sample);
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WritePropertyName("StatusCounts");
        writer.WriteStartObject();
        foreach (var pair in statusCounts)
            writer.WriteNumber(pair.Key, pair.Value);
        writer.WriteEndObject();

        writer.WritePropertyName("AssemblyCoverage");
        writer.WriteStartObject();
        foreach (var pair in expectedByAssembly.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            var audited = auditedByAssembly.TryGetValue(pair.Key, out var assemblyAudited)
                ? assemblyAudited
                : 0;
            writer.WritePropertyName(pair.Key);
            writer.WriteStartObject();
            writer.WriteNumber("ExpectedMetadataMethodCount", pair.Value);
            writer.WriteNumber("AuditedMetadataMethodCount", audited);
            writer.WriteNumber("MissingMetadataMethodCount", Math.Max(0, pair.Value - audited));
            writer.WriteNumber("UnexpectedMetadataMethodCount", Math.Max(0, audited - pair.Value));
            writer.WriteEndObject();
        }
        writer.WriteEndObject();

        writer.WritePropertyName("TypeCoverage");
        writer.WriteStartArray();
        foreach (var pair in expectedByType.OrderBy(pair => pair.Key.Assembly, StringComparer.Ordinal)
                     .ThenBy(pair => pair.Key.Type, StringComparer.Ordinal))
        {
            var audited = auditedByType.TryGetValue(pair.Key, out var typeAudited)
                ? typeAudited
                : 0;
            writer.WriteStartObject();
            writer.WriteString("Assembly", pair.Key.Assembly);
            writer.WriteString("Type", pair.Key.Type);
            writer.WriteNumber("ExpectedMetadataMethodCount", pair.Value);
            writer.WriteNumber("AuditedMetadataMethodCount", audited);
            writer.WriteNumber("MissingMetadataMethodCount", Math.Max(0, pair.Value - audited));
            writer.WriteNumber("UnexpectedMetadataMethodCount", Math.Max(0, audited - pair.Value));
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WritePropertyName("Methods");
        writer.WriteStartArray();
        foreach (var entry in methods)
        {
            writer.WriteStartObject();
            writer.WriteString("Assembly", entry.Assembly);
            writer.WriteString("Type", entry.Type);
            writer.WriteString("Method", entry.Method);
            writer.WriteString("Status", entry.Status);
            writer.WriteBoolean("IsMetadataDefinition", entry.IsMetadataDefinition);
            writer.WriteNumber("MetadataToken", entry.MetadataToken);
            writer.WriteNumber("GenericVariantCount", entry.GenericVariantCount);
            writer.WriteBoolean("IsGenericMethodDefinition", entry.IsGenericMethodDefinition);
            writer.WriteBoolean("CilStackAuditFailed", entry.HasCilStackAuditFailure);
            writer.WriteBoolean("IsAbstractMetadataMethod", entry.IsAbstractMetadataMethod);
            writer.WriteBoolean("IsInternalCallMetadataMethod", entry.IsInternalCallMetadataMethod);
            writer.WriteString("MetadataImplementationCodeType", entry.MetadataImplementationCodeType);
            writer.WriteString("MetadataFlagsHex", entry.MetadataFlagsHex);
            writer.WriteString("MetadataImplementationFlagsHex", entry.MetadataImplementationFlagsHex);
            writer.WriteString("NativePointer", entry.NativePointer);
            writer.WriteNumber("RawMachineCodeBytes", entry.RawMachineCodeBytes);
            writer.WriteNumber("IsilInstructionCount", entry.IsilInstructionCount);
            writer.WriteNumber("NotImplementedInstructionCount", entry.NotImplementedInstructionCount);
            writer.WritePropertyName("UnsupportedInstructionSamples");
            writer.WriteStartArray();
            foreach (var sample in entry.UnsupportedInstructionSamples)
                writer.WriteStringValue(sample);
            writer.WriteEndArray();
            writer.WriteNumber("CilInstructionCount", entry.FinalCilInstructionCount);
            writer.WriteNumber("CilInstructionCountBeforePostProcessing", entry.CilInstructionCount);
            writer.WriteString("Detail", entry.Detail);

            writer.WritePropertyName("AnalysisWarnings");
            writer.WriteStartArray();
            foreach (var warning in entry.AnalysisWarnings)
                writer.WriteStringValue(warning);
            writer.WriteEndArray();

            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        writer.Flush();
    }
}
