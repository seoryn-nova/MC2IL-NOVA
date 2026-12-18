using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Text.Json;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;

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
    public string NativePointer { get; init; } = string.Empty;
    public int RawMachineCodeBytes { get; init; }
    public int IsilInstructionCount { get; init; }
    public int NotImplementedInstructionCount { get; init; }
    public int CilInstructionCount { get; init; }
    public string? Detail { get; init; }
    public string[] AnalysisWarnings { get; init; } = [];
}

/// <summary>
/// Thread-safe collector and deterministic JSON writer for a complete per-method recovery audit.
/// </summary>
internal static class MethodRecoveryAuditReport
{
    public static string ClassifyMissingIsil(ulong nativePointer, int rawBytes, int isilCount)
    {
        if (nativePointer == 0)
            return "NoNativePointer";
        if (rawBytes == 0)
            return "ZeroRawBytes";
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

    public static MethodRecoveryAuditEntry Capture(
        MethodAnalysisContext method,
        string status,
        int cilInstructionCount,
        string? detail = null)
    {
        var isil = method.ConvertedIsil;
        var unsupportedCount = isil?.Count(instruction => instruction.OpCode == OpCode.NotImplemented) ?? 0;

        return new MethodRecoveryAuditEntry
        {
            Assembly = method.DeclaringType?.DeclaringAssembly.Name ?? string.Empty,
            Type = method.DeclaringType?.FullName ?? string.Empty,
            Method = method.FullName,
            Status = status,
            NativePointer = $"0x{method.UnderlyingPointer:X8}",
            RawMachineCodeBytes = method.RawBytes.Length,
            IsilInstructionCount = isil?.Count ?? 0,
            NotImplementedInstructionCount = unsupportedCount,
            CilInstructionCount = cilInstructionCount,
            Detail = detail,
            AnalysisWarnings = method.AnalysisWarnings.ToArray()
        };
    }

    public static void Write(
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

        var statusCounts = methods
            .GroupBy(entry => entry.Status, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);

        var report = new
        {
            SchemaVersion = 1,
            GeneratedAtUtc = DateTime.UtcNow,
            Target = new
            {
                UnityVersion = context.UnityVersion.ToString(),
                MetadataVersion = context.MetadataVersion,
                InstructionSet = context.InstructionSet.GetType().FullName
            },
            Totals = new
            {
                MethodDefinitionsAudited = methods.Length,
                MethodsWithNativePointers = methods.Count(entry => entry.NativePointer != "0x00000000"),
                MethodsWithRawMachineCode = methods.Count(entry => entry.RawMachineCodeBytes > 0),
                GeneratedCilBodies = methods.Count(entry =>
                    entry.Status is "FrameworkPropertyGetter" or "Generated" or "GeneratedWithWarnings" or "GeneratedWithNotImplemented"),
                MethodsWithNotImplementedInstructions = methods.Count(entry => entry.NotImplementedInstructionCount > 0),
                MethodsWithAnalysisWarnings = methods.Count(entry => entry.AnalysisWarnings.Length > 0),
                TotalRawMachineCodeBytes = methods.Sum(entry => (long)entry.RawMachineCodeBytes),
                TotalIsilInstructions = methods.Sum(entry => (long)entry.IsilInstructionCount),
                TotalNotImplementedInstructions = methods.Sum(entry => (long)entry.NotImplementedInstructionCount),
                TotalCilInstructions = methods.Sum(entry => (long)entry.CilInstructionCount)
            },
            StatusCounts = statusCounts,
            Methods = methods
        };

        var path = Path.Combine(outputRoot, "recovery-audit.json");
        File.WriteAllText(path, JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            WriteIndented = true
        }));
    }
}
