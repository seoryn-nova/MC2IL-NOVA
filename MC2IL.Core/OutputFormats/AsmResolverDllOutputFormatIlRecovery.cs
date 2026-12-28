using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AssetRipper.CIL;
using MC2IL.Core.Extensions;
using MC2IL.Core.Graphs;
using MC2IL.Core.Logging;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;
using MC2IL.Core.Utils.AsmResolver;

namespace MC2IL.Core.OutputFormats;

public class AsmResolverDllOutputFormatIlRecovery : AsmResolverDllOutputFormat
{
    private readonly ConcurrentBag<MethodRecoveryAuditEntry> _recoveryAuditEntries = new();

    public override string OutputFormatId => "dll_il_recovery";

    public override string OutputFormatName => "DLL files with IL Recovery";

    protected override RecoveryScope? GetRecoveryScope(ApplicationAnalysisContext context) => context.RecoveryScope;

    public override List<AssemblyDefinition> BuildAssemblies(ApplicationAnalysisContext context)
    {
        //We're going to need key function addresses, so grab them. This way the logging is more consistent
        Logger.InfoNewline("Finding key function addresses...");
        var start = DateTime.Now;
        _ = context.GetOrCreateKeyFunctionAddresses();
        Logger.InfoNewline($"Key function addresses found in {DateTime.Now.Subtract(start).TotalMilliseconds}ms");

        IlGenerator.InjectHelpersType(context);

        var assemblies = base.BuildAssemblies(context);
        IlGenerator.StripInjectedDiagnosticScaffolding(context, assemblies);
        DelegateCombineRecovery.Run(assemblies);
        AutoPropertyRestorer.Run(context, assemblies);
        return assemblies;
    }

    protected override void OnAssembliesBuilt(
        ApplicationAnalysisContext context,
        string outputRoot,
        IReadOnlyList<AssemblyDefinition> assemblies)
    {
        MethodRecoveryAuditReport.Write(context, _recoveryAuditEntries, outputRoot);
    }

    protected override void FillMethodBody(MethodDefinition methodDefinition, MethodAnalysisContext methodContext)
    {
        var module = methodDefinition.DeclaringModule!;
        var moduleName = module.Name!.ToString();
        var shouldSkip = moduleName.StartsWith("UnityEngine.") || moduleName.StartsWith("Unity.") ||
                         moduleName.StartsWith("System.") || moduleName == "System" ||
                         moduleName.StartsWith("mscorlib");

        if (!methodDefinition.IsManagedMethodWithBody())
        {
            _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                methodContext,
                "NoManagedBody",
                0,
                "The metadata method is not eligible for a managed CIL body.",
                emittedMethodDefinition: methodDefinition));
            return;
        }

        methodDefinition.CilMethodBody = new();
        var instructions = methodDefinition.CilMethodBody.Instructions;

        if (shouldSkip)
        {
            var emittedGetter = FrameworkPropertyRecovery.TryEmitGetter(methodContext, methodDefinition);
            if (!emittedGetter)
                FillMethodBodyWithStub(methodDefinition);

            _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                methodContext,
                emittedGetter ? "FrameworkPropertyGetter" : "FrameworkStub",
                methodDefinition.CilMethodBody.Instructions.Count,
                "Framework assembly bodies are intentionally not decompiled by this output format.",
                emittedMethodDefinition: methodDefinition));
            return;
        }

        if (methodContext.AppContext.RecoveryScope is { } scope && !scope.Includes(methodContext))
        {
            // A default return would look like genuine game logic in a scoped decompilation.
            var factory = module.CorLibTypeFactory;
            var exceptionCtor = factory.CorLibScope
                .CreateTypeReference("System", "NotSupportedException")
                .CreateMemberReference(".ctor", MethodSignature.CreateInstance(factory.Void, [factory.String]));
            instructions.Add(CilOpCodes.Ldstr, "Method body excluded by --recover-only.");
            instructions.Add(CilOpCodes.Newobj, exceptionCtor);
            instructions.Add(CilOpCodes.Throw);
            _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                methodContext,
                "ExcludedByRecoveryScope",
                methodDefinition.CilMethodBody.Instructions.Count,
                "Method was intentionally excluded by --recover-only.",
                emittedMethodDefinition: methodDefinition));
            return;
        }

        try
        {
            Interlocked.Increment(ref TotalMethodCount);

            methodContext.Analyze();

            if (methodContext.ConvertedIsil.Count == 0)
            {
                Interlocked.Increment(ref StubbedMethodCount);
                FillMethodBodyWithStub(methodDefinition);

                var status = MethodRecoveryAuditReport.ClassifyMissingIsil(
                    methodContext.UnderlyingPointer,
                    methodContext.RawBytes.Length,
                    methodContext.ConvertedIsil.Count,
                    MethodAnalysisContext.MaxMethodSizeBytes,
                    MethodRecoveryAuditReport.GetGenericVariantCount(methodContext),
                    MethodRecoveryAuditReport.IsInternalCall(methodContext),
                    MethodRecoveryAuditReport.IsGenericMethodDefinition(methodContext));
                var detail = status switch
                {
                    "NoNativePointer" => "Metadata contains no native method pointer.",
                    "GenericVariantsWithoutNativePointer" => "This MethodDefinition has generic variants in the metadata registration, but no direct native pointer was resolved for the definition.",
                    "InternalCallWithoutNativePointer" => "Metadata marks this method as InternalCall; it is provided by the runtime rather than by a separate managed IL body.",
                    "UninstantiatedGenericMethodDefinition" => "This is an open generic method definition with no concrete generic method variants in the registration table; no standalone native body was emitted for this build.",
                    "ZeroRawBytes" => "A native pointer exists, but no bounded machine-code bytes were mapped.",
                    "SkippedByMethodSizeLimit" => $"Machine-code body exceeded the configured limit of {MethodAnalysisContext.MaxMethodSizeBytes} bytes.",
                    "NoDecodedIsil" => "Machine-code bytes were available, but the instruction-set lifter returned no ISIL.",
                    _ => "ISIL output was empty for an unclassified reason."
                };

                _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                    methodContext,
                    status,
                    methodDefinition.CilMethodBody.Instructions.Count,
                    detail,
                    emittedMethodDefinition: methodDefinition));
            }
            else
            {
                IlGenerator.GenerateIl(methodContext, methodDefinition);

                // Targeted trace for the real Free Fire 1.62.2 battle-flag lookup.
                // Capture emitted CIL before the analysis context is released so a stack
                // category mismatch can be traced to its exact producer/consumer sequence.
                var semanticTraceTarget = Environment.GetEnvironmentVariable("MC2IL_FFNOVA_SEMANTIC_TRACE_TARGET");
                if (string.Equals(Environment.GetEnvironmentVariable("MC2IL_FFNOVA_CIL_TRACE"), "1", StringComparison.Ordinal)
                    && string.Equals(methodContext.FullName, semanticTraceTarget, StringComparison.Ordinal))
                {
                    var cilInstructions = methodDefinition.CilMethodBody.Instructions;
                    Logger.InfoNewline(
                        $"FFNOVA_CIL_TRACE_BEGIN Method={methodContext.FullNameWithSignature} "
                        + $"Native=0x{methodContext.UnderlyingPointer:X8} Return={methodContext.ReturnType?.FullName} "
                        + $"InstructionCount={cilInstructions.Count}",
                        "FFNOVA_CIL_TRACE");
                    for (var cilIndex = 0; cilIndex < cilInstructions.Count; cilIndex++)
                        Logger.InfoNewline(
                            $"FFNOVA_CIL_TRACE #{cilIndex:D4} {cilInstructions[cilIndex]}",
                            "FFNOVA_CIL_TRACE");
                    Logger.InfoNewline(
                        $"FFNOVA_CIL_TRACE_END Method={methodContext.FullName}",
                        "FFNOVA_CIL_TRACE");
                }

                Interlocked.Increment(ref SuccessfulMethodCount);

                var notImplementedCount = methodContext.ConvertedIsil.Count(
                    instruction => instruction.OpCode == MC2IL.Core.ISIL.OpCode.NotImplemented);
                var status = MethodRecoveryAuditReport.ClassifyGeneratedBody(
                    notImplementedCount,
                    methodContext.AnalysisWarnings.Count);

                _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                    methodContext,
                    status,
                    methodDefinition.CilMethodBody.Instructions.Count,
                    emittedMethodDefinition: methodDefinition));
            }

            //WriteControlFlowGraph(methodContext, Path.Combine(Environment.CurrentDirectory, "MC2IL", "bin", "Debug", "net9.0", "mc2il_out", "cfg"));
        }
        catch (Exception e)
        {
            Interlocked.Increment(ref FailedMethodCount);
            // Known analysis limitations (DecompilerException) get a one-line warning; anything
            // else is an unexpected bug and keeps its (collapsed) stack trace.
            var detail = e is DecompilerException ? e.Message : e.ToCollapsedString();

            if (detail.Length > 1000) // unbounded ldstrs can overflow the 24 bit #US heap offset space
                detail = detail[..1000] + "…";

            if (e is DecompilerException)
                Logger.WarnNewline($"Skipping {methodContext.FullName}: {e.Message}");
            else
                Logger.ErrorNewline($"Decompiling {methodContext.FullName} failed: {detail}");

            methodDefinition.CilMethodBody = new();
            instructions = methodDefinition.CilMethodBody.Instructions;

            var factory = module.CorLibTypeFactory;
            var exceptionCtor = factory.CorLibScope
                .CreateTypeReference("System", "Exception")
                .CreateMemberReference(".ctor", MethodSignature.CreateInstance(factory.Void, [factory.String]));

            instructions.Add(CilOpCodes.Ldstr, detail);
            instructions.Add(CilOpCodes.Newobj, exceptionCtor);
            instructions.Add(CilOpCodes.Throw);

            _recoveryAuditEntries.Add(MethodRecoveryAuditReport.Capture(
                methodContext,
                "AnalysisOrCodegenFailed",
                methodDefinition.CilMethodBody.Instructions.Count,
                detail,
                emittedMethodDefinition: methodDefinition));
        }
        finally
        {
            methodContext.ReleaseAnalysisData();
        }
    }

    public static void WriteControlFlowGraph(MethodAnalysisContext method, string outputPath)
    {
        var graph = method.ControlFlowGraph;

        var sb = new StringBuilder();
        var edges = new List<(int, int)>();

        sb.AppendLine("digraph ControlFlowGraph {");
        sb.AppendLine("    \"label\"=\"Control flow graph\"");

        // no instructions
        graph ??= new ISILControlFlowGraph([]);

        var methodText = $@"{CsFileUtils.GetKeyWordsForMethod(method)} {method.FullNameWithSignature}
parameter locals: {string.Join(", ", method.ParameterLocals)}
parameter operands: {string.Join(", ", method.ParameterOperands)}";

        foreach (var block in graph.Blocks)
        {
            if (block == graph.EntryBlock || block == graph.ExitBlock)
            {
                var isEntry = block == graph.EntryBlock;
                sb.AppendLine($"""
                               	{block.ID} [
                               		"color"="{(isEntry ? "green" : "red")}"
                               		"label"="{(isEntry ? $"Entry ({block.ID})\n{methodText}" : $"Exit ({block.ID})")}"
                               	]
                               """);
            }
            else
            {
                sb.AppendLine($"""
                               	{block.ID} [
                               		"shape"="box"
                               		"label"="{block.ToString().EscapeString().Replace("\\r", "")}"
                               	]
                               """);
            }

            edges.AddRange(block.Successors.Select(b => (block.ID, b.ID)));
        }

        foreach (var edge in edges)
            sb.AppendLine($"    {edge.Item1} -> {edge.Item2}");

        sb.AppendLine("}");

        var type = method.DeclaringType!;
        var assemblyName = MiscUtils.CleanPathElement(type.DeclaringAssembly.CleanAssemblyName);
        var typePath = Path.Combine(type.FullName.Split('.').Select(MiscUtils.CleanPathElement).ToArray());
        var directoryPath = Path.Combine(outputPath, assemblyName, typePath);

        var methodName = MiscUtils.CleanPathElement(method.Name + "_" + string.Join("_",
            method.Parameters.Select(p => MiscUtils.CleanPathElement(p.ParameterType.Name))));
        var path = Path.Combine(directoryPath, methodName) + ".dot";

        if (path.Length > 260)
        {
            path = path[..250];
            path += ".dot";
        }

        var directory = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(directory))
            Directory.CreateDirectory(directory);

        File.WriteAllText(path, sb.ToString());
    }
}
