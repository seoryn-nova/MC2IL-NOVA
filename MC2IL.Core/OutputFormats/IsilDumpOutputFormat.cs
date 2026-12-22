using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using MC2IL.Core.Api;
using MC2IL.Core.Extensions;
using MC2IL.Core.Logging;
using MC2IL.Core.Model.Contexts;
using MC2IL.Core.Utils;

namespace MC2IL.Core.OutputFormats;

public class IsilDumpOutputFormat : MC2ILOutputFormat
{
    public override string OutputFormatId => "isil";
    public override string OutputFormatName => "ISIL Dump";

    public override void DoOutput(ApplicationAnalysisContext context, string outputRoot)
    {
        outputRoot = Path.Combine(outputRoot, "IsilDump");
        var recoveryScope = context.RecoveryScope;

        // A scoped dump must not silently expand into a full-game analysis. Resolve
        // the selected methods once per type and skip every type outside the scope.
        var selectedTypes = context.Assemblies
            .SelectMany(assembly => assembly.Types.Select(type => (Assembly: assembly, Type: type)))
            .Where(item => item.Type is not InjectedTypeAnalysisContext)
            .Select(item => new
            {
                item.Assembly,
                item.Type,
                Methods = item.Type.Methods
                    .Where(method => method is not InjectedMethodAnalysisContext
                        && (recoveryScope == null || recoveryScope.Includes(method)))
                    .ToArray()
            })
            .Where(item => item.Methods.Length > 0)
            .ToArray();

        var numTypes = selectedTypes.Length;
        for (var typeIndex = 0; typeIndex < selectedTypes.Length; typeIndex++)
        {
            var item = selectedTypes[typeIndex];
            var type = item.Type;
            var assemblyNameClean = item.Assembly.CleanAssemblyName;
            Logger.InfoNewline(
                $"Processing selected type {typeIndex + 1} of {numTypes}: {item.Assembly.Name}/{type.FullName}",
                "IsilOutputFormat");

            var typeDump = new StringBuilder();
            typeDump.Append("Type: ").AppendLine(type.Definition!.FullName).AppendLine();

            foreach (var method in item.Methods)
            {
                typeDump.Append("Method: ").AppendLine(method.Definition!.HumanReadableSignature).AppendLine();
                typeDump.Append("Native pointer: 0x").AppendLine(method.UnderlyingPointer.ToString("X8"));
                typeDump.Append("Raw machine-code bytes: ").AppendLine(method.RawBytes.Length.ToString());
                try
                {
                    typeDump.AppendLine("Disassembly:");
                    typeDump.Append('\t').AppendLine(
                        context.InstructionSet.PrintAssembly(method).Replace("\n", "\n\t"));

                    typeDump.AppendLine().AppendLine("ISIL:");
                    method.Analyze();

                    if (method.ConvertedIsil == null || method.ConvertedIsil.Count == 0)
                    {
                        typeDump.AppendLine("No ISIL was generated");
                    }
                    else
                    {
                        foreach (var isilInsn in method.ConvertedIsil)
                            typeDump.Append('\t').Append(isilInsn).AppendLine();
                    }

                    if (method.AnalysisWarnings.Count > 0)
                    {
                        typeDump.AppendLine().AppendLine("Analysis warnings:");
                        foreach (var warning in method.AnalysisWarnings)
                            typeDump.Append('\t').AppendLine(warning);
                    }

                    typeDump.AppendLine();
                }
                catch (Exception e)
                {
                    typeDump.Append("Method threw an exception while analyzing - ")
                        .AppendLine(e.ToString()).AppendLine();
                }
                finally
                {
                    method.ReleaseAnalysisData();
                }
            }

            WriteTypeDump(outputRoot, type, typeDump.ToString(), assemblyNameClean);
        }
    }

    private static string GetFilePathForType(string outputRoot, TypeAnalysisContext type, string assemblyNameClean)
    {
        //Get root assembly directory
        var assemblyDir = Path.Combine(outputRoot, assemblyNameClean);

        //If type is nested, we should use namespace of ultimate declaring type, which could be an arbitrary depth
        //E.g. rewired has a type Rewired.Data.Mapping.HardwareJoystickMap, which contains a nested class Platform_Linux_Base, which contains MatchingCriteria, which contains ElementCount.
        var ultimateDeclaringType = type;
        while (ultimateDeclaringType.DeclaringType != null)
            ultimateDeclaringType = ultimateDeclaringType.DeclaringType;

        var namespaceSplit = ultimateDeclaringType.Namespace!.Split('.');
        namespaceSplit = namespaceSplit
            .Peek(n => MiscUtils.InvalidPathChars.ForEach(c => n = n.Replace(c, '_')))
            .Select(n => MiscUtils.InvalidPathElements.Contains(n) ? $"__illegalwin32name_{n}__" : n)
            .ToArray();

        //Ok so we have the namespace directory. Now we need to join all the declaring type hierarchy together for a filename.
        var declaringTypeHierarchy = new List<string>();
        var declaringType = type.DeclaringType;
        while (declaringType != null)
        {
            declaringTypeHierarchy.Add(declaringType.Name!);
            declaringType = declaringType.DeclaringType;
        }

        //Reverse so we have top-level type first.
        declaringTypeHierarchy.Reverse();

        //Join the hierarchy together with _NestedType_ separators
        string filename;
        if (declaringTypeHierarchy.Count > 0)
            filename = $"{string.Join("_NestedType_", declaringTypeHierarchy)}_NestedType_{type.Name}.txt";
        else
            filename = $"{type.Name}.txt";

        //Get directory from assembly root + namespace
        var directory = Path.Combine(namespaceSplit.Prepend(assemblyDir).ToArray());
        if (!Directory.Exists(directory))
            Directory.CreateDirectory(directory);

        //Clean up the filename
        MiscUtils.InvalidPathChars.ForEach(c => filename = filename.Replace(c, '_'));

        //Combine the directory and filename
        return Path.Combine(directory, filename);
    }

    private static void WriteTypeDump(string outputRoot, TypeAnalysisContext type, string typeDump, string assemblyNameClean)
    {
        var file = GetFilePathForType(outputRoot, type, assemblyNameClean);
        File.WriteAllText(file, typeDump);
    }
}
