using MC2IL.Core.Analysis;
using MC2IL.Core.Graphs;
using System;
using System.Linq;
using System.Reflection;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using ReflectionMethodAttributes = System.Reflection.MethodAttributes;
using AsmTypeAttributes = AsmResolver.PE.DotNet.Metadata.Tables.TypeAttributes;
using AsmMethodAttributes = AsmResolver.PE.DotNet.Metadata.Tables.MethodAttributes;
using MC2IL.Core.ISIL;
using MC2IL.Core.Model.Contexts;
using NUnit.Framework;
using System.Linq;

namespace MC2IL.Core.Tests.Analysis;

public class ArmV7ClassInitThunkRecoveryTests
{
    private ApplicationAnalysisContext _context = null!;
    private AssemblyAnalysisContext _assembly = null!;
    private RuntimeClassTypeAnalysisContext _runtimeClass = null!;

    [SetUp]
    public void SetUp()
    {
        MC2ILApi.ResetInternalState();
        _context = TestGameLoader.LoadSimple2022Game();
        _assembly = _context.Assemblies[0];
        var representedType = _context.Assemblies
            .SelectMany(assembly => assembly.Types)
            .First(type => !type.IsValueType);
        _runtimeClass = new RuntimeClassTypeAnalysisContext(representedType, _assembly);
    }

    [Test]
    public void DoesNotApplyPinnedUnity2018ClassInitFingerprintToLaterMetadata()
    {
        Assert.That(MetadataInitGuardRemover.IsVerifiedArmV7ClassInitHelperTarget(
            _context, 0x00775150), Is.False);
    }

    [Test]
    public void RewritesPinnedClassInitToManagedRunClassConstructor()
    {
        var klass = new LocalVariable("klass", new Register(null, "r0"), _runtimeClass);
        var result = new LocalVariable("rawReturn", new Register(null, "r0"));
        var call = new Instruction(12, OpCode.Call,
            new Immediate(0x00775150),
            result, klass,
            new LocalVariable("staleR1", new Register(null, "r1")),
            new Immediate(3),
            new LocalVariable("staleStack", new Register(null, "stack_4")));

        Assert.That(MetadataResolver.TryRewriteArmV7ClassInitCall(call, _context), Is.True);
        Assert.That(call.OpCode, Is.EqualTo(OpCode.CallVoid));
        Assert.That(call.Operands, Has.Count.EqualTo(2));
        Assert.That(call.Operands[0], Is.TypeOf<MethodAnalysisContext>());
        var target = (MethodAnalysisContext)call.Operands[0];
        Assert.That(target.FullName, Is.EqualTo(
            "System.Runtime.CompilerServices.RuntimeHelpers::RunClassConstructor"));
        Assert.That(call.Operands[1], Is.SameAs(_runtimeClass.RepresentedType));
    }

    [Test]
    public void RejectsClassInitRewriteWhenClassPointerIsNotProven()
    {
        var ordinaryObject = new LocalVariable("ordinaryObject",
            new Register(null, "r0"), _context.SystemTypes.SystemObjectType);
        var call = new Instruction(14, OpCode.CallVoid,
            new Immediate(0x00775150), ordinaryObject, new Immediate(1));

        Assert.That(MetadataResolver.TryRewriteArmV7ClassInitCall(call, _context), Is.False);
        Assert.That(call.Operands, Has.Count.EqualTo(3));
        Assert.That(call.Operands[0], Is.TypeOf<Immediate>());
    }

    [Test]
    public void EmitsRuntimeTypeHandleAndManagedRunClassConstructorCall()
    {
        var runClassConstructor = _context.GetAssemblyByName("mscorlib")!
            .GetTypeByFullName("System.Runtime.CompilerServices.RuntimeHelpers")!
            .Methods.Single(method => method.Name == "RunClassConstructor"
                && method.IsStatic
                && method.Parameters.Count == 1
                && method.Parameters[0].ParameterType.FullName == "System.RuntimeTypeHandle"
                && method.ReturnType.FullName == "System.Void");
        var represented = _runtimeClass.RepresentedType;
        var caller = new InjectedMethodAnalysisContext(
            _context.SystemTypes.SystemObjectType,
            "ClassInitSemantics",
            _context.SystemTypes.SystemVoidType,
            ReflectionMethodAttributes.Public | ReflectionMethodAttributes.Static,
            []);
        caller.ControlFlowGraph = new ISILControlFlowGraph([
            new Instruction(0, OpCode.CallVoid, runClassConstructor, represented),
            new Instruction(1, OpCode.Return)
        ]);
        caller.Locals = [];
        caller.ParameterLocals = [];
        caller.AnalysisWarnings = [];

        var module = new ModuleDefinition("ClassInitSemantics.dll",
            new AssemblyReference("mscorlib", new Version(4, 0, 0, 0)));
        var owner = new TypeDefinition("Tests", "ClassInitSemantics",
            AsmTypeAttributes.Public | AsmTypeAttributes.Class);
        module.TopLevelTypes.Add(owner);
        var method = new MethodDefinition("ClassInitSemantics",
            AsmMethodAttributes.Public | AsmMethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        owner.Methods.Add(method);

        IlGenerator.GenerateIl(caller, method);

        var emitted = method.CilMethodBody!.Instructions;
        Assert.That(emitted.Any(instruction => instruction.OpCode == CilOpCodes.Ldtoken), Is.True,
            "The class-init intrinsic must materialize the exact managed RuntimeTypeHandle.");
        Assert.That(emitted.Any(instruction => instruction.OpCode == CilOpCodes.Call
            && instruction.Operand?.ToString()?.Contains("RunClassConstructor", StringComparison.Ordinal) == true),
            Is.True, "The emitted managed IL must invoke RuntimeHelpers.RunClassConstructor.");
        Assert.That(emitted.Any(instruction => instruction.OpCode == CilOpCodes.Ldstr
            && instruction.Operand?.ToString()?.Contains("Unknown call target operand", StringComparison.Ordinal) == true),
            Is.False, "Class initialization must not degrade to an unresolved-call diagnostic.");
        Assert.That(method.CilMethodBody.ComputeMaxStack(), Is.GreaterThanOrEqualTo(1));
    }

}
