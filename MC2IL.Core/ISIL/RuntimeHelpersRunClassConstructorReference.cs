namespace MC2IL.Core.ISIL;

/// <summary>
/// Explicit managed lowering target for the verified IL2CPP class-init helper.
/// This is emitted as an external CLR MemberReference, not as a synthetic method
/// definition in the reconstructed mscorlib assembly.
/// </summary>
internal sealed class RuntimeHelpersRunClassConstructorReference : IOperand
{
    internal static readonly RuntimeHelpersRunClassConstructorReference Instance = new();

    private RuntimeHelpersRunClassConstructorReference()
    {
    }

    public override string ToString() =>
        "System.Runtime.CompilerServices.RuntimeHelpers.RunClassConstructor(System.RuntimeTypeHandle)";
}
