using System.Collections.Generic;
using MC2IL.Core.Analysis;
using MC2IL.Core.ISIL;
using NUnit.Framework;

namespace MC2IL.Core.Tests.Analysis;

public class LocalVariablesParameterTests
{
    [Test]
    public void MaterializesImplicitThisWhenIncomingReceiverWasNeverRead()
    {
        var locals = new List<LocalVariable>();

        var receiver = LocalVariables.EnsureThisParameterLocal(
            locals, new Register(0, "R0"));

        Assert.That(locals, Has.Count.EqualTo(1));
        Assert.That(receiver, Is.SameAs(locals[0]));
        Assert.That(receiver.Name, Is.EqualTo("this"));
        Assert.That(receiver.IsThis, Is.True);
        Assert.That(receiver.Register.Number, Is.EqualTo(0));
        Assert.That(receiver.Register.Name, Is.EqualTo("R0"));
        Assert.That(receiver.Register.Version, Is.EqualTo(-1));
    }

    [Test]
    public void ReusesExistingIncomingThisLocalWithoutDuplicatingIt()
    {
        var existing = new LocalVariable("v0", new Register(0, "R0"));
        var locals = new List<LocalVariable> { existing };

        var receiver = LocalVariables.EnsureThisParameterLocal(
            locals, new Register(0, "R0"));

        Assert.That(locals, Has.Count.EqualTo(1));
        Assert.That(receiver, Is.SameAs(existing));
        Assert.That(receiver.Name, Is.EqualTo("this"));
        Assert.That(receiver.IsThis, Is.True);
    }
}
