# resolver-silent-from-here

**A resolver did not answer the machine the check ran on.** · Category:
the run · Kind: [information](README.md#four-kinds) -- said as a note,
never acknowledged: it is about the machine `validate` ran on, not about
the configuration.

## What it says

`atomos validate` asked each resolver in `dns.upstream` about the root
servers, all of them at once and each for a second and a half, and one did
not answer from the machine it ran on. Said once for each, at its line:

```text
note[resolver-silent-from-here]: 192.0.2.1 did not answer from this machine: the machine that boots this image is on a different network than the one that built it, so this is worth knowing and not worth stopping for. The image claims it can reach this resolver, and that claim is checked on the machine itself
```

An address that is no address is not this note: the check of the file
refuses it.

## Why it is said

The machine that boots the image is on another network than the one that
checks or builds it, and a resolver that answers there may not answer
here -- one inside the site's network, one a firewall on the way lets
through for the machine alone. Refusing would refuse a correct file; saying
nothing would hide a resolver misspelt or gone. The image claims it can
reach each resolver, and that claim is asked on the machine itself, where
the answer means something.

## What to do

Where the machine is meant to reach the resolver from a network this one
is not on, nothing. Otherwise read the address against the resolver's own
documentation: a resolver that answers from nowhere answers the machine
neither.
