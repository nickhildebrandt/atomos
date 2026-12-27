# version-passed-over

**A version the publication store keeps was passed over: its generation
does not read.** · Category: the run · Kind:
[operational](README.md#four-kinds) -- said with the publication, never
acknowledged: it is about one version the store keeps, not about the
configuration.

## What it says

`atomos publish` reads every version its store keeps beside the machine's
keys ([decision
0098](../decisions/0098-versions-pushed-without-a-management-server.md)) to
plan the pushes that bring the machine to the version published: each
version's generation decides which versions are barriers. A version kept
under its own name, whose record names it, carries no generation that
reads -- its record holds no `base-files`, the package atomos's release is
read from while images are laid from Debian, or holds it at a version that
is no release. The warning names the version's directory and what was
read.

## Why it is said

Where a version stands among the generations is known only from its
record. One that does not read can be neither pushed nor taken for a
barrier, and no prune takes it away; passing it over in silence would
leave a version in the store that no publication uses, and a barrier the
chain does not know of. So the publication goes on without it and says so
each time.

## What to do

Take the version's directory away, and publish a build of the version
again, so that its record says its generation as every build of this
atomos writes it.
