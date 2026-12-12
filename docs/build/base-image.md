# The base image

*Transitional: what this page describes is what runs today. It is decided
that the base comes from atomos's own extractor instead -- the lock list's
essential and required packages, fetched, verified and installed by dpkg like
every other package, with no registry and no apt on an OS image's build path
([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md),
roadmap M15.28). The registry client stays for container images.*

Every build starts from a Debian root filesystem pulled from a registry, and
**it is always `debian:trixie-slim`** ([§12c](../../CONTRIBUTING.md), round
15's 3.5, [decision 0044](../decisions/0044-one-debian-trixie.md)): the one Debian
this atomos builds on, by its name -- not `stable`, which is another Debian the
day Debian releases one. Neither the distribution nor the release is
configurable, and a new Debian is a port and a new atomos. The codename is read
back out of the image, and an image of another Debian is refused, naming both
([the schema](../schema/README.md#which-debian-and-how-much-of-it)).

## Naming it

`debian:trixie-slim` is three things
written as one: a registry, a repository inside it, and a version, of which two
are usually left out. `debian` means
`registry-1.docker.io/library/debian:latest`, and every part of that expansion is
a convention rather than a rule, including that a colon after the last slash is a
tag while one before it is a port.

So a reference is expanded once, and everything afterwards works with the
parts. A string that is passed around and re-split gets split differently in
two places eventually.

A **digest** pins content and a **tag** does not, which is why a build's
manifest records the first. Today nothing pins the base image between
builds: what `trixie-slim` means is asked every time, because Debian
rebuilding it is how security updates in the base arrive. That ends with the
lock list (§13): the base becomes packages the list pins, raised when the
daily check finds a security update, and a build takes exactly what the list
names.

Nor does a build wait for that. The image is rebuilt on its maintainers'
schedule, the archive on Debian's, and a security update published between the
two would reach every package but the base image's own. So the first package
step of every build upgrades the base image's packages to the versions the
archive's verified indexes name, before anything else is installed
([Q-284](../QUESTIONS.md), [the apt module](../modules/apt.md)), and is kept
under the archive's state like every package step
([the cache](cache.md#what-it-is-stored-under)); the record names each package
it upgraded, from the base image's version to the image's
([the manifest](manifest.md)).

## The conversation with a registry

1. Ask for the manifest without credentials.
2. The registry answers `401` with a header naming where tokens come from.
3. Ask there, using the parameters it gave.
4. Ask again, with the token.

Following the registry's own challenge rather than hard-coding Docker Hub's
token endpoint is what makes one client work against Docker Hub, GitHub's
registry, Quay, and one somebody runs themselves.

A `401` is the **first half of the conversation**, not a failure. The HTTP
client has to be told that, or the headers naming where to get a token never
arrive and every anonymous pull ends as "authentication atomos cannot provide".

The first half says only where tokens come from, which a registry says the same
way every time — and Docker Hub's registry is a hundred milliseconds away from
a build machine in Europe, three round trips for a refusal. So where the tokens
came from is kept in the cache, per registry and repository, and the next build
starts at step 3. An address that no longer gives a token the registry takes is
a refused request, and the conversation goes on from step 2 as it would have.
What is kept is the address the registry hands to anybody who asks; never the
token.

Trust comes from the machine's own certificate store, not a bundle compiled
into the binary: a vendored list ages on its own schedule, while the operator's
store is what they maintain and what every other tool on the machine honours.

The token is kept for the life of the pull and written nowhere — including out
of the debug rendering, because a debug line ends up in a log and a log ends up
somewhere.

## When the registry does not answer

Each part of the conversation has a bound of its own, chosen rather than
inherited from a library: ten seconds to look up a name and to connect (TLS
included), thirty for the registry to start answering, and for the body as long
as it takes at 128 KiB a second for as much as may come — never less than
thirty seconds. A layer of thirty megabytes over a slow line gets four minutes;
a registry behind a firewall that drops connections fails the build after ten
seconds rather than sixty, and the message says which part stopped, after how
long, and what that usually means.

## Index, then manifest

Asking for an image gives back one of two documents, and which one is not the
caller's choice: an **index** listing the same image for several machines, or a
**manifest** listing the layers of one of them. The media type is read rather
than guessed, because an index has no `layers` and treating it as a manifest
produces a message about a missing field instead of about the wrong document.

Both the OCI and the older Docker spellings are accepted, and neither is
preferred; they differ in their media types and in nothing this needs.

An image with nothing for this machine **lists what it does have**, because the
next question a person asks is whether to look elsewhere.

## Verification is not optional

Every blob a registry serves is named by the digest of its contents, which
makes verification cheap and makes skipping it invisible. So there is no way to
ask for a blob without it: the only function that hands back bytes is the one
that has already checked them.

A registry is a third party, a mirror is a fourth, and the base image is the
root of everything the build produces. An unverified layer is arbitrary code in
the image, delivered over a connection somebody else terminates.

The refusal deliberately says nothing about what the bytes *are*. Printing the
digest of unverified bytes invites somebody to trust it.

## What is kept between builds

Everything addressed by a digest is kept in the build machine's store of blobs,
because a digest names content and content does not move: **the layers, and the
manifest an index names for this machine**. Each is checked against its digest
on the way out of the store as well as on the way in from the registry, so a
damaged entry is a miss and never an image.

The **folded tree** is kept too, once it has been made — in the store of step
results rather than beside the layers, because it is atomos's own derived output
and not a download ([Q-076](../QUESTIONS.md)). Nobody else names a digest for it,
so it is checked against the hash atomos noted when it kept it, every path goes
back in through the same checks as any restored layer, the whole tree then goes
through the same door a fresh fold comes in by — nothing below a file or a link,
every hard link naming a file that is there — and an empty tree is a miss. Its key is the manifest's digest together with a number computed from the
source that folds it, so neither a moved tag nor a change to the folding is
served an old tree. A warm build therefore neither unpacks nor folds a layer
([measurement 0011](../measurements/0011-the-kept-base-tree.md)).

What a **tag** means is asked every time, because a tag can move and that is
the question a build has to ask afresh ([§13](../../CONTRIBUTING.md)) — but it is
asked with a `HEAD`, whose headers carry the digest of what the tag names. A
registry counts every manifest it serves against how often an address may pull,
and Docker Hub's anonymous allowance is a few dozen an hour; it does not count
a `HEAD`. What the digest names is kept like a layer, so a warm build is two
requests — the token and the `HEAD` — fetches no manifest at all when the tag
has not moved, and spends none of the allowance
([measurement 0010](../measurements/0010-the-manifest-by-digest.md)). The first
build on a machine asks for the challenge too, and a registry that does not say
the digest in its headers is asked for the index by tag, as before.

## A layer is read as data

A layer is a gzip-compressed tar, and applying several in order is what makes a
root filesystem. atomos reads one and hands back what it contains; it writes
nothing. Layers that unpack to more than two gigabytes together are refused —
Debian's slim image unpacks to about eighty megabytes, and a few kilobytes of
gzip can unpack to more than a machine has — and so are layers that together
are more than that to fetch, by the sizes the manifest gives, before they are
fetched: gzip's header comments and empty members are bytes that unpack to
nothing, and would otherwise be a download nothing bounded. Nothing is asked for
compressed on the wire either: what a size limit counts is then what arrives,
not what it unpacks to.

That separation is the point rather than tidiness. Running unprivileged, no
process here can give a file to `root` — but the [squashfs writer](../output/squashfs.md)
takes ownership as an **argument**, so a build that never applies ownership to
a filesystem can still put it in the image. An unpacker that wrote files would
have had to choose.

| In the layer | What comes back |
| --- | --- |
| A file, directory, symlink or hard link | Its path, kind, mode, owner and extended attributes |
| `.wh.<name>` | *That path is gone* — not a file called `.wh.name` |
| `.wh..wh..opq` | *This directory is emptied* — the directory stays, its contents do not |
| A device node, socket or named pipe | Refused, by name. The build sandbox cannot create one and the packer cannot describe one, so an image would otherwise be quietly missing it |

Extended attributes are kept. A base image ships capabilities on binaries, and
an image that dropped them would fail at runtime in a way nothing in the build
could explain. The folded tree keeps the ones an image carries — a file's
capabilities and the `user.` namespace — and none on a link: exactly what a
step through the [build sandbox](sandbox.md) hands back, so that whether a
package step ran does not decide an image's attributes.

## Folding them together

An image is not its layers — it is what is left after each has been applied
over the one before. A removal takes the path *and everything under it*,
because a directory left half-removed is a tree nothing can reach. Emptying
`var/log` must not take `var/logrotate` with it, which a prefix match on the
name would.

This happens in memory, whole, which is deliberate and is the first thing to
revisit if a base image ever grows enough to notice
([Q-029](../QUESTIONS.md)).

## What the base image brings that is not a description of a system

`debian:trixie-slim` ships an `/etc/resolv.conf` naming Cloudflare's resolvers.
For somebody running a container that is a convenience; for an image this
project builds it is a third party's resolver on every machine, asked for every
name, with nothing in the configuration saying so — and Q-035 is explicit that
where a machine asks is the operator's decision and never a default.

So the file is **emptied** as the layers become a tree. Emptied rather than
removed, because emptied is what glibc reads as "ask the local machine" — and
the programs the [sandbox](sandbox.md) runs reach no network to ask anyway.
What finally belongs in it is the network phase's ([Q-053](../QUESTIONS.md)).

This is the only such file today. The list is in the code beside the folding,
because the next one will be found the same way this one was: by asking what an
image carries that nobody put there.

## Related

- [The plan](plan.md) — what runs against the tree this produces
- [The squashfs image](../output/squashfs.md) — where it ends up
