# Images from a registry

**No image atomos builds starts from a foreign base image** (Q-375, Q-400):
an image's root, and a build environment's, are laid from Debian's packages
([the packages](packages.md#5-the-root-and-the-order-dpkg-installs-in)),
and atomos's own service images rest on a base layer atomos lays itself
([below](#the-image-store-at-every-site)).
Until 2026-12-13 every build started from `debian:trixie-slim`; [measurement
0091](../measurements/0091-a-root-from-debians-packages.md) says what that
image carried without saying so.

What stays is the registry client (`atomos-oci`), for the images atomos
takes from a registry and the ones it makes: a foreign image a configuration
names, taken by digest only, and a container image atomos builds (Q-377).
This page is how it names, asks, verifies and keeps them.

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

A **digest** pins content and a **tag** does not, which is why what a build
records is the first, and why a foreign image is taken by digest only.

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

A registry is a third party, a mirror is a fourth, and an image is code that
runs on the machine. An unverified layer is arbitrary code in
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
Debian's slim image unpacked to about eighty megabytes, and a few kilobytes of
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

Extended attributes are kept. An image ships capabilities on binaries, and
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
revisit if an image ever grows enough to notice
([Q-029](../QUESTIONS.md)).

## The image store at every site

What this page fetches reaches the machines that run it in one of two
ways, decided by whom the image belongs to ([decision
0371](../decisions/0371-the-image-store.md); the owner, 2026-12-25 08:59
and 09:11, and 2026-12-26 21:06, Q-709). Neither is built yet; the rows
say what is planned.

**The Management Plane's images travel with the system.** atomos's own
services and the makers' images the plane runs -- k3s's pause image,
CloudNativePG with its PostgreSQL, the telemetry stores, Grafana, and
KubeVirt and CDI where a project declares virtual machines -- are pinned
in atomos's code, fetched and checked by the build, and laid in the system
slot as plain-tar OCI image-layout archives under
`/usr/lib/atomos/containers`, one per unit that changes together, each
named by its content's digest (roadmap M5.205). They sit under the slot's
verity, change only with an update, and fall back with it: k3s imports
them at its start, before any pod, and a fallback imports what its own
slot names. A machine carries only the archives of what it may run.
atomos's own services are two layers: one base of atomos's own build --
glibc, OpenSSL, the libraries the services link and the CA certificates,
taken from the recipes' outputs as the system's layer zero -- shared by
every service of a release, and the service's own layer (M15.132).

**A person's images come through the site's image store.** An image enters
a project only by a workload naming it, from a registry or from the
container tool of the computer that builds; a person's own software comes
only so, as a finished image, and atomos never builds it from source. The
build service resolves the tag once, pins the digest in the lock list,
fetches each blob by digest as this page describes, checks the maker's
signature under the roots atomos carries, holds a new digest in
quarantine, reads its inventory for the advisory step and lists it in the
release (M5.206, M4.199). Before a wave the release's digests are copied
into the image store of every site that runs them (M5.201):

- the store is the site relay's OCI distribution endpoint, read-only,
  over mutual TLS, at every site with k3s, a one-machine site included
  (M5.200);
- only the site's k3s nodes read it, by their machine identity's role and
  site; only the pre-staging writes it; it is never exposed to people and
  nobody pushes into it;
- it is a cache: its blobs lie in a site-local bucket of atomos's S3, kept
  through the one write-once store of atomos-ledger, and what is kept
  against a source that vanishes is the build service's copy, in the
  project's backup (M5.202);
- containerd on every node of the site is mirrored to it for every
  registry, with no way to the upstream registry and no egress for pulls.

Every image is held to the signed release twice: by an admission policy
at the cluster's API (M5.203), and by a check of atomos's own on every
node when a container is created, which needs neither the API nor the
network and stops every creation where it is missing (M5.204). Nothing of
it is configured: a person names the image, and `atomos validate` prints
the rest as consequences.

## Related

- [The packages](packages.md) — where an image's root comes from instead
- [The squashfs image](../output/squashfs.md) — where it ends up
