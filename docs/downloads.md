# What atomos downloads

Every place atomos's own code fetches something over the network: what, from
where, how it is checked, and where it is kept. Asked for by the owner with
[Q-237](QUESTIONS.md#settled); kept current with the code -- a new download is a
new row here.

**One client does it all**: [`atomos-https`](../CONTRIBUTING.md#5-workspace-and-dependency-direction),
`ureq` with OpenSSL's TLS, the machine's own trust store under `/etc/ssl/certs`,
TLS 1.2 at the least, the host name checked. No list of roots is compiled in.

The cache is `--cache`, or `$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos`.

## On the build machine: `atomos build`, and `atomos test`, which builds too

| What | From | Checked by | Kept | When |
| --- | --- | --- | --- | --- |
| The base image every build starts from, `debian:trixie-slim`: its manifest, its layers, its configuration | `https://registry-1.docker.io/v2/library/debian/...`, the name fixed in the code; a token, anonymous, from the address the registry's `401` names | TLS. The tag's digest is the registry's own answer and nothing signs it; every manifest and layer is then held to its sha256 and its size, again when read back from the cache. At most 4 MiB a manifest, 2 GiB unpacked | `blobs/` by digest; the unpacked tree under `steps/` | Every build asks the tag's digest; layers only when the cache has not got them |
| Debian's three `InRelease` files: the state of the archive | `http://deb.debian.org/debian/dists/<suite>/InRelease`, `...-updates`, and `http://deb.debian.org/debian-security/dists/<suite>-security/InRelease` -- **plain HTTP**, as apt asks it | The OpenPGP signature, against `debian-archive-keyring.pgp` **read out of the base image**, by atomos's own reader with OpenSSL's cryptography; its date not in the future, its `Valid-Until` not passed | The state under `steps/` -- a later build that cannot reach the archive uses it, and says so loudly; the files under `packages/lists/` | Only when a step installs packages |
| Debian's package lists, `Packages.xz`, each component | `http://deb.debian.org/.../by-hash/SHA256/<hash>` | The exact size and sha256 the signed `InRelease` names, compressed and unpacked | `steps/`, and `packages/lists/` for apt | As above |
| Each `.deb` apt wants | `http://deb.debian.org/debian[-security]/pool/...`, fetched by the build for apt, several at once: apt itself has no network | The address has to be one a checked list names; then its exact size and its sha256 from that list | `packages/pool/` by its sha256, every build's and every project's, handed to apt in the build's own archives ([the packages](build/packages.md)) | Each step that installs, for what the pool has not got |
| `busybox-static`, for the rescue shell | `http://deb.debian.org/.../pool/...` | sha256 from the checked list; a static x86-64 program | `steps/` | Every build; a failure is a warning |
| OpenZFS's release, for a machine with a pool ([zfs](modules/zfs.md)): its list of checksums, then its tarball | `https://github.com/openzfs/zfs/releases/download/zfs-<version>/zfs-<version>.sha256.asc`, and `zfs-<version>.tar.gz` beside it -- the version pinned in the code | TLS; the list, at most 64 KiB, by its OpenPGP signature against the release key atomos carries, held to the fingerprint it pins, by atomos's own reader; the list has to name the tarball with the SHA-256 the code pins; the tarball held to that SHA-256 and to its size | `blobs/` by its sha256 | Only when the step builds -- a kernel or a compiler it has no result for -- and the tarball is not kept |

**Why plain HTTP is enough for the archive, and what it rests on.** Every byte
from `deb.debian.org` is held to a hash the signed `InRelease` names, so the
connection need not be trusted. The signature is checked against the keyring
**inside the base image** -- and the base image is trusted by TLS to Docker Hub
alone, as nothing signs it. That one TLS connection is the root of the chain.

**DNS questions, no download.** `atomos validate` asks each `dns.upstream`
resolver one question, to warn where one does not answer. The answer decides
nothing but a warning.

## On the machine built: `atomos-dyndns`

| What | From | Checked by | When |
| --- | --- | --- | --- |
| The provider's dyndns2 update | `<server>?hostname=<domain>&myip=<address>`, the configuration's address, which has to be `https://` | TLS, the image's own trust store; the account's password from the keyring, never in a file | When the public address changes |
| The public address, behind somebody else's NAT | `address_from`, which has to be `https://`; at most 1 KiB, an IPv4 address | TLS, as above | Every `every`, five minutes unless written |
| The update of an RFC 2136 server | DNS over TCP to the server's port 53 | Signed with TSIG (HMAC-SHA256), the answer checked. The question that finds the zone first is not signed | When the public address changes |

## What the machine runs, which atomos configures and does not fetch with

- **chrony** keeps the time from PTB's and Netnod's servers over NTS, or the
  configuration's `time.servers`, over NTS as well: never plain NTP (Q-243).
- **The kiosk's browser** loads the page the configuration names; its updates,
  Safe Browsing and every call home are switched off.
- **NetworkManager**'s connectivity check is switched off.
- **apt** has its sources written on the machine, and nothing runs it there.

Nothing else on the machine reaches the network: not the keyring, not
`atomos-init`, not the installer.

## Tests

The network tests (`--features network`) fetch the base image and Debian
packages as a build does; the acceptance tests (`--features qemu`) build in
full and share one cache of downloads. The pipeline's dependency checks
fetch their advisory databases. Everything else talks to servers on the
machine's own loopback.

The `distros` stage, run by name before a stable release and when the
part of atomos that meets the build machine changes, boots the cloud
image of each other distribution a build machine may be
(`ci/distros.sh`): Ubuntu 24.04 from
`cloud-images.ubuntu.com`, Fedora 43 from `download.fedoraproject.org`.
It fetches none of them: each is put in place once, by hand, with the
command the stage names, and held to the SHA-256 pinned in the script,
which is the one the project's signed checksum list gives. In the machines
it boots, the package test fetches Debian's packages as a build does;
Debian's static busybox, which the sandbox's tests run, is copied in from
the build machine.
