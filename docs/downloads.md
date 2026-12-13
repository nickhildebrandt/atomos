# What atomos downloads

Every place atomos's own code fetches something over the network: what, from
where, how it is checked, and where it is kept. Asked for by the owner with
[Q-237](QUESTIONS.md#settled); kept current with the code -- a new download is a
new row here.

**One client does it all**: [`atomos-https`](../CONTRIBUTING.md#5-workspace-and-dependency-direction),
`ureq` with OpenSSL's TLS, the machine's own trust store, TLS 1.2 at the
least, the host name checked. No list of roots is compiled in. The store is
found by `atomos-https` itself, the same for every build of `atomos` -- the
static one of [decision 0045](decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md)
too, whose compiled-in OpenSSL would look under `/usr/local/ssl`:

- **the file** `SSL_CERT_FILE` names, or else the first there of
  `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu),
  `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL), `/etc/ssl/ca-bundle.pem`
  (openSUSE) and `/etc/ssl/cert.pem` (Alpine), read whole;
- **the directories** `SSL_CERT_DIR` names, colons apart, or else
  `/etc/ssl/certs` where it holds hashed certificates, looked in when a root
  is needed -- a root added and rehashed later is found.

Each variable replaces its half alone, as in OpenSSL; neither is read by a
program running with raised privileges (`AT_SECURE`). A store that yields no
root -- a variable naming a file or a directory that is not there, a file
with no certificate, a directory with no hashed one, or a machine with none
of these -- is refused, naming it, the variable and the remedy. Only the
roots are decided so: OpenSSL's other policy (`MinProtocol`, `CipherString`)
comes from the configuration file the linked OpenSSL reads, Debian's
`/etc/ssl/openssl.cnf` for Debian's libssl; a compiled-in OpenSSL reads none
of the distribution's.

The cache is `--cache`, or `$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos`.

## On the build machine: `atomos build`, and `atomos test`, which builds too

| What | From | Checked by | Kept | When |
| --- | --- | --- | --- | --- |
| Debian's three `InRelease` files: the state of the archive | `http://deb.debian.org/debian/dists/<suite>/InRelease`, `...-updates`, and `http://deb.debian.org/debian-security/dists/<suite>-security/InRelease` -- **plain HTTP**, as apt asks it | The OpenPGP signature, against `debian-archive-keyring.pgp` **as atomos carries it**, by atomos's own reader with OpenSSL's cryptography; its date not in the future, its `Valid-Until` not passed | The state under `steps/` -- a later build that cannot reach the archive uses it, and says so loudly | Only when a step installs packages |
| Debian's package lists, `Packages.xz`, each component | `http://deb.debian.org/.../by-hash/SHA256/<hash>` | The exact size and sha256 the signed `InRelease` names, compressed and unpacked | `steps/`, as the table the extractor resolves from | As above |
| Each `.deb` an image installs, the root's among them | `http://deb.debian.org/debian[-security]/pool/...`, fetched by the build, several at once: dpkg itself has no network | The address has to be one a checked list names; then its exact size and its sha256 from that list | `packages/pool/` by its sha256, every build's and every project's, handed to dpkg as a copy of the build's own ([the packages](build/packages.md)) | Each step that installs, for what the pool has not got |
| `busybox-static`, for the rescue shell | `http://deb.debian.org/.../pool/...` | sha256 from the checked list; a static x86-64 program | `steps/` | Every build; a failure is a warning |
| OpenZFS's release, for a machine with a pool ([zfs](modules/zfs.md)): its list of checksums, then its tarball | `https://github.com/openzfs/zfs/releases/download/zfs-<version>/zfs-<version>.sha256.asc`, and `zfs-<version>.tar.gz` beside it -- the version pinned in the code | TLS; the list, at most 64 KiB, by its OpenPGP signature against the release key atomos carries, held to the fingerprint it pins, by atomos's own reader; the list has to name the tarball with the SHA-256 the code pins; the tarball held to that SHA-256 and to its size | `blobs/` by its sha256 | Only when the step builds -- a kernel or a compiler it has no result for -- and the tarball is not kept |

**Why plain HTTP is enough for the archive, and what it rests on.** Every byte
from `deb.debian.org` is held to a hash the signed `InRelease` names, so the
connection need not be trusted. The signature is checked against the keyring
**atomos carries**, `debian-archive-keyring.pgp` as the release's own
`debian-archive-keyring` package ships it: the root of the chain is in the
source atomos is built from, and no registry is on the path. Until Q-375 it
was read out of `debian:trixie-slim`, trusted by TLS to Docker Hub alone.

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
- **apt**, where the root still holds it, has no sources on the machine, and nothing runs it there.

Nothing else on the machine reaches the network: not the keyring, not
`atomos-init`, not the installer.

## Tests

The network tests (`--features network`) fetch Debian's release files,
indexes and packages as a build does -- no base image, which no build has any
more; the acceptance tests (`--features qemu`) build in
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

The release step on the test laptop installs each release as a user would,
on a new machine booted from Debian 13's generic cloud image from
`cloud.debian.org` (`ci/release-install.sh`). It fetches that image no more
than `distros` fetches its own: it is put in place by hand, with the command
the script names, and held to the SHA-256 pinned there, taken from the
image checked against the SHA-512 Debian publishes beside it. In the
machine, the commands of the release's `INSTALL.txt` fetch the Debian
packages it names, as a user's machine does.
