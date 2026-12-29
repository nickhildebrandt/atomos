# What atomos downloads

Every place atomos's own code fetches something over the network: what, from
where, how it is checked, and where it is kept. Asked for by the owner with
[Q-237](QUESTIONS.md#settled); kept current with the code -- a new download is a
new row here.

**One client does it all**: [`atomos-https`](../CONTRIBUTING.md#5-workspace-and-dependency-direction),
`ureq` with OpenSSL's TLS, the machine's own trust store, TLS 1.2 at the
least, the host name checked. No list of roots is compiled in. The store is
found by `atomos-https` itself, the same for every build of `atomos` and of
any OpenSSL it is linked against -- the release links Debian 13's
([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), and a
build from source on another system may link one compiled with another
directory:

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
| Debian's three `InRelease` files: the state of the archive | `debian/dists/<suite>/InRelease`, `...-updates`, and `debian-security/dists/<suite>-security/InRelease` below the archives' root: of the mirror the build machine names in `ATOMOS_MIRROR`, else of the winner of a race between `http://deb.debian.org` and `http://ftp.<country>.debian.org` of the machine's time zone, the security suite of `deb.debian.org` alone ([from the nearest mirror](../manual/src/concepts/how-a-build-fetches.md#from-the-nearest-mirror)) -- **plain HTTP**, as apt asks it | The OpenPGP signature, against `debian-archive-keyring.pgp` **as atomos carries it**, by atomos's own reader with OpenSSL's cryptography; the suite its path names; its date not in the future, not older than the newest this machine took or the lock list names, its `Valid-Until` not passed | The state under `steps/` -- a later build that cannot reach the archive uses it, and says so loudly | Only when a step installs packages |
| Debian's package lists, `Packages.xz`, each component | `.../by-hash/SHA256/<hash>`, of the same mirror, and of `deb.debian.org` where the mirror serves other bytes | The exact size and sha256 the signed `InRelease` names, compressed and unpacked | `steps/`, as the table the extractor resolves from | As above |
| Each `.deb` an image installs, the root's among them | `debian[-security]/pool/...`, of the same mirror, then of `deb.debian.org` where the mirror's file is missing or other than its hash says, fetched by the invocation's one scheduler, every step's ahead of it, up to 16 connections to a host at once and a large file in ranges, through the build machine's proxy where it names one: dpkg itself has no network | The address has to be one a checked list names; then its exact size and its sha256 from that list, hashed as it is on disk before it is kept | `packages/pool/` by its sha256, every build's and every project's, handed to dpkg as a copy of the build's own ([the packages](build/packages.md)) | Once the indexes are read, for every step that will run and what the pool has not got -- none where the build sandbox cannot be made on this machine and a step that will run installs: the build is refused before ([building atomos, section 7](building.md#7-what-the-machine-needs)) |
| OpenZFS's release, for a machine with a pool ([zfs](modules/zfs.md)): its list of checksums, then its tarball | `https://github.com/openzfs/zfs/releases/download/zfs-<version>/zfs-<version>.sha256.asc`, and `zfs-<version>.tar.gz` beside it -- the version pinned in the code | TLS; the list, at most 64 KiB, by its OpenPGP signature against the release key atomos carries, held to the fingerprint it pins, by atomos's own reader; the list has to name the tarball with the SHA-256 the code pins; the tarball held to that SHA-256 and to its size | `blobs/` by its sha256, streamed there by the invocation's one scheduler as a package is -- in ranges, resumed where cut, never held in memory | Only when the step builds -- a kernel or a compiler it has no result for -- and the tarball is not kept |

## On the build machine: `atomos doctor`

| What | From | Checked by | Kept | When |
| --- | --- | --- | --- | --- |
| The `InRelease` files of Debian's archive and of its security archive, to see whether they answer (`build.network`) | `debian/dists/<suite>/InRelease` and `debian-security/dists/<suite>-security/InRelease` below the archives' root: of the mirror the build machine names in `ATOMOS_MIRROR`, else of `http://deb.debian.org`, which stands behind every raced mirror -- plain HTTP, through the proxy the environment names, as a build asks them | Nothing: whether an answer came is all that is judged, and what came is not read | Nowhere | `atomos doctor --for build`, and a bare `atomos doctor`, which judges every role: each run reaches the network. `--image` alone reaches none |

**Why plain HTTP is enough for the archive, and what it rests on.** Every byte
from Debian's archive, whichever mirror served it, is held to a hash the
signed `InRelease` names, so neither the connection nor the mirror need be
trusted. The signature is checked against the keyring
**atomos carries**, `debian-archive-keyring.pgp` as the release's own
`debian-archive-keyring` package ships it: the root of the chain is in the
source atomos is built from, and no registry is on the path. Until Q-375 it
was read out of `debian:trixie-slim`, trusted by TLS to Docker Hub alone.

## When the image programs are built

[The image programs' build](build/programs.md) (`atomos_engine::programs`,
which no command runs yet: the release packs the effect stage's programs,
decision 0069) fetches the archive's release files, indexes and
packages as `atomos build` does -- for its environment, pinned under
`programs` in its lock list -- and besides:

| What | From | Checked by | Kept | When |
| --- | --- | --- | --- | --- |
| Rust's release manifest and its signature | `https://static.rust-lang.org/dist/channel-rust-<version>.toml` and `.asc` beside it, the version `rust-toolchain.toml` names | TLS; at most 8 MiB and 64 KiB; the detached OpenPGP signature against the Rust project's release key atomos carries, anchored by the SHA-256 of its key packet, which it pins (Q-283), by atomos's own reader; a manifest of another release refused | Not kept: a few hundred KiB, asked every build | Every build of the programs |
| `rustc`, `cargo` and `rust-std` for `x86_64-unknown-linux-gnu` | The `.tar.xz` addresses the manifest names, below `https://static.rust-lang.org/dist/` alone | TLS; each to the SHA-256 the signed manifest names | `blobs/` by its sha256 | What `blobs/` has not got |
| Every crate `Cargo.lock` pins | `https://static.crates.io/crates/<name>/<name>-<version>.crate` | TLS; each to the checksum `Cargo.lock` names | `blobs/` by its sha256 | What `blobs/` has not got |

**DNS questions, no download.** `atomos validate` asks each `dns.upstream`
resolver one question, to warn where one does not answer. The answer decides
nothing but a warning.

## On the machine built: `atomos-dyndns`

| What | From | Checked by | When |
| --- | --- | --- | --- |
| The provider's dyndns2 update | `<server>?hostname=<domain>&myip=<address>`, the configuration's address, which has to be `https://` | TLS, the image's own trust store; the account's password from the keyring, never in a file | When the public address changes |
| The public address, behind somebody else's NAT | `address_from`, which has to be `https://`; at most 1 KiB, an IPv4 address | TLS, as above | Every `every`, five minutes unless written |
| The update of an RFC 2136 server | DNS over TLS (RFC 7858) to the server by its name, port 853 unless written | TLS, the image's own trust store, the certificate proving the server's name; the update signed with TSIG (HMAC-SHA256), the answer checked. The question that finds the zone first goes over the same TLS, unsigned | When the public address changes |

## What the machine runs, which atomos configures and does not fetch with

- **atomos-time** keeps the time from PTB's, Netnod's and TimeNL's servers
  over NTS, or the configuration's `time.servers`, over NTS as well: never
  plain NTP (Q-243). On a machine that serves time to its networks, its
  server, `atomos-time serve`, answers the machines there -- over NTS, and
  in plain NTP beside it for the devices that speak no NTS (Q-263) -- and
  asks nobody.
- **The kiosk's browser** loads the page the configuration names; its updates,
  Safe Browsing and every call home are switched off.
- **NetworkManager**'s connectivity check is switched off.
- **apt**, where the root still holds it, has no sources on the machine, and nothing runs it there.

atomos's own programs on the machine that reach out over the network, each
in a process that holds the network and nothing else, are two, besides
`atomos-dyndns` above -- every program of atomos's that the image carries
and that links atomos's HTTPS client:

- **`atomos-feeds`** fetches the threat feeds and DB-IP's database of
  countries on a machine that serves or forwards for a network (decisions
  0089 and 0092), over HTTPS.
- **`atomos-node`** ships the journal to the project's receiver, where the
  project names one: OpenTelemetry's logs over HTTPS with mutual TLS, its
  certificate the project's ([`telemetry`](modules/telemetry.md), decision
  0122).

The keyring, `atomos-init` and the installer reach nothing. What the
machine provides or takes part in on its networks -- the resolver asking
its upstream servers, a router pair's DHCP partners, a backup hub pulling
from the machines it keeps -- is each module's own page's, not a download.

## The CI's driver: `cargo xtask`

The driver of the pipeline fetches through the same one client, by the
register's policy `DRIVER` -- HTTPS alone, a redirect followed to HTTPS
alone -- or, for the bench's archive, `BENCH_ARCHIVE`; no proxy the
environment names is taken, and no stage of a commit fetches anything
(decision 0200, Q3: stages 1 and 2 judge against the snapshots).

| What | From | Checked by | Kept | When |
| --- | --- | --- | --- | --- |
| Rust's stable channel's manifest, a candidate's, and a release's, each with its signature | `https://static.rust-lang.org/dist/channel-rust-<stable or version>.toml` and `https://dev-static.rust-lang.org/dist/...`, `.asc` beside each | TLS; at most 8 MiB each; the detached signature by the engine's own reader (`cargo xtask rust verify`), as the image programs' build checks it | The release's record under `$RUSTUP_HOME/atomos-toolchain-snapshot/` | The toolchain snapshot's refresh, every six hours |
| The list of Rust's manifests | `https://static.rust-lang.org/manifests.txt` | TLS; at most 64 MiB; read as the list of each release's day | `stable` beside the record | As above |
| crates.io's index entries and the `.crate` of a release adopted code follows | `https://index.crates.io/<path>` and `https://static.crates.io/crates/<name>/<name>-<version>.crate`, as the crate's name and the index say | TLS; each at most 64 MiB; a `.crate` to the checksum the index names | The watch's items, `~/.local/state/atomos-watch/` | The upstream watch, every 24 hours |
| Where a followed repository answers from | The repository's declared HTTPS address; the page is never read | TLS; the address after every redirect, read by a person where it moved | Nowhere | As above |
| The sources of the lists of compromised passwords | The HTTPS addresses `crates/atomos-password-policy/data/sources.tsv` pins | TLS; at most 1 GiB each; the SHA-256 the record pins | The person's cache, `atomos-ci/password-lists` | Stage 3's `mechanism` stage, where its cache lacks a source |
| Debian's release files, indexes and packages, for the bench | `http://deb.debian.org/` alone, plain HTTP, as an `atomos` the bench runs asks its copy for each | Nothing here: every byte is held to the signed index by the `atomos` that asked | The bench's own copy, for the rest of the bench | The first time a bench's run asks each address |

## Tests

The network tests (`--features network`) fetch Debian's release files,
indexes and packages as a build does -- no base image, which no build has any
more; the acceptance tests (`--features qemu`) build in
full and share one cache of downloads. The pipeline's dependency checks
fetch their advisory databases. Everything else talks to servers on the
machine's own loopback.

The release tier's `package` stage installs the release's Debian package on
a new Debian 13 that mmdebstrap lays in a user namespace
(`ci/package-check.sh`, [decision 0069](decisions/0069-a-debian-package-for-debian-13.md)):
it fetches Debian 13's packages, and then lintian's, from
`http://deb.debian.org/debian`, held to the archive's signature by apt as on
any Debian machine. Until 1.0 Debian 13 is the one system atomos supports and
tests; the stage that booted Ubuntu's and Fedora's cloud images waits for 1.0
(roadmap M15.8).

The release step on the test laptop installs each release as a user would,
on a new machine booted from Debian 13's generic cloud image from
`cloud.debian.org` (`ci/release-install.sh`). It does not fetch that image:
it is put in place by hand, with the command the script names, and held to
the SHA-256 pinned in `ci/cloud-machine.sh`, taken from the image checked
against the SHA-512 Debian publishes beside it. In the machine, `apt install`
of the release's package, as its `INSTALL.txt` shows it, fetches the Debian
packages the package depends on, as a user's machine does.

The release tier's `readme` stage boots the same pinned image and follows
the README there (`ci/readme-install.sh`): the machine fetches what a
reader's machine fetches when following it -- Debian's packages from
`deb.debian.org`, the Rust release `rust-toolchain.toml` pins through
rustup from `static.rust-lang.org`, the crates of the lock list and
cargo-deb from `crates.io`, and Vale from GitHub (`ci/install-vale.sh`,
held to its pinned SHA-256). The source is not fetched: the README's clone
is answered from a Git bundle of the commit under test, which the stage
hands the machine. The same stage makes a gate host's slots on a second
machine of the same image (`ci/slots-install.sh`), which fetches Debian's
package `acl`, and the list of Rust's manifests and the pinned release's
manifest and signature from `static.rust-lang.org`, which the toolchain
snapshot's refresh asks through the task program's one HTTPS client as a
person's setup does (the table of the driver's fetches above); the
person's toolchain and programs are stand-ins there, and the advisory
snapshot's refresh is answered without the network.
