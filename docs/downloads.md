# What atomos downloads

Every place atomos's own code fetches something over the network: what, from
where, how it is checked, and where it is kept. Asked for by the owner with
[Q-237](QUESTIONS.md#settled); kept current with the code -- a new download is a
new row here.

**One client does it all**: [`atomos-https`](../CONTRIBUTING.md#5-workspace-and-dependency-direction),
`ureq` with OpenSSL's TLS, the machine's own trust store, TLS 1.3 and a
post-quantum key exchange -- but for the servers atomos approves below it,
each listed with its reason [at the end of this page](#what-atomos-approves-below-the-strict-key-exchange),
and those a person declares an exception for -- the host name checked. No
list of roots is compiled in. The store is
found by `atomos-https` itself, the same for every build of `atomos` and of
any OpenSSL it is linked against -- the release links Debian 13's
([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), and a
build from source on another system may link one compiled with another
directory:

- **the directories** `SSL_CERT_DIR` names, colons apart, or else
  `/etc/ssl/certs` where it holds hashed certificates, looked in when a root
  is needed -- a root added and rehashed later is found;
- **the file** `SSL_CERT_FILE` names, or else the first there of
  `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu),
  `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL), `/etc/ssl/ca-bundle.pem`
  (openSUSE) and `/etc/ssl/cert.pem` (Alpine), read whole -- but not
  Debian's where `/etc/ssl/certs` is among the directories:
  `update-ca-certificates` writes that bundle and the directory's hashed
  names from one list, and the directory finds every root it holds.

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

**DNS questions, no download.** `atomos validate` asks each `dns.upstream`
resolver one question, to warn where one does not answer. The answer decides
nothing but a warning.

## On the machine built: `atomos-dyndns`

| What | From | Checked by | When |
| --- | --- | --- | --- |
| The provider's dyndns2 update | `<server>?hostname=<domain>&myip=<address>`, the configuration's address, which has to be `https://` | TLS, the image's own trust store; the account's password from the keyring, never in a file | When the public address changes |
| The public address, behind somebody else's NAT | `address_from`, which has to be `https://`; at most 1 KiB, an IPv4 address | TLS, as above | Every `every`, five minutes unless written |
| The update of an RFC 2136 server | DNS over TLS (RFC 7858) to the server by its name or its IPv4 address, port 853 unless written | TLS, the image's own trust store, the certificate proving the server's name as a DNS name or its address as an address name; the update signed with TSIG (HMAC-SHA256), the answer checked. The question that finds the zone first goes over the same TLS, unsigned | When the public address changes |

## What the machine runs, which atomos configures and does not fetch with

- **atomos-time** keeps the time from PTB's, Netnod's, BEV's and Cloudflare's servers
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
| Rust's stable channel's manifest, a candidate's, and a release's, each with its signature | `https://static.rust-lang.org/dist/channel-rust-<stable or version>.toml` and `https://dev-static.rust-lang.org/dist/...`, `.asc` beside each | TLS; at most 8 MiB each; the detached signature by the engine's own reader (`cargo xtask rust-release verify --signature <signature> <manifest>`), as the image programs' build checks it | The release's record under `$RUSTUP_HOME/atomos-toolchain-snapshot/` | The toolchain snapshot's refresh, every six hours |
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
hands the machine. The same stage makes a gate host's accounts on a second
machine of the same image (`ci/slots-install.sh`), which fetches Debian's
package `rustup` from Debian's archive, as the setup installs it on a gate
host, and nothing else: on a gate host the toolchain, the programs and the
snapshots are put in root's places by the coordination's root helper, and
the setup makes the places alone.

<!-- @generated by `cargo xtask build golden --package atomos-cryptography --test approved` from crates/atomos-cryptography/src/approved.rs, from here to the end of the file; never edited by hand. -->

## What atomos approves below the strict key exchange

The servers of the world's atomos itself fetches from that agree no post-quantum exchange yet, each asked as it is listed: approved by atomos, which needs them, and no exception -- no project declares one, no machine is warned of one, and nobody could take one out ([decision 0066](decisions/0066-post-quantum-key-exchange.md), as the owner amended it on 2026-12-29). Every other server is asked strictly, the post-quantum groups alone, but by an exception a person declares. Measured with the strictest client: what it agreed.

### For a build's fetches

| Server | Asked as at the least | What atomos fetches there | What holds it | Measured |
| --- | --- | --- | --- | --- |
| `github.com` | `classical_key_agreement` | the release archives and signatures of most of the base line's sources, OpenZFS's release and its signed digests, k3s's program, and the release archives of Noto's projects a desktop's faces are taken from -- each a redirect onward to release-assets.githubusercontent.com, which agrees X25519MLKEM768 -- and, answered by github.com itself, the colour emoji face in its vector form, one object of noto-emoji's repository asked by Git's protocol version 2 | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-28: X25519 alone, under TLS 1.3 |
| `codeload.github.com` | `classical_key_agreement` | the archive of a tag, where github.com redirects a source's `archive/refs/tags` download | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-28: X25519 alone, under TLS 1.3 |
| `ftp.gnu.org` | `classical_key_agreement` | GNU's release archives and their signatures: glibc's and GSL's | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-28: X25519 alone, under TLS 1.3 |
| `gnupg.org` | `classical_key_agreement` | libgcrypt's release archive and its signature | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-28: X25519 alone, under TLS 1.3 |
| `www.mpfr.org` | `tls_1_2` | MPFR's release archive and its signature, as the base line's own MPFR | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-28: TLS 1.2 alone, its key agreed by ECDHE |
| `dl.sourceforge.net` and every host under it | `classical_key_agreement` | libtirpc's release archive: downloads.sourceforge.net, which agrees X25519MLKEM768, redirects each request to one of SourceForge's mirrors under dl.sourceforge.net, picked for that request | the SHA-256 digest its recipe pins (libtirpc publishes no signature) | 2026-12-29: X25519 alone, under TLS 1.3, with each of the ten mirrors forty requests were redirected to |
| `ftp.osuosl.org` | `tls_1_2` | the release archives and signatures of Xiph.Org's libraries the base line builds -- libogg, libvorbis, opus and libtheora: downloads.xiph.org, which agrees X25519MLKEM768, redirects each to the Open Source Lab of Oregon State University, Xiph's one mirror, and offers no other (no mirror list, no metalink). Tried on 2026-12-30 and not serving: Xiph's GitLab, gitlab.xiph.org, which agrees X25519MLKEM768, links its releases back to downloads.xiph.org and holds only archives of tags, which lack the generated build files the release archives carry; GitHub's xiph releases hold libogg's and libvorbis's archives byte for byte but not opus's, and github.com agrees X25519 alone. Approved until Xiph's own source agrees X25519MLKEM768 | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-30: TLS 1.2 alone, its key agreed by ECDHE; TLS 1.3 refused |
| `dri.freedesktop.org` | `classical_key_agreement` | libdrm's release archive and its signature. Tried on 2026-12-30 and not serving: freedesktop.org's GitLab, gitlab.freedesktop.org, which agrees X25519MLKEM768, has no release of libdrm, only archives of its tags, which are other bytes than the signed release archive; www.x.org, which agrees X25519MLKEM768, redirects to xorg.freedesktop.org, which agrees X25519 alone and holds no libdrm. Approved until dri.freedesktop.org or another source of the release agrees X25519MLKEM768 | the SHA-256 digest its recipe pins, and its publisher's signature where one is published, checked against the key the recipe pins | 2026-12-30: X25519 alone, under TLS 1.3 |
| `production.cloudflare.docker.com` | `tls_1_2` | the blobs of Docker Hub's images: registry-1.docker.io, the registry an image named without one is fetched from, redirects each there | the digest of its manifest and of each blob (OCI image specification) | 2026-12-28: TLS 1.2 alone, its key agreed by ECDHE |
| `ghcr.io` | `classical_key_agreement` | the manifests of images GitHub's registry holds, and its tokens; their blobs come from pkg-containers.githubusercontent.com, which agrees X25519MLKEM768 | the digest of its manifest and of each blob (OCI image specification) | 2026-12-28: X25519 alone, under TLS 1.3 |
| `quay.io` | `classical_key_agreement` | the manifests of images Quay holds, and its tokens; their blobs come from cdn01.quay.io, which agrees X25519MLKEM768 | the digest of its manifest and of each blob (OCI image specification) | 2026-12-28: X25519 alone, under TLS 1.3 |
| `downloads.digitalcorpora.org` | `classical_key_agreement` | GovDocs1's archive of the PDF engine's corpus (`cargo xtask setup corpora`): a redirect onward to Digital Corpora's own bucket, digitalcorpora.s3.amazonaws.com, which agrees X25519MLKEM768 and serves the bytes; owed, until the corpus table fetches GovDocs1 from that bucket itself (open-reds row 6bbe0f30b9), and then taken out | the SHA-256 digest and the size the PDF engine's corpus table pins for each file of it (crates/atomos-pdf-lab/data/corpus.tsv) | 2026-12-30: X25519 alone, under TLS 1.3 |
| `eci.org` | `classical_key_agreement` | the pages of the Altona Test Suite the European Color Initiative publishes, which the PDF engine's corpus reads (`cargo xtask setup corpora`); no other host of the ECI's serves them | the SHA-256 digest and the size the PDF engine's corpus table pins (crates/atomos-pdf-lab/data/corpus.tsv) | 2026-12-30: X25519 alone, under TLS 1.3 |

### For the threat feeds

| Server | Asked as at the least | What atomos fetches there | What holds it | Measured |
| --- | --- | --- | --- | --- |
| `urlhaus-api.abuse.ch` | `classical_key_agreement` | URLhaus's list of the addresses serving malware, abuse.ch's, which the threat protection blocks | TLS's certificate alone: abuse.ch signs no list. The request carries the project's abuse.ch key, which a recording of it would give up once the curve is broken | 2026-12-28: X25519 alone, under TLS 1.3 |

### For certificates of the public's trust

| Server | Asked as at the least | What atomos fetches there | What holds it | Measured |
| --- | --- | --- | --- | --- |
| `acme-v02.api.letsencrypt.org` | `classical_key_agreement` | the certificates of the public's trust for a project's public sites, which are had from an authority of the public's alone; no client of atomos's asks it yet | the account's key, which signs every request (RFC 8555 section 6.2), and the certificate's own chain to a root of the machine's store | 2026-12-28: X25519 alone, under TLS 1.3 |

### A category: time servers, by NTS's key exchange

Every server of it asked as `classical_key_agreement` at the least, the post-quantum groups first still: none of the public time servers atomos recommends agrees a post-quantum exchange, and a machine keeps its clock from them; a server's name does not tell a public one from another. Measured 2026-12-31 on port 4460: X25519 alone, under TLS 1.3, with each of the nine atomos recommends -- PTB's two, Netnod's in Stockholm and Gothenburg, BEV's two, TimeNL's two and Cloudflare's -- asked by the machine's client on a build machine on 2026-12-31 at 17:51 UTC, BEV's and TimeNL's among them; on 2026-12-29 so did 19 more public NTS servers of PTB, Netnod, SIDN, Cloudflare, System76, NIC.br, FAU and others, while two run by private persons, time.txryan.com and ntp1.glypnod.com, agreed SecP384r1MLKEM1024. A check of the CI's (`crates/atomos-cryptography/tests/public_time.rs`, behind `network`) asks `ptbtime1.ptb.de`, `ptbtime4.ptb.de`, `sth1.nts.netnod.se`, `gbg1.nts.netnod.se`, `bevtime1.metrologie.at`, `bevtime2.metrologie.at`, `ntppool3.time.nl`, `ntppool4.time.nl`, `time.cloudflare.com` again, and fails the day one of them agrees a post-quantum exchange: then the minimum rises.
