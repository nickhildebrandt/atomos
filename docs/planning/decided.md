# Decided, not built yet

What the owner has decided and nobody has built yet, in full, so that the
decision outlives the question that asked for it. An entry leaves this page in
the change that builds it, for the place it then lives — a decision record, a
module's page, the schema — and the [questions' index](../QUESTIONS.md#settled)
points there instead.

Answered 2026-10-07 unless an entry says otherwise.

---

## Q-085 — Six output formats, several per build, and `write-image`

**Built:** the formats `uki`, `qcow2`, `vmdk`, `vhd` and `raw`, several per build,
written in parallel (Q-110) — [decision 0027](../decisions/0027-every-disk-from-one-layout.md) —
and `atomos write-image` ([the CLI](../cli.md)). **Left:** `live_installer`,
which waits for the installer and the live image.

**The formats:** `uki`, `qcow2`, `vmdk`, `vhd`, `live_installer`, `raw`. The
system is built once and wrapped in every format the `output:` list names.

- `raw` is the GPT disk the qcow2 writer already lays out, written sparse. For a
  target that is installed, a `raw` image holds only the ESP — a boot stick, not
  an installed system — and the build **says so loudly** (§6a), so that nobody
  takes one for the other. That the installer is missing from it is no special
  case: `network_boot` and the virtual formats have none either.
- `vhd` is `raw` and a 512-byte footer: fixed VHD, the one Azure takes.
- `vmdk` is built now, not later.
- `qemu-img` is the oracle for every disk format (§7).

Dropped: giving atomos a finished UKI to wrap into a live image. `live_installer`
is a target in the list like any other, and several targets build in one run.

**`atomos write-image <source> <destination>`** writes a `raw` or
`live_installer` image onto a device, with progress — what `dd` does, comfortable
and visible. It is no entry in the YAML or the `output:` list: building and
putting an image on a device are separate acts. Whether it lives in the CLI or a
crate of its own is decided by which is cleaner. Writing to a block device needs
root; that is **checked, and said clearly, before anything is written**, never
discovered halfway.

---

The entries below were answered 2026-10-10.

## Q-115 — The vault at boot

**Built:** the early unit and `atomos-keyring` holding the open vault (points 2
and 3, by the passphrase and by a VM's hypervisor credential — [decision
0031](../decisions/0031-the-vault-opened-at-boot.md)), and NetworkManager's two
secrets through the keyring ([decision
0032](../decisions/0032-networkmanager-asks-the-keyring.md)), and the table of
services and their entries with the socket (point 4), with its first customer,
`sshd`'s host key ([decision 0033](../decisions/0033-the-runtime-vault.md)).
**Left:** the installer's seal and opening by it (point 1, with the
installer).

All four points as recommended. In what order they can be built:
[the vault at boot](the-vault-at-boot.md).

1. **The installer** seals the vault's opening key as a **systemd credential**
   — `systemd-creds encrypt --with-key=tpm2`, bound to the PCRs that measure the
   firmware and the UKI. Every update, which changes the UKI and so the
   measurement, seals it again from the open vault before the new image boots.
   **No TPM code of atomos's own.**
2. **An early unit of atomos's asks**, before anything that needs a secret:
   with `password`, `systemd-ask-password` on the console and the serial line;
   with `tpm`, `LoadCredentialEncrypted=` hands it the key. A seal that does not
   open stops the machine and says why — **never** a fallback to the passphrase
   (§6a).
3. **`atomos-keyring` holds the open vault** — the one process with the master
   keys in memory (`secrecy`, `zeroize`), confined like every unit, answering on
   a Unix socket only.
4. **The build writes a table** — each entry and the unit allowed it — from the
   `vault:` references and the modules that consume them. The keyring asks the
   **kernel** which unit is on the other end of the socket (the peer's cgroup),
   **never what it says it is**. NetworkManager's two secrets go through a secret
   agent of atomos's that asks the same way.

---

The entries below were answered 2026-10-11.

## Q-123 — The vault block, and what a VM's credential holds

**Built:** the configuration's half — the `vault` block, its checks, the summary
row, the settings file's `vault.unlock` gone ([the schema](../schema/README.md#how-the-vault-opens)) —
and opening the vault at boot by the passphrase and by the hypervisor's
credential, which holds the passphrase ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)).
**Left:** opening it with the TPM, which waits for the installer (Q-115).

**Part 1 — way a.** A **`vault:` block in the configuration**:
`vault: { unlock: passphrase | tpm | hypervisor }`. **Required as soon as the
configuration references any `vault:` entry** — otherwise a build error naming
the three values; no silent default.

- `hypervisor` only with `target: vm`;
- `tpm` only with `target: installation` — only the installer seals, and nobody
  seals one for a network-booted image or a VM;
- each refused elsewhere, naming the target.

The summary says which way is chosen, and for `hypervisor` says so by name (as
Q-120 asks). The settings file's `vault.unlock` **goes**: the image says it,
and two places would be two answers.

**Part 2 — way a.** The hypervisor credential holds the vault's **passphrase**,
as the credential `atomos.vault` (QEMU through
`-smbios type=11,value=io.systemd.credential:atomos.vault=…`, libvirt and
Proxmox through their SMBIOS settings) — **not** the master key. So there is no
second secret that opens the vault for good, and no command that prints one.

The price — the key derivation at every boot, about 1.1 s and about 1 GiB of
memory (decision 0001) — is deliberate: a memory-hard derivation against trying
passphrases. The gibibyte is held for that one second and then free again. The
summary names the memory, so that a very small VM (under about 1.5 GiB) does not
fail on it unawares.

---

The entries below were answered 2026-10-16.

## Q-128 — The runtime vault, and the host keys

**Built:** the runtime vault in a subvolume of its own on the first pool, its
key derived with HKDF from the build-time vault's master key — [decision
0033](../decisions/0033-the-runtime-vault.md) — and the host key, Ed25519 alone,
made by Debian's `sshd-keygen` on the first boot, kept by the keyring and given to
`sshd` as a systemd credential through the keyring's socket, Debian's unit
untouched — [`ssh`](../modules/ssh.md) — and the machine id, on the ESP
(Q-130).

The machine id is not in the vault: it is no secret, and systemd wants it
before anything of atomos's runs. Q-128 put it on the pool; [Q-130](#q-130--the-machine-id-beside-the-pool-on-the-esp)
moved it, deliberately, **beside the pool, on the ESP**.

---

The entries below were answered 2026-10-17.

## Q-130 — The machine ID, beside the pool on the ESP

**Built:** `atomos-init`'s half — [the machine's
ID](../boot/atomos-init.md#the-machines-id): the partition the stub names, its
disk's drivers from the image's modules, the ID read there or made, and
`/etc/machine-id` written before systemd starts; two boots of one disk show
one ID. **Left:** the installer's half, writing it to every ESP it makes.

**Way b.** `atomos-init` reads the machine ID from the ESP the machine booted
from — the partition systemd-stub names in `LoaderDevicePartUUID` — and puts it
in the overlay's `/etc/machine-id` before systemd starts, which is the last
moment it can matter (`machine-id(5)`). It loads that disk's driver and vfat
from the image's modules for it; there is no scan and no pool in the way, so it
works the same on a machine whose pool is encrypted.

- **The installer writes the ID to every ESP** when it makes the pool: every
  pool disk has an ESP (decision 0003) and the firmware may boot any of them.
- **Where `atomos-init` finds none, it writes a random one there.** The ID is
  no secret, so a FAT file is no loss.
- **Q-128's "on the pool" becomes "beside the pool, on the ESP"** — said
  deliberately, by the owner. [The first boot](the-first-boot.md) step 1 and
  the Q-128 entry above say so.

## Q-131 — An encrypted first pool opens with a derived key

**Way a.** An encrypted pool's key is derived from the vault's master key with
HKDF, under a label of its own per pool (`atomos pool <name>`), as the runtime
vault's key is (decision 0033). It is **stored nowhere**: the installer derives
it when it makes the pool, the keyring at boot, before the pool is mounted. Any
image built from the same vault file opens the pool; a vault made anew
(`vault init`) does not, as it does not open the runtime vault either — moving
to a new vault is the updater's.

## Q-132 — How WireGuard and the exposure block are written

**Built:** the `wireguard` block and its check —
[the schema](../schema/README.md#wireguard-joins-a-network-it-never-makes-one) —
the server key's command, a network of the VPN's own and a network with a
wire joined beside it ([`wireguard`](../modules/wireguard.md)); the exposure
block, with the sites it exposes through Caddy
([the schema](../schema/README.md#what-the-internet-reaches)). **Left:** the
peers' files and the prober as a peer — the rest of [the plan](wireguard.md).

**1a, 2a, 3a**, as recommended. What they are was settled before: WireGuard
joins a network and never creates one (Q-017); exposure is one global block,
`reachable_from` stays internal (Q-018).

**1a — a `wireguard` block, written like `ssh`:**

```yaml
wireguard:
  - network: office            # joins it: the peers are clients there,
    port: 51820                # its routes apply to them; default 51820
    peers:
      - name: branch-office    # a device or a site (Q-183)
        address: 192.168.10.201
        key: generate          # or the device's public key
```

A peer's address is written, as a firewall group's clients are, so that a
route or a group can name it and nothing renumbers it when another peer comes.
A network of the VPN's own is a `provider` network with no `dhcp` and — the one
internal network without one, since it is no wire — no `vlan`: the check step
knows it is a tunnel because a `wireguard` entry names it, and refuses it a
socket.

**2a — only what is not WireGuard is named:** `exposure: { services: [shop] }`.
Each WireGuard access is reachable from the public network because that is
what it is for: its port opened there, rate-limited, and nothing else. Without
the block nothing but WireGuard is reachable from outside — the recommended
variant needs no line. A service named here that the proxy cannot reach (no
`port`) is refused.

**3a — `atomos vault wireguard <configuration> <network>` makes the server's
key.** It asks the passphrase as `vault set` does, puts the private half in the
vault as `wireguard_<network>` and writes the public half into the
configuration's keys directory (decision 0013), where the build reads it to
hand each `key: generate` peer a configuration file with the endpoint in it. A
build whose vault lacks the entry stops and names the command. The machine is
given the private half as a credential through the keyring (decision 0033), never
on a disk.

## Q-133 — The reverse proxy

**Changed 2026-10-18:** Caddy is the one ACME client for every service, and
whether a certificate is Let's Encrypt's or the internal CA's is said per
service, no longer derived from exposure alone —
[round 14](#certificates-and-acme).

**Planned:** [Caddy, ACME and the internal CA](reverse-proxy.md), in seven
steps, round 14's W5; what a service's `reachable_from` means once the proxy is
there is Q-161's.

**1a, 2a, 3a.**

- **Debian's Caddy** (2.6.2 in Debian 13): the archive's signature and security
  updates, no exception to the package discipline. Rate limits are the
  firewall's, per client, before Caddy sees a request (§12).
- **A proxied thing is `<name>.<domain>`**, its own name under the instance's
  one domain, the same from every network. No field.
- **The certificate follows exposure**: a thing the exposure block names gets a
  publicly trusted certificate by ACME — TLS-ALPN-01 on 443, HTTP-01 on 80
  where 443 is not reachable from outside — and everything else one from the
  internal CA (Q-134).

## Q-134 — The internal CA, and client certificates

**Superseded in part, 2026-10-18:** the root's key lives in the vault on the
machine and the intermediates are issued at every boot
([round 14](#certificates-and-acme)); client certificates are an app's, with a
client intermediate per issuing app, and the person certificates below are
gone ([round 14](#client-certificates)).

**Built:** `atomos vault ca`, step 1 of [the reverse proxy's
plan](reverse-proxy.md) ([decision 0036](../decisions/0036-rcgen.md)); its
lifetimes are Q-162. **Left:** the image's half, with Caddy, and the client
certificates in step 4.

**Way a: a root and two intermediates**, made once by `atomos vault ca
<configuration>`:

- the root's key **in the keys directory alone**, offline (decision 0013);
- the **server intermediate's** key **in the vault**, given to Caddy as a
  credential through the keyring (decision 0033);
- the **client intermediate's** key in the keys directory, where the build signs
  each person's client certificate and hands it over beside the keys of `keys:
  generate`.

The image carries the root certificate and both intermediates' certificates,
nothing private. A client certificate is required in a `reachable_from` entry,
the persons named the way `ssh.users` names them:

```yaml
apps:
  - name: grafana
    port: 3000
    reachable_from:
      - network: admin
        clients: certificate
        users: [nick]          # each handed a certificate, once
```

## Q-135 — DynDNS

**Built:** the `dyndns` block and its check —
[the schema](../schema/README.md#dyndns-keeps-the-domain-pointing-at-the-machine),
the program, `atomos-dyndns`
([decision 0038](../decisions/0038-the-dyndns-program.md)), its RFC 2136
update held to `nsupdate`; [the module](../modules/dyndns.md) and the claims a
machine answers from inside; and the record asked of the prober, standing for
the provider (step 4 of [the plan](dyndns.md), `dyndns:kept`), with the
secret the test's copy of the vault holds (Q-170), over HTTPS the test
world's authority certifies, which only the test image trusts (Q-169).

**1a, 2a.** Two protocols, **dyndns2 and RFC 2136** (DNS UPDATE signed with
TSIG), each held to a test server in the harness. A block of its own; the name
updated is the instance's `domain`:

```yaml
dyndns:
  protocol: dyndns2            # or rfc2136
  server: https://dyndns.example.net/nic/update
  username: office
  password: vault:dyndns       # rfc2136: key_name, key: vault:...
  address_from: https://checkip.example.net   # only behind NAT
  every: 5m                    # only behind NAT; default 5m
```

Without `address_from` the address is the public network's own; where that is
a private address and nothing says where to ask, the service says so at run
time, loudly.

## Q-136 — The journal

**Built:** where the journal is kept, how long and how much, and the rule that
everything logs to it — [`journal`](../modules/journal.md),
[§12d](../../CONTRIBUTING.md#12d-everything-logs-to-the-journal). **Left:** the
installer, which makes an installation's pool and with it the journal's
subvolume; and the forwarder, with the first program that needs one.

**1a, 2a, 3b**, and the owner's new rule beside it: everything logs to the
journal.

- **Where:** a subvolume `atomos-journal` on the first pool, made where the
  pool is made, as the runtime vault's is, and mounted at `/var/log/journal`
  with `nodev,nosuid,noexec`. A machine without a pool keeps its journal in
  memory only; the summary says which.
- **How much, how long:** defaults atomos sets and the summary says, and two
  optional fields, `journal: { keep: 90d, size: 2GiB }`. The journal in memory —
  every boot's until the pool is mounted, and a machine's without one — is at
  most **64 MiB**, fixed, not a field.
- **The forwarder** for a program that writes only to a file comes with the
  first one that needs it; until then `services[].log_files` is refused as
  planned.

## Q-137 — Secure Boot

**Built:** the signature — the build signs the UKI with a db key in the keys
directory, held to `sbverify` and to OVMF enforcing Secure Boot, which refuses
the UKI with one byte of its root filesystem changed — and CONTRIBUTING's
reason for no dm-verity ([the plan](secure-boot.md)). **Left:** making the keys
(Q-163), systemd-boot with the updates, enrolling with the installer, and shim
with a MOK.

**1c, 2a.**

- **The operator's own keys where the firmware lets them in**: made once by
  `atomos keys secure-boot` into the keys directory (decision 0013); the build
  signs systemd-boot and every UKI with the db key; the installer enrols PK, KEK
  and db on a machine in setup mode, **with Microsoft's KEK and db beside them
  by default**, so that option ROMs still load. **Where the firmware does not,
  Debian's shim and a machine owner key (MOK).** The installer decides per
  machine and says which.
- **No dm-verity.** The signed UKI carries the root filesystem, so verifying
  the UKI verifies every byte of it, before a byte of it runs. CONTRIBUTING
  records why, with a test that one changed byte in the squashfs fails the
  signature.

## Q-138 — The ESP's size follows the UKI (replaces Q-097)

**Built:** the size, on every disk a build writes —
[`disk::esp_size`](../../crates/atomos-image/src/disk.rs); nothing but the UKI
is on the ESP at build time. **Left:** the update's room check and what counts
as a successful start, which come with updates and the installer.

**Dynamic.**

> ESP = max(5 GiB, 3 × (1.5 × the current UKI's size) + 2 × the size of the
> configuration files on the ESP)

Always at least 5 GiB — the largest UKI there can be, 4 GiB, and one of room —
and room for at least three versions with a margin for growth. From way a: **an
update writes only where there is room**, and otherwise refuses before writing
anything, naming the versions and their sizes. **A successful start** — after
which systemd-bless-boot marks the version good — is `multi-user.target`
reached with no unit the image enables failed, held to a test with a
deliberately broken update.

## Q-139 — The installer

**a, with c beside it.** One screen per decision, in order, each with the
obvious choice already selected and nothing applied without a confirmation: the
machine as found; **networks to sockets by plugging the cable in — or, as the
alternative, chosen by hand from a list, without autodetection**; pools to
disks, with what each will hold and what is erased; the TPM's seal; one page of
everything that will happen, confirmed by typing the machine's name; progress,
and a reboot. The same screens, entered on purpose, reconfigure. Beside them,
**`atomos install --settings <file>`** for a machine whose wiring is known in
advance — fleets.

## Q-140 — Web apps run on Bun

**Superseded, 2026-10-18:** web apps run on Node or Bun, built in a build
environment that may use the internet; Deno is struck —
[round 14](#apps).

**Researched:** [the seven under Bun](../web-apps/bun.md) — four build and run
as they come; Angular's SSR build, Vue's type-check and SvelteKit's Unix
socket do not work under Bun, and the Next.js starter fetches fonts at build
time: Q-166, Q-167, and Q-168 for Bun's signing key.

**Bun instead of Node.js.**

- **Which Bun:** its LTS where there is one, otherwise its newest stable
  release — checked at build time and pinned in the lock file (§13), fetched
  and checked against the project's signed checksums.
- **The packages** come from the app's lock file, **fetched by atomos**, each
  checked against its hash; the framework's build then runs in the sandbox with
  **no network** (2a).
- **First, the research:** whether all seven frameworks of
  [the research](../web-apps/README.md) build *and* run under Bun. One that
  does not becomes a new question.

## Q-141 — PostgreSQL

**Changed 2026-10-18:** without a pool PostgreSQL runs in memory with a loud
warning rather than being refused; databases, connector roles and the
connection string are [round 14's](#postgresql).

**Planned:** [how it is built](postgresql.md), which waits on Q-171 (what the
block says) and Q-172 (a machine without a pool).

**Way a.** **Debian's PostgreSQL, no `version` field**: the major moves with the
Debian release. An image whose major differs from the cluster's does not start
PostgreSQL, names both, and leaves the data as it is; the upgrade is designed
when a Debian release brings a new major. **Cut to atomos**, as the owner's
new rule has every service: security and above all performance, measured.

## Q-142 — Container images are in the UKI

**Planned:** [how they are built](containers.md), the store measured against
Podman; waits on Q-175 (whose Podman), Q-176 (the network and the one
ruleset) and Q-177 (a layer that takes files away).

**Way b, always.** A container's image is fetched at build time and baked into
the image, into a read-only store (Podman's `additionalimagestores`), like any
other piece of software: finished when the build is, nothing fetched at the
first boot. **The summary names what it costs** in memory and in the UKI.

## Q-143 — The socket interface

**Withdrawn, 2026-10-18:** atomos describes infrastructure state only; there is
no socket, no group `atomos-admin`, no addition at run time —
[round 14](#the-principle).

**Its plan is deleted** with the decision; what it was is in the history of
`docs/planning/the-socket.md`.

**1a, 2a, 3**, as recommended.

- **Additions only, kept on the first pool, never over what the YAML
  declares**: a WireGuard peer, a firewall group's client. A name the YAML
  declares cannot be written; one written that a later image's YAML declares
  too stops the keyring at boot, as a name in both vault halves does. `atomos`
  exports what was added as YAML, to fold back into the file. A machine without
  a pool refuses writes and says why.
- **Varlink**, systemd's interface description over a Unix socket.
- **A group `atomos-admin`**, which `users` can name in an account's `groups`;
  root always.

## Q-144 — The prober

**Built:** the prober machine and the daemon's prober role, in the acceptance
tests — [the prober](the-prober.md), [the daemon as the
prober](../boot/testd.md#as-the-prober), the world's resolvers on the public
network among it, `ssh-audit` from every network SSH answers on — and
[`atomos test <image>`](../cli.md#atomos-test-file), under the ninth
exception of §15 — a trunk among the wires; `testssl.sh` against every site
(W5). **Left:** PPPoE and `atomos build --test`.

**1a, 2 as described, 3a** — the first piece of "unit test your operating
system".

- **A prober machine atomos builds**: Debian with nmap, ssh-audit and
  testssl.sh from the archive and the test daemon in a prober's role, one card
  for each network the machine under test declares, each in a network namespace
  of its own, so that every probe leaves from exactly one network. It reads the
  target's claims, asks each with those tools, and reports under the target's
  claim ids: one boot for all networks.
- **The networks:** a wire per declared network, a VLAN's on a trunk carrying
  its tag; a network the machine joins by DHCP gets its addresses from the
  prober on that wire; the public network's other end is the prober, standing
  for everything outside.
- **Where:** first in the acceptance tests; then `atomos build --test` boots
  it, and `atomos test <image>` too, QEMU and the firmware taking an exception
  of their own under §15 for `--test` alone. A failed claim fails the build.
  `atomos test` on an image built without `--test` answers only what is asked
  from outside, and says so rather than counting the rest as passed.

---

## Round 14 — answered 2026-10-18

The owner's answers to Q-145 … Q-177 and to the preflight questions P-01 …
P-54 (numbered Q-178 … Q-231 in [the index](../QUESTIONS.md#settled), P-*n*
being Q-(177 + *n*)), with the principle and the rules that came with them.
[Round 14](round-14.md) is the plan that builds them. Each entry leaves this
page as it is built, like every other.

### The principle

atomos describes **infrastructure state**, nothing that changes while a
machine runs.

- **The socket interface is withdrawn** (Q-143, Q-173, Q-174): no Varlink, no
  group `atomos-admin`, no additions at run time, no YAML export, no conflict
  check at boot, and no access of apps to the keyring.
- **The keyring keeps two jobs** — opening the vault and giving systemd
  credentials — and is called **`atomos-keyring`** (Q-182): its crate, unit,
  claims and pages.
- **`users:` declares every account** (Q-179). Each entry says whether it is a
  service account; a service account is a system account: an id in the system
  range, no home, `nologin`, no password. Every other entry is an ordinary
  account. **No account is made in the background** — the rule "nothing in the
  shadow", CONTRIBUTING §6a.
- **SSH** (Q-178): an account logs in over SSH only where the configuration
  enables it for SSH and says how it authenticates. Root may, by key only.
  Password authentication is forbidden, for every account. `sshd` is hardened
  hard. This replaces the master prompt's §20, "no root login". **Built**:
  `ssh.users: [{ name: root, keys: generate }]`, the key the build makes it,
  `PermitRootLogin prohibit-password`, and the warning
  [`root-over-ssh`](../warnings/root-over-ssh.md) ([`ssh`](../modules/ssh.md));
  how root's key is declared asks Q-250.
- **A WireGuard peer is a device or a site** (Q-183), never a person's laptop:
  the examples and fixtures become a sensor, a branch office, a camera.

### Client certificates

- **Optional, per site** (Q-180): a Caddy site that wants client certificates
  says so and names the client intermediate it accepts; nothing forces them
  elsewhere.
- **The app issues**: an app may issue certificates for a site and gets the key
  of a client intermediate **of its own** (Q-181) from the vault, as a systemd
  credential — a break-in into one app is worth that app's certificates. Caddy
  checks a certificate against the intermediate and hands the verified one on
  as headers, at least its subject and fingerprint, removing any a client sent
  itself; the headers are defined and documented.
- **Issuing, renewing and revoking are the app's**, and so is how the first
  device gets its certificate; atomos opens no public paths for it. The
  documentation recommends certificates of about thirty days, renewed
  automatically.
- **Nice to have, where cheap**: client certificates atomos makes, to be taken
  from the vault and installed on devices.
- **ACME is untouched**: HTTP-01 on port 80 never meets a request for a client
  certificate, and Caddy answers TLS-ALPN-01 before it would ask for one. A
  test proves both.
- The person certificates of [Q-134](#q-134--the-internal-ca-and-client-certificates)
  and `reachable_from[].users` are gone.

### Exposure

- **To the outside, without a warning, only**: SSH (keys only, hardened),
  HTTPS on 443 with 80 as a mere redirect, and WireGuard (Q-183). Anything else
  reachable from outside warns loudly.
- **Web services go through Caddy** as `<name>.<domain>` on 443, 80
  redirecting, their own port closed (Q-161). `proxied: false` is for a
  service of the user's own that does not speak HTTP. **Built**
  ([`caddy`](../modules/caddy.md)): every service on a port is a site, with a
  certificate of the internal CA, TLS 1.3 alone, kept to its own networks, the
  machine's resolver answering its name on each; a port, 443 and 80 included,
  is one listener's. The exposure block opens what it names to the internet,
  each warned of, and says among the decisions what the internet reaches.
- **The user's own HTTP software reachable without the proxy warns, on every
  network**, pointing at the proxy (Q-200). Another own service reachable only
  on internal networks does not warn; reachable from the internet, it does.
  This relaxes the earlier "plaintext anywhere warns". atomos's own SSH,
  WireGuard, Caddy and PostgreSQL are known to be encrypted. There is no
  `tls: own`.
- **What atomos exposes through the YAML is encrypted by default**, with a
  certificate of the internal CA where nothing else is chosen, and plaintext
  is redirected to the encrypted port where it can be. Exempt by protocol:
  DHCP, DNS (DNSSEC), NTP (NTS).
- **Local service to service over a Unix socket** wherever the software can,
  PostgreSQL above all; 127.0.0.1 only where it must; no TCP listener nobody
  needs.
- **Forbidden** (Q-220) — atomos can always avoid it, and it is never right:
  SSH password login, for any account; plaintext logins (telnet, FTP and the
  like, as services atomos writes); plain NTP or unvalidated DNS without the
  explicit opt-out field; TLS below 1.3 where atomos writes the TLS; a kiosk
  running as root; a service running as root; an unsigned package, or a
  runtime whose signature or checksum does not match.
- **Warned** — the operator may choose it: NTS or DNSSEC opted out; own HTTP
  software exposed without the proxy, on any network; another own service
  reachable from the internet; a public site; no Secure Boot keys; PostgreSQL
  or other persistent data without a pool; Node without pnpm; a build step run
  on the host; a self-signed or internal certificate; a missing CAA record;
  missing public DNS for ACME.

### Certificates and ACME

- **Caddy is the one ACME client** (Q-202, CONTRIBUTING §12f), for every
  service, also those without a web page; it may run with no site at all, only
  to obtain certificates. It hands them to whatever needs one — other web
  services, PostgreSQL, NTS — renews them, and has the services reload.
- **Per service, Let's Encrypt or the internal CA**; self-signed always
  selectable. Every self-signed or internal certificate warns, for every
  service and not only web pages: devices must trust it. **Built for sites**:
  `certificate: public` or the internal CA's, which warns
  ([`caddy`](../modules/caddy.md)); self-signed asks Q-246.
- **Let's Encrypt needs** the name in public DNS pointing at the machine and
  port 80 or 443 reachable from outside; the build warns where either is
  missing. CAA is checked at build time; a missing record warns. **Built**:
  both asked of public DNS by the build, each warned of
  ([`public-name-unknown`](../warnings/public-name-unknown.md),
  [`caa-missing`](../warnings/caa-missing.md)); the reachability is the
  exposure block's and the firewall's.
- **Tests never reach the real Let's Encrypt**, only a local Pebble. ZeroSSL is
  the second issuer, for when Let's Encrypt is down. **An expiry watch**: a
  certificate not renewed in time raises a loud journal line before it
  expires. **Built for the internal CA** ([the keyring](../boot/atomos-keyring.md#the-expiry-watch));
  who watches Let's Encrypt's certificates asks Q-248.
- **The internal CA** (Q-162, Q-201): the root lives ten years, the
  intermediates a year at most. The root's key **lives in the vault on the
  machine**, and `atomos-keyring` issues the intermediates afresh from it at
  every boot — no stored state, no pool needed, nothing renewed by hand. This
  replaces Q-134's offline root. `atomos vault ca --renew` makes a new root
  before the old one ends; a claim fails sixty days before it does. **Set it
  and forget it**: everything sustains itself where it can, and that is tested.
  **Built**: the root, its certificate and its key in the vault as `ca_root`;
  the keyring issues the servers' intermediate from it at every start, for the
  units a table gives it to; `--renew`; and Caddy, the first unit given it,
  serves every site with it ([the plan](reverse-proxy.md)). The claim sixty
  days before the root ends, `sites:root_lasts`; and the keyring's watch,
  which says the root's end every day from then, and issues the intermediate
  again before it ends on a machine up for a year, restarting the units given
  it ([the keyring](../boot/atomos-keyring.md#the-expiry-watch)).
- **Key strength** (Q-202): Secure Boot RSA-2048 — UEFI obliges firmware to
  that size only, and a larger one can keep a machine from booting; the
  internal CA P-384 instead of P-256; TLS 1.3 only for Caddy and PostgreSQL;
  SSH, WireGuard, TSIG and the vault unchanged.

### Keys

- **Secure Boot keys are made with OpenSSL** (Q-163) by `atomos keys
  secure-boot` alone (Q-164); the signing is OpenSSL's too since Q-204. An
  image built without them is unsigned and warns loudly at every build.
- **Every key and artifact a build makes is tested on the user's side**, and a
  test prefers the user's own keys and artifacts to keys of its own (Q-159,
  Q-170): the generated WireGuard files, the CA's certificates, the SSH keys.
- **The keys directory** (Q-198): `atomos test <configuration>` reads it beside
  the configuration, as the build does; `atomos test <image>` is given it with
  `--keys`, and without it the report names what it could not check. **Built**:
  the prober is handed `ca-root.crt` and asks every site of the internal CA's
  by it (`sites:trusted`, `sites:audited`) as a device that was given it does;
  it joins as each device whose file is there (`wireguard:joined`); and it logs
  in with each key the build made an account (`ssh:logs_in`).
- **A shadow test vault** (Q-170): derived from the user's real vault plus the
  test's data — the provider's secret for the prober, among others — under a
  passphrase of the run's own. The real vault is neither changed nor used.
  **Built for the image** ([`atomos test`](../cli.md#a-vault)): the same master
  key under the run's passphrase, laid over the vault the image carries,
  handed by credential or typed; **and for the prober**, which stands for the
  provider of the domain with the password or the key the copy holds
  ([the domain's provider](../cli.md#the-domains-provider)).

### Time and names

- **NTS by default** (Q-150): PTB and Netnod, at least three sources; a `time:`
  field for others; plain NTP forbidden but for an explicit opt-out, which
  warns at every build. **Built**: `ptbtime1` and `ptbtime4.ptb.de`,
  `sth1` and `sth2.nts.netnod.se` — two of each operator, so that one server
  that lies is outvoted and an operator that lies finds no majority —
  `time.servers` in their place and `time.nts: false`
  ([`time-without-nts`](../warnings/time-without-nts.md)); chrony told to
  select no source that has not proven who it is (`authselectmode require`),
  whoever adds one; Debian's pool and its plain-NTP DHCP servers gone with
  Debian's `chrony.conf`. Claimed on the machine and proven by chrony as
  machine and world, the world's clock served by the prober with a
  certificate of the test world's authority (Q-243 and Q-244 ask what is
  left).
- **The network's own time server first** (Q-190): every machine first tries
  the server its network names by DHCP, over NTS; the YAML's servers are the
  fallback, and the YAML says so. DHCP names an address and not whether it
  speaks NTS: NTS is tried at that address and the YAML's servers taken where
  it fails. atomos serves its own clients NTS only. Plain NTP is never used. What
  tells chrony at every change of network is asked first (Q-243); serving NTS
  waits for the certificates Caddy hands out (W5), and until then a machine
  that runs a network serves it plain NTP.
- **dnsmasq validates DNSSEC** (Q-151): `dnssec-check-unsigned` off, the time
  check after the clock is set, its cost measured; an opt-out warns.
  **Built for a machine that serves networks**: against Debian's root
  anchors, the time check waiting for the clock (`dnssec-timestamp`),
  `dnssec-check-unsigned` on as Q-234 recommends; tested against a world the
  prober serves signed, whose one forged name the machine refuses. A pure
  client validating behind a network that cuts what a validator needs
  resolves nothing, so its fallback is asked first, Q-242. The opt-out is
  `dns.dnssec: false`, warned at every build
  ([`dns-without-dnssec`](../warnings/dns-without-dnssec.md)); the cost is
  six milliseconds for a name not yet cached and nothing after, three times
  the questions and two megabytes
  ([measurement 0053](../measurements/0053-what-checking-names-costs.md)). dnsmasq
  stays — no second resolver, no DNS server of our own — and caches on every
  level where it helps. DNSSEC is signature checking over plain DNS: the
  served networks get plain DNS with the signatures passed through, so
  nothing breaks for an old client.
- **A change of network**: NetworkManager gives dnsmasq the new servers;
  validation and caching go on in the foreign network. A router that strips
  the signatures is tested, with a defined behaviour and message.
- **A captive portal** only where a network allows it (`captive_portal:
  true`): DNSSEC loosened for it alone and only until the portal is passed,
  warned at build time; never detected automatically.
- **A validating resolver on every machine** (Q-191): dnsmasq answers the
  machine itself. A pure client may fall back to resolving without DNSSEC
  where nothing else works, every fallback a journal line; a machine in the
  router or server role — one that serves networks itself — never.

### The test foundation

- **What is tested is what ships** (Q-146, Q-184): the shipped root file system
  is unchanged, and the test's parts — the daemon, the claims, the test CA,
  the shadow vault, a console on the serial line — are an extra UKI section
  `atomos-init` lays over the root before it switches to it. The test image is
  in the cache, named by the real image's digest, never in the output or the
  project folder.
- **`atomos test` and `build --test`** (Q-146, Q-185): `atomos test` builds or
  fetches the image, derives the test image and tests; `build --test` builds
  and tests right after. Without KVM a build is built and not tested, saying
  why. No command builds a test image alone. **Built**: `atomos test <image>`
  derives and tests, `atomos test <configuration>` builds into the run's
  directory in the cache and tests, `build --test` builds what ships and
  tests it, and the acceptance harness boots images derived by the same
  function.
- **The user's tests** (Q-147, Q-186): a `tests:` block of typed kinds and
  `command` (run on the machine, no shell). The catalogue, growing as needed:
  network (`port`, `route`, `ping`, `resolves` with `dnssec`, `http`, `tls`,
  `ntp`, `dhcp`, `mtu`, `latency`, `throughput`), services (`unit`, `process`,
  `socket`, `journal`), files (`file`, `directory`, `mount`), system
  (`sysctl`, `kernel`, `user`, `time`, `memory`, `disk`, `hardware`), security
  (`exposed`, `encrypted`, `audit`), data (`postgres`, `container`). Every kind
  negatable, with a time limit, never retried, documented with an example.
  Every facility there is, offered: any test case coverable with built-in
  means.
- **The disturbed world** (Q-148, Q-187): runs that disturb the environment —
  DHCP gone, DNS gone, a cable pulled and plugged, PPPoE dropped, a reboot, a
  disk full — and check the recovery; what cannot recover is recorded with
  why. Every test and every disturbance runs by default; options leave out
  single tests or whole categories, above all the slow ones. Pairwise
  configuration variants run in our own suite. **Built for six**:
  `atomos test` pulls every cable and plugs it back, hangs the provider up
  on a dead line, takes DHCP away past a lease and the world's resolvers a
  while, presses the reset button and reboots the machine cleanly, once
  every claim held, each by default where the machine depends on it and
  followed by every claim asked again on both machines; `--leave-out`
  leaves out all or one ([disturbing it](../cli.md#disturbing-it)), and
  claims too: an id, a kind or a family, which neither machine asks
  ([leaving out what it asks](../cli.md#leaving-out-what-it-asks)). A full
  disk waits for Q-265.
  The cables found their first fault at once: a served network's resolver
  that did not answer again, as its address went with the carrier and dnsmasq
  did not bind to it when it came back; a written address now stays while the
  cable is out ([measurement 0058](../measurements/0058-a-cable-pulled-out.md)).
- **The long run** (Q-149, Q-188): a machine living weeks with its clock
  stepped and its load replayed; nothing fills up. Well under half an hour; the
  whole suite under an hour; each section runnable on its own; everything in
  parallel. Load and performance tests besides: the machine driven to its
  limits to see how everything behaves — not hardware benchmarks. **Built for
  the acceptance tests:** each a process of its own, four at a time, every
  one's time in each run's log with its trend, each runnable alone, and a
  merge held to its hour
  ([measurements 0050](../measurements/0050-acceptance-tests-in-parallel.md) and
  [0066](../measurements/0066-acceptance-tests-four-at-a-time.md)).
  The long run itself is not built.
- **A third tier, `long`, every night** (Q-189): the long run, variants of all
  fixtures, long AFL campaigns, mutation tests, measurements. Its failures are
  failures like any other, fixed before the next merge. **Built in part**:
  `ci/run-all.sh --tier long` runs every stage of the merge tier with the
  acceptance tests leaving nothing out -- every disturbance, every claim --
  each fuzz target for half an hour, and the `mutation` stage, every mutant
  of the core every night ([measurement 0062](../measurements/0062-mutants-of-the-core.md)).
  How it starts every night is Q-235's; the long run waits on Q-266. The
  configuration's pairwise variants are booted, every one, each night, and
  one a merge ([the variants](../build/modules.md#the-configurations-variants)).
- **The PPPoE simulator** is a host-side crate of its own (Q-157), used by the
  acceptance tests and `atomos test`, forwarding IP over a second wire to the
  prober, with the ugly cases. **Built**: `atomos-pppoe`, the account and the
  password the image's world and the test's copy of its vault give, IP to the
  prober and back ([`atomos test`](../cli.md#a-provider)); PAP or CHAP, the
  other taken where a machine asks for it; and the ugly cases — it hangs up,
  its line goes dead and comes back, and every session after the first is a
  new one with the next address. A machine is held to dialing again after
  each. They found that a machine noticed no dead line at all: pppd asks
  nothing by default, so every PPPoE profile now asks every ten seconds and
  gives the line up after three unanswered, and NetworkManager dials again
  however long it is gone (`networks:pppoe_keepalive`).
- **The test CA** only in the test image's trust store; the report says so
  (Q-169).
- **`atomos-first-boot.service` and its claim go** (Q-149): the claim is now
  that the machine ID is the ESP's and the same at every boot. **Built.**

### The kiosk

- **Chromium's connections to Google** stay, documented and measured again
  with each version (Q-153).
- **Allow and deny with wildcards** (Q-153, Q-194): a readable format of our
  own, translated to Chromium's: `*.example.com` for every subdomain, paths by
  prefix, the most specific entry wins, a tie goes to deny. Tested against
  real Chromium, redirects included, and documented thoroughly.
- **`PrivateDevices=yes`**, the console, `/dev/dri` and `/dev/input` bound in;
  a claim asks what the processes can actually open (Q-154).
- **One device vocabulary for the kiosk and for services** (Q-193): `gpu`,
  `audio`, `microphone`, `camera`, `serial`, `tpm`, `kvm`, `tun`, each
  documented with the device files it opens; the kiosk always has the console
  and input.
- **A kiosk as root is forbidden**; `kiosk.needs_root` goes (Q-226). **Built.**
- **No restart on hotplug** (Q-231): what was there at boot counts; changed
  hardware means a reboot, documented. **Built** with the kiosk's own `/dev`:
  new nodes of what it holds appear, a new kind of device does not.
- **`PrivateDevices=yes`** for the kiosk: **Built** (Q-154). **Allow and deny
  with wildcards**: **Built**, held to Chromium itself; `*.example.com` is the
  domain and every name under it, Chromium's own meaning (Q-153, Q-194).

### The firewall

- **The flowtable fast path** (Q-155, Q-195): researched first, and built where
  the general consensus says it is recommended and pays. Its conditions: no
  security disadvantage, no limit ever bypassed, the firewall never failing
  for a missing device; a table of its own loaded after the networks are up,
  used only where no limit applies; hardware offload later; the security
  proven by tests. Measured on the owner's machine and in virtual machines
  (virtual 10 GbE links), in namespaces of their own: the owner's internet
  connection is never cut or disturbed.
- **Connection ceilings per client** (Q-156, Q-196): concurrent forwarded
  connections (about a sixteenth of the connection table) and the rate of new
  ones; on by default, measured, raisable per group. The image sets the
  connection table's size itself, to a measured value, and the ceilings are
  fixed shares of it in the ruleset: static and claimed. **Built**: the table
  131,072 whatever the memory (measurement 0051), 8,192 connections at once
  and 256 new a second a client, `connections:` per group.

### WireGuard

- **A peer's file** (Q-158): the endpoint is the server-level `domain` (kept by
  DynDNS), else a fixed public address, else the build refuses. Split tunnel
  by default; `tunnel: full` per peer (Q-197), refused where the network has no
  way out. The Raspberry Pi with sensors, reachable and pingable from the
  office: tested and documented. **Built**
  ([`wireguard`](../modules/wireguard.md#a-device-whose-key-is-generate)): the
  pair in the keys directory and the file beside it, held to WireGuard's own
  tools; `tunnel: full` and its way out; the sensor joined from the internet
  with its own file on a booted machine.
- **The prober as a peer** (Q-159): with the real generated client files;
  `--peer` borrows keys; otherwise the test makes its own in the temporary
  test image. **Built for the generated files**: `atomos test` hands the
  prober every device file in the keys directory, and it joins as each
  (`wireguard:joined`, `wireguard:out`). **And the test's own keys**
  ([Q-251](../QUESTIONS.md#q-251--a-network-whose-devices-keys-the-test-holds-none-of)):
  on a network where the build made no device's pair, a device of the test's
  own, which a test image alone lets in; and a device's own file, handed with
  `--peer`, which the prober stands as instead.
- **Whether clients reach each other is a property of the network** (Q-160,
  Q-199): `clients: together | isolated`, `together` by default everywhere.
  There is no "VPN network": the user declares networks, and WireGuard peers
  join one. The separation of a VPN network's peers built for Q-160 goes
  without replacement. On a wire, isolation is the switch's job —
  documented. **Built**, and peers name no account (Q-183).

### The system

- **`wtmp`, `btmp`, `lastlog` leave the image** (Q-145); `wtmp.db` stays, a
  documented exception to the journal rule. **Built.**
- **Debian's `dbus` on every image** (Q-165). **Built.**
- **zRAM on every image**: zstd, about half the memory, measured and tuned.
  The root file system and everything without a pool lives in memory, and
  those are the pages zRAM compresses well. **Built**; measured and tuned
  under load with the long run.
- **A machine that runs for ever** (Q-229): without a pool, every service gets
  a RAM disk of its own, bounded in size, for what it writes, and the overlay's
  upper layer is bounded below what the machine needs to run. Every bound is a
  claim; the long run drives each writer to its bound and proves the machine
  runs on. Each login gets a cgroup of its own with its own bound; `/tmp` per
  user, with a quota. The bounds are for what lands in memory only — a pool or
  another persistent medium is not bounded by them — and a service that needs
  much raises its bound in the configuration; the default is sensible. Tested
  very thoroughly in both directions: nothing legitimate choked, nothing that
  endangers the rest let through. **Built for logins** (measurement 0052):
  each a session of its own holding a fifth of the memory, in `user.slice`,
  which holds a quarter, none of it in swap, with a `/tmp`, `/var/tmp` and
  `/dev/shm` of its own, a tenth each —
  no kernel quota on tmpfs in Debian's kernel, so a tmpfs per login instead.
  **And for every service**: its `/tmp` and `/var/tmp` one tmpfs of its own and
  its `/dev/shm` another, a tenth of the memory each, gone when it stops
  (`PrivateTmp=disconnected` in the baseline); and the kiosk's state, a tmpfs
  of a tenth; and the overlay's upper layer, half of the memory where it
  was 80 % — filled, the machine runs on. Raising one service's bound is not
  a line of its unit in systemd, and is asked as Q-240.

### Dependencies

- **Always linked dynamically against Debian** (CONTRIBUTING §3): the version
  of Debian's official `-dev` package, everywhere — `atomos-keyring` and
  `atomos-dyndns` too, which were static against musl. Debian's security
  updates reach every program one way, and there is no second place to keep.
- **OpenSSL from Debian everywhere** (Q-203, Q-204), the keyring and DynDNS
  included; rustls goes; one cryptography library.
- **OpenSSL first** (Q-205): PEM, base64, DER pieces and digests from OpenSSL;
  what is left is written here, each with tests — the changing terminal lines
  (for `indicatif` and `console`), the `--verbose` logger (for `tracing` and
  `tracing-subscriber`), the tar reader (for `tar`, behind the existing fuzz
  target). `clap_complete_nushell` is dropped without replacement;
  `lzma-rust2` is replaced by Debian's liblzma. Cryptography is never written
  here.
- **D-Bus through the `dbus` crate** (Q-152, Q-192): Debian's libdbus,
  dynamically linked, synchronous; §15.8's exception for async goes.
  AFL-2.1 joins §11's licence list, with its reason.
- **The crypto rule**: always the widespread standard, never home-made,
  everything as strong as possible.

### Apps

- **One block, `apps:`** (Q-217): a program already in the image as a package
  is an app without a build step; `services:` merges into it. One way to run
  something, one page.
- **No framework adapters** (Q-166). Presets: web apps (a runtime and a target
  path; always behind Caddy), Rust, and a general one for an own app with a
  service, the proxy settable. Tests and type checks are the developer's.
- **Runtimes** (Q-206, Q-207): Node and Bun; Deno is struck, and Q-207 with it.
  Node takes its newest LTS, Bun its newest release; an app may pin a version.
  Each runtime's signing key fingerprint is fixed in atomos and recorded in a
  decision, changed only by a commit that says why; a key change stops the
  build; every release is pinned in the lock file (Q-168).
- **An app** (Q-167): its source — a git repository by URL and branch or tag
  (GitHub, GitLab or self-hosted; an SSH key or token only through the vault)
  or a local path, a fresh clone recommended; its build and test commands; the
  path to its artifact — a file or a folder, its place in the image
  adjustable, ownership and modes set by atomos, no copy command. Fetched,
  built, tested only when testing, and the artifact put into the image; built
  again only when its source changed; a build may use the internet.
- **Git** (Q-209): Debian's `git` inside the sandboxed build environment; a key
  or token only for cloning; the commit recorded in the lock file and the
  build log.
- **The working folder counts** (Q-211): where the configuration sits in the
  app's own project, the folder's current state is built, not the committed
  one. No commit is forced for a test build.
- **Build environments**: the official way is atomos's clean, reproducible
  build environment, an image of its own built in parallel — web (Node, Bun)
  and Rust first, Go and C/C++ later, many builds at once. **Building on the
  host is no feature** (Q-210): no mechanism and no supported way; host
  commands in a build warn. Node without pnpm warns.
- **Rust** (Q-212): the Rust project's official toolchain, checked against its
  signing key, whose fingerprint atomos carries, and pinned in the lock file;
  the newest stable by default; the app's `rust-toolchain.toml` honoured.
  Debian's rustc is too old.
- **Where an app listens** (Q-208): a port on 127.0.0.1 by default (`PORT`,
  `HOST=127.0.0.1`); `listen: socket` hands an app that can use one a socket
  path, in the variable the app knows. Caddy speaks to both.
- **Caches** (Q-213): global — digest-checked downloads (base images, Debian's
  packages, runtimes, toolchains), the build environments and the build steps'
  results; per project — the apps' builds, in `.atomos/` beside the
  configuration. The global ceiling is 50 GB, settable with
  `ATOMOS_CACHE_SIZE` or `--cache-size`; per project 20 GB; the least recently
  used goes first. Nothing unchanged is built again; the execution tree is
  optimised. The cache's page says why the number may be settable now.

### PostgreSQL

- **Debian's PostgreSQL**, databases declared in the YAML, root administering
  through the socket by `peer`, without input.
- **A connector role per app** with the databases it lists, READ or
  READ+WRITE on whole databases — READ+WRITE including DDL, for an ORM's
  migrations — never security information or server settings. Local: the
  socket and `peer`, no password, nothing in the vault. From outside only
  where declared: generated credentials in the vault, visible from the
  configuration, TLS with an internal CA certificate.
- **The connection string** (Q-214): `DATABASE_URL` as a libpq URI over the
  socket, with `PGHOST`, `PGUSER` and `PGDATABASE`; with several databases a
  `DATABASE_URL_<NAME>` each and no plain `DATABASE_URL`; from outside the same
  with `sslmode=verify-full` and the internal CA's certificate. Npgsql's own
  form documented. Tested against `psql` and real drivers.
- **Two apps writing one database** (Q-216): an owner role per database that
  cannot log in; each writing app is a member and works as it, so what one
  creates the other can change; reading apps get read access to future tables
  through default privileges.
- **Without a pool** (Q-172) PostgreSQL runs in memory, with a loud warning.
  The general rule: a configuration that makes no sense without persistence
  warns.

### Containers

- **Root's Podman, `UserNS=auto` per container** (Q-175); rootless is not
  taken (pasta is slower, the firewall controls it worse, and it needs an
  account and a systemd instance per container).
- **The units** (Q-218): Quadlet units under a drop-in of their own — the
  baseline holds, and only what Podman demonstrably needs is loosened, each
  loosening named with its reason and measured by leaving it out. The
  containers are hardened with Podman's own means: a read-only root where
  possible, no new privileges, capabilities dropped, seccomp, `UserNS=auto`.
- **Pods** (Q-215): several containers bound into one Quadlet unit with a
  shared network.
- **The network** (Q-176, Q-219): `firewall_driver = "none"`; Podman still
  makes the bridge, the veth pairs and the addresses; atomos writes every
  container rule statically into its one ruleset — forwarding into the
  networks allowed, masquerading out, port forwards to the container's fixed
  address, the limits. A container network is declared in the YAML like every
  other network, and every container or pod joins one; none is made in the
  background. The address is derived from the name, stable and reproducible,
  or set by hand. Tests for start, restart and a Podman update. A firewall
  driver of our own is not taken.
- **PostgreSQL from a container** (Q-215): a fixed id range per container,
  mapped to the app's role by an ident map — no password, static, the id
  reported by the kernel and so unforgeable from inside; the ranges never
  overlap, which is tested.
- **The store** (Q-177): an image's layers folded into one, no whiteout
  devices, decision 0005 keeping no exception; atomos writes Podman's store
  directly, tests per Podman version that Podman still reads it, and the
  summary shows the memory it costs.

### The command line

- **The progress bar at the bottom goes**, and the last small bar in the
  download line too (Q-221): the line shows the bytes in words, "12.3 MiB of
  40.1 MiB", with the spinner.
- **Every test's result as it comes**, the summary kept. **Built**: a line per
  claim as its answer arrives ([`atomos test`](../cli.md#atomos-test-file)).
- **`atomos test <configuration>`** builds the test image itself. **Built**:
  it builds the image into the run's directory in the cache and tests the
  image made from it ([the command](../cli.md#a-configuration)).
- **The configuration in the working directory** (Q-222): exactly one
  `*.atomos.yaml` is taken; with none or several the command says what it
  found and asks for a name.
- **`atomos init`** (Q-223): the configuration named after the directory, with
  the app already recognised (`package.json` the web preset, `Cargo.toml` the
  Rust preset) and every other block commented out; the vault, its passphrase
  asked for; the keys directory; `.gitignore` lines for the keys directory and
  the project cache. **The vault is committed, not ignored** — it is sealed,
  and the team that builds needs it — so `init` demands a strong passphrase and
  checks it against sensible minimums. Two patterns: an empty folder, `init`,
  and git clones; or `init` in an existing codebase.
- **The vault's commands** (Q-224): `init`, `set` (from input, standard input
  or a file), `generate` (a random secret of a given length), `remove`,
  `rename`, `list`, `passphrase` (change it, everything resealed), `check`
  (open and check every entry), `ca` with `--renew`, `wireguard` with the
  peers' keys, and `show --reveal`, which prints one secret in the terminal;
  Secure Boot under `atomos keys`.

### Warnings

- **A catalogue of warnings and errors** (CONTRIBUTING §6a): categories —
  security and configuration sense at least — an identifier per entry,
  documented and lookup-able, kept and extended continuously. Every warning a
  build raises is collected at its end in one overview.
- **Acknowledging a warning** (Q-225): by its identifier, and only with a
  reason, a mandatory field beside it in the configuration; without the
  reason the acknowledgement is refused. A hard error can never be
  acknowledged.

### Modules and tests

- **The full module contract** (Q-230): every module ships its part of the
  schema, its golden cases, its oracle, its claims each with a negative
  counterpart and a breaker, its fault injections, its virtual-machine
  scenario and its page; the contract stage refuses a module missing any, and
  the module test kit makes each a few lines. Every existing module is brought
  up to it. **Built so far**: the golden cases; the breakers
  ([breakers](breakers.md)) — every claim carries one, the daemon breaks each
  that held on a boot that asks it to, a claim's kind breaks what a file says,
  and every module breaks what its commands answer, so that no claim is
  without a breaker or a reason but those about hardware no acceptance test
  boots; `atomos test --break` (Q-239) breaks what a machine claims on its
  wires and with its disks — the prober's claims too, the machine breaking
  each while the prober asks it — and the acceptance tests run it on every
  fixture they boot through `atomos test`; a unit test holds every module's
  claims to it ([breakers](breakers.md), with what breaking found); and
  every module's oracle, virtual-machine scenario and fault injections are
  rows of one table its test holds, what is not there yet written as such
  ([the rest of the contract](../build/modules.md#the-rest-of-the-contract)).
- **The environment as code** (W3): a machine's hypervisor asked over QEMU's
  monitor protocol, and its daemon asked again after something was done to
  it ([asked on its line](../boot/testd.md#asked-on-its-line)). **Built so far**: a cable
  pulled and put back, and the reset button, on the router of the acceptance
  tests — the network over the cables down while they are out, and every
  claim holding again once they are back and after the reset. Cards and disks
  added and taken away, and the clock, are next.
- **The analyses are taken**: A1's proposals — the module contract, breakers,
  golden files, a pairwise generator over the schema, the environment as
  code, acceptance tests in parallel, test times measured, mutation tests,
  composition claims, the module author's fast inner loop — and on the user's
  side the security scan by default -- **built** for every port asked from
  every network against the ruleset (`firewall:answers`,
  [measurement 0060](../measurements/0060-every-port-from-every-network.md)),
  the audits of every site and SSH server, and the run's traffic captured
  and looked through for plaintext (`traffic:encrypted`,
  [what crossed the wires](../cli.md#what-crossed-the-wires)) -- and a report
  for a CI
  (`--report junit`, **built** as `--report junit=<file>`);
  A2 as P-15, P-27 and P-28 changed it; A4 with P-02's and P-03's corrections.
  They are kept in [round 14](round-14.md#the-analyses).
- **Older decisions** (Q-227): the newer stands, and each older entry says what
  replaced it and when.
- **`third_party`** (Q-228): there is none, and decision 0014 never mentioned
  one; nothing to delete.
