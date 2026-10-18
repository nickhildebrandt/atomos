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

**Built:** the early unit and `atomos-agent` holding the open vault (points 2
and 3, by the passphrase and by a VM's hypervisor credential — [decision
0031](../decisions/0031-the-vault-opened-at-boot.md)), and NetworkManager's two
secrets through the agent ([decision
0032](../decisions/0032-networkmanager-asks-the-agent.md)), and the table of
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
3. **`atomos-agent` holds the open vault** — the one process with the master
   keys in memory (`secrecy`, `zeroize`), confined like every unit, answering on
   a Unix socket only.
4. **The build writes a table** — each entry and the unit allowed it — from the
   `vault:` references and the modules that consume them. The agent asks the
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
made by Debian's `sshd-keygen` on the first boot, kept by the agent and given to
`sshd` as a systemd credential through the agent's socket, Debian's unit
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
it when it makes the pool, the agent at boot, before the pool is mounted. Any
image built from the same vault file opens the pool; a vault made anew
(`vault init`) does not, as it does not open the runtime vault either — moving
to a new vault is the updater's.

## Q-132 — How WireGuard and the exposure block are written

**Built:** the `wireguard` block and its check —
[the schema](../schema/README.md#wireguard-joins-a-network-it-never-makes-one) —
the server key's command, a network of the VPN's own and a network with a
wire joined beside it ([`wireguard`](../modules/wireguard.md)). **Left:** the
peers' files and the prober as a peer — the rest of [the plan](wireguard.md) —
and the exposure block with the reverse proxy.

**1a, 2a, 3a**, as recommended. What they are was settled before: WireGuard
joins a network and never creates one (Q-017); exposure is one global block,
`reachable_from` stays internal (Q-018).

**1a — a `wireguard` block, written like `ssh`:**

```yaml
wireguard:
  - network: office            # joins it: the peers are clients there,
    port: 51820                # its routes apply to them; default 51820
    peers:
      - name: nick-laptop
        user: nick             # whose device; a name `users` declares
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
given the private half as a credential through the agent (decision 0033), never
on a disk.

## Q-133 — The reverse proxy

**Planned:** [the reverse proxy and the internal CA](reverse-proxy.md), in six
steps; what a service's `reachable_from` means once the proxy is there is
Q-161.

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

**Built:** `atomos vault ca`, step 1 of [the reverse proxy's
plan](reverse-proxy.md) ([decision 0036](../decisions/0036-rcgen.md)); its
lifetimes are Q-162. **Left:** the image's half, with Caddy, and the client
certificates in step 4.

**Way a: a root and two intermediates**, made once by `atomos vault ca
<configuration>`:

- the root's key **in the keys directory alone**, offline (decision 0013);
- the **server intermediate's** key **in the vault**, given to Caddy as a
  credential through the agent (decision 0033);
- the **client intermediate's** key in the keys directory, where the build signs
  each person's client certificate and hands it over beside the keys of `keys:
  generate`.

The image carries the root certificate and both intermediates' certificates,
nothing private. A client certificate is required in a `reachable_from` entry,
the persons named the way `ssh.users` names them:

```yaml
services:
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
machine answers from inside. **Left:** the record asked of the prober,
standing for the provider (step 4 of [the plan](dyndns.md)), which waits on
Q-169 and Q-170.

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

**Planned:** [how it is built](the-socket.md), which waits on Q-173 (how an
addition takes effect) and Q-174 (what an addition says).

**1a, 2a, 3**, as recommended.

- **Additions only, kept on the first pool, never over what the YAML
  declares**: a WireGuard peer, a firewall group's client. A name the YAML
  declares cannot be written; one written that a later image's YAML declares
  too stops the agent at boot, as a name in both vault halves does. `atomos`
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
[`atomos test <image>`](../cli.md#atomos-test-image), under the ninth
exception of §15 — a trunk among the wires. **Left:** PPPoE, `testssl.sh`
with the first service that speaks TLS, and `atomos build --test`.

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
