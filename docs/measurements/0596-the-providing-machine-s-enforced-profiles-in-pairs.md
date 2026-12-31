# 0596 -- The pooled machine providing a network, the resolver's front enforced among its profiles, in paired starts

**Date:** 2027-01-01
**Sibling:** [0558](0558-one-loader-for-every-enforced-apparmor-profile.md),
the pooled machine's row of the same test, whose form this record follows.
**Question:** What does loading the enforced AppArmor profiles add to the
start of the pooled machine made a router -- providing a network, whose DNS
it serves over TLS -- now that the resolver's front,
`atomos-resolver-tls.service`, brings its own profile, enforced
(built before D-20270101-0213, which keeps it)? Does the front run under that profile, answer a name
over TLS, and does AppArmor refuse nothing? The gate of every name that
joins `ENFORCED` (D-20261230-1133): one pair, with its counts, the machine
as its row (the coordinator's ruling of 2027-01-01).
**Answer:** Yes. The front runs under its own profile, enforced, and
answers a name over TLS; AppArmor refused nothing in the boot. The one
loader stayed one unit, one run of the parser and one root process with
`CAP_MAC_ADMIN`; it loaded five profiles where the pooled machine's loads
four. The loader's run took 14 ms more than in the unenforced boot, its
wall 8 ms less: the fifth profile costs the loader nothing a pair on this
host can tell. The front waited last on `atomos-vault-opened.service`, not
on the loader, so the load lies off its path; its activation moved by
3.3 s, with the vault's record and kept units ahead of it by 3.9 s, which
is the host's spread (below), not the parser's. What the load adds to the
start is said as the difference of the pair's two starts, never as a
moment of either.

## Input

The pooled fixture (`data/machines/pooled/pooled.atomos.yaml` of
atomos-cli) in the form `PROVIDING` (`crates/atomos-cli/tests/common/fixtures.rs`),
the form the trace of roadmap M4.9 boots
(`apparmor::a_router_s_profiles_load_in_its_guest_and_its_services_keep_to_the_trace`):
the network `private` provided, tagged with VLAN 10 on the card `lan` is
on, with its range and pool of addresses, in a project with the domain
`home.arpa` and its Management Plane on the machine. It serves the DNS of
`private` over TLS, so it runs the front. Its enforced units are those of
`ENFORCED` it runs, as its claims name them: the pooled machine's own --
0558 measured three, `atomos-zfs-arc`, `atomos-device-vault-record` and
`atomos-device-vault-kept` -- and the front, each named by `AppArmorProfile=` and loaded by the one loader,
`atomos-apparmor-profiles.service`, in one run of the parser,
`/usr/sbin/apparmor_parser --replace --skip-cache -- <profiles>`.

The tree: the block feat/clientdns-c4 at 9b32ee54d2b, on the clientdns
series (6362b100108) laid on tcpaccepting and dnsonce2 over cut 7's
joined top 1e482aeb1c7, with the test's table of machines. The image is built once and booted twice, in turn:

- **enforced**: as built;
- **unenforced**: the same image with drop-ins the test lays, as 0558's.
  The loader's `ExecStart=` is replaced by `/bin/true`, and every unit of
  `ENFORCED` has its `AppArmorProfile=` reset. The units, their walls and
  their order stay the same; only the parser's work is taken out.

## Hardware

A QEMU/KVM guest with one virtual processor and 2 GiB of memory, running
the image's kernel. The host, its processor and its load at the run's
start are recorded with the run.

## Command lines

`cargo test -p atomos-cli --features qemu --test qemu --
enforced::what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs
--exact --include-ignored --nocapture`, through `vm-qemu.sh`
(`crates/atomos-cli/tests/qemu/enforced.rs`). The test measures each
machine of its table `MEASURED` in turn -- `pooled`, 0558's row, then
`providing`, this record's -- each in a directory of its own, and prints
`MEASURED machine <name>` before its boots. After each boot's claims it
reads what 0558 says it reads, as root over SSH. In the enforced boot it
also holds:

- nothing refused: no `apparmor="DENIED"` in the boot's journal;
- the front under its profile: the kernel lists `atomos-resolver-tls
  (enforce)`, its unit names it by `AppArmorProfile=`, and its process's
  `/proc/<pid>/attr/apparmor/current` says it, enforced;
- the front answering: `dig +tls +tries=3 +time=5 +short @<address>
  localhost A`, asked on the machine of its address on `private`, is
  answered `127.0.0.1`, as the claims of Unbound's port of the front ask.

For each pair it prints `MEASURED added providing <pair>`: each moment of
the enforced start less the unenforced one's, in microseconds -- the
loaders' runs and wall times summed, when each enforced unit became
active, when `local-fs.target` and `multi-user.target` were reached.

## Results

The counts, for each boot:

| Boot | Loader units started | Runs of the parser | Parser's processes | Root processes with `CAP_MAC_ADMIN` | Profiles loaded |
| --- | --- | --- | --- | --- | --- |
| enforced | 1 | 1 | 5 | 1 | 5 |
| unenforced | 1 | 0 | 0 | 1 | 0 |

What the profiles' load adds to the start, the enforced boot less the
unenforced one, in milliseconds:

| Pair | Loaders' run | Loaders' wall | `atomos-zfs-arc` active | vault record active | vault kept active | `atomos-resolver-tls` active | `local-fs.target` | `multi-user.target` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 14 | -8 | -889 | 3872 | 3900 | 3350 | -500 | 3656 |

The unit each enforced unit waited on last, in both boots:

- `atomos-resolver-tls.service` waited on `atomos-vault-opened.service`
  in both;
- `atomos-zfs-arc.service` on `systemd-modules-load.service`,
  `atomos-device-vault-record.service` on `atomos-vault-opened.service`
  and `atomos-device-vault-kept.service` on the record, in both;
- `atomos-pcrphase-pools.service` on `systemd-tpm2-setup-early.service`
  in the enforced boot and on `systemd-pcrmachine.service` in the
  unenforced one.

The same run measured 0558's pooled row again first: the loader's run
+92 ms and its wall +104 ms, `local-fs.target` +1280 ms and
`multi-user.target` +6567 ms, the vault's record and kept units each
+6.3 s. A run before it on the same host (whose providing boot the
front's read of `/usr/share/zoneinfo/Etc/UTC` stopped, since written
into the trace) gave the pooled pair +110 ms, +112 ms, +1336 ms and
+8972 ms.

## Reading

The one loader stayed one unit, one run of the parser and one root
process with the front's profile added, as D-20261230-1133 asks, and the
loader does not lie on the front's path: the front waits on the vault's
opening, which the loader finishes long before. The loader's own run
moved by +14 ms with five profiles where the pooled machine's moved by
+92 ms with four, so the fifth profile's parse is below what one pair
resolves.

The pair's start moments spread by seconds that no profile explains:
the vault's record and kept units, which wait on the vault's opening and
nothing of AppArmor's, moved by +3.9 s here and by +6.3 s and +9.0 s in
the pooled pairs, and `atomos-zfs-arc.service` came 0.9 s earlier in the
enforced boot. The host was loaded (1.00 per core at the run's start,
atomos-build7, 64 cores). Those differences are the host's, not the
load's; a quiet host would give tighter pairs, and 0558's pooled row
stands as it was measured. The front's 3.3 s follows the vault's units
it starts after.

The front's profile read `/usr/share/zoneinfo/Etc/UTC` in the first run
(the C library's local time through `/etc/localtime`, a read the
keyring's, Kea's and Unbound's traces hold alike), refused while
enforced; the trace holds it now, with the keyring's read of the front's
credential table, the rows the trace test asked of this change.
