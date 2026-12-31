# services

## Summary

A program run as a native service of the operator's own (M3.22,
[Q-314](../QUESTIONS.md#settled)): a general building block, not a module per
kind of application. A service says what it is -- its program, the Debian
package that brings it, the protocols it speaks and the networks that reach
them, what it reads -- and atomos writes its unit, under the baseline every
unit of atomos's carries, opens the ports of what it speaks on the networks
it names and on no other, and claims all of it on the running machine.

A service says what it speaks, never which port (Q-336): an application
protocol of [atomos's catalogue](../schema/protocols.md) -- `https`,
`smtp`, `postgresql` -- whose standard gives its ports, so that the
documentation and the risk analysis understand what is meant. Whether the
internet has any business reaching it is the protocol's judgement, wherever
it listens: PostgreSQL moved to 15432 is a database, and a web application
on 5432 is none.

M3.22's first slice was enough for the test laptop to serve its release
page over plain HTTP to its home network with Debian's nginx
([Q-332](../QUESTIONS.md#settled), [the example](#example)). Its second
gives a service [the devices it names](#devices), in the one vocabulary it
shares with the kiosk (Q-193), [the services it requires](#requires), and
[what it keeps](#what-a-service-keeps) in a dataset of its own on the pool
that outlives an update -- each proven on a booted machine. Since
the coordinator's ruling of 2026-12-24 a native service is the project's
own: a foreign program runs in a development environment, a container or a
virtual machine, never as a native service (D-20261223-0653-3). The
project's own program is a finished one: atomos never builds a person's
software from source (Q-709, D-20261226-2106), so a service runs a program
the project brings by [`files`](files.md), one the image has, or one
`package` brings while the image's Debian path lasts; what the program
needs beside itself, an interpreter or a library, the project brings and
tends the same way. Which of a project's programs run here and which as
workloads of the site's cluster is Q-314's, as the coordinator's ruling of
2026-12-30 22:04 reads it with Q-709: server workloads, HTTP and anything
behind a reverse proxy in the cluster, from a finished image; a program
near the hardware, one small and self-contained and one that changes the
system itself as a native service. [Choose where a program of your own
runs](../../manual/src/guides/services/choose-where-a-program-runs.md), the
guide, says so with one example of each.

What the build writes for a service:

- **Its package, where it names one**, installed as packages are
  ([`apt`](apt.md)), in a step of its own that the plan can put first: a port
  changed is not a package installed again. **The units the package enables
  as it is installed do not start**: the image's preset disables them, as
  [`apt`](apt.md#a-plain-package-brings-programs) applies it after every
  install (Q-398). The package
  brings the program; the service is the unit atomos writes, and the
  package's own unit would run the program a second time, unconfined and on
  the same port. The package's units themselves stay as they were shipped
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), and
  the build says so among its decisions.
- **Its unit, `/etc/systemd/system/<name>.service`**, through
  [`systemd-unit`](systemd-unit.md), enabled for `multi-user.target`
  ([the unit, as written](#the-unit-as-written)).
- **Its openings in the firewall**: each port on each network
  `reachable_from` names, from [the one list of openings](firewall.md), so
  that the ruleset, its reason beside each rule, the per-client ceiling and
  the narrowing to a network's own range all apply as they do to SSH.
- **What it may do, `/usr/share/doc/atomos/rights/<name>.md`**, beside its
  unit and from the same description ([decision
  0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
  item 5): its account, what it reads and writes and on which dataset, its
  system calls, devices, network and each port the firewall opens to it,
  bounds and powers, each with its reason, and what it may never do.
  `atomos coverage show` shows the same listing of each service before the
  machine is built; the studio's intranet is
  [`intranet`](../rights/intranet.md).

Its own configuration file comes through [`files`](files.md), as every file
the operator ships does.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `services` | list | absent | no | The services. Absent means none |
| `services[].name` | name | — | yes | What the operator calls it, by [the one grammar](../schema/rules.md#names), 32 characters at most, as an account's name is: its unit is `<name>.service`, its directories `/run/<name>` and `/var/lib/<name>`, the account and group it runs as, and on a machine with a pool the dataset that keeps what it writes. Not beginning with `atomos-`, which every unit of atomos's own does; each name once; no account's or group's the machine has -- one the file declares, or one Debian or a package makes -- which would make the service another's; no name whose `/var/lib/<name>` is a place the machine keeps state in, holds one or lies in one -- the image's own, each of the one list the machine's datasets are made from (the journal's, a cluster member's k3s's, the state places, every other service's), what k3s keeps beside its data, and every other state directory a unit of atomos's names (`kea`, `dpkg`, `systemd`, `rancher`, `kubelet`, `colord`); and no dataset's of the state pool, nor a path a dataset or a mount lies at, at or below `/var/lib/<name>` |
| `services[].package` | Debian package name | absent | no | The package that brings the program, installed as `packages` are; absent, the program is one the image has already. Said here and not in `packages` as well: one thing in one place, and here is where it says what the package is for. It leaves with the image's Debian path (M24.29, decision 0300 point 13); a service's program is then one the project brings by [`files`](files.md) (Q-709) or one the image has |
| `services[].command` | program | — | yes | [A program to run](../schema/rules.md#values): a list, the program by its absolute path, then each argument as the program receives it -- no shell reads it. It runs in the foreground: systemd keeps it, and what it writes to its standard output and error is the journal's. Refused: a PostgreSQL server -- `postgres`, `postmaster`, or `pg_ctl`, `pg_ctlcluster` or `pg_createcluster`, which start one -- by its file name wherever it lies, as PostgreSQL runs only through CloudNativePG in k3s (Q-362, [M5.9](../planning/roadmap.md)); a PostgreSQL package nothing starts stays a package |
| `services[].speaks` | list of [protocols](../schema/protocols.md) | absent | with `reachable_from` | The application protocols the program answers in, each on the ports its standard gives it: `https`. Where the software listens elsewhere, the port after a slash, `postgresql/15432`, over the protocol's own transports; a protocol with no port of its own, an `administration` interface, always with its port; software the catalogue does not describe by its transport and port, `tcp/7777`. What it speaks opens nothing by itself: it is opened on the networks `reachable_from` names and on no other, and a protocol with no network is refused. Each entry once, no port twice, and none another service or atomos's own answers on -- SSH's 22, the resolver's 53, the clock's 123, a WireGuard access's -- on any network: one program binds a port on every address the machine has |
| `services[].reachable_from` | list of network names | absent | with `speaks` | The networks that reach what it speaks, [the one expression of reachability](../schema/README.md#reachability-has-exactly-one-expression). Each declared under `networks`; the one the internet reaches into (`internet: exposed`) makes the service public (Q-336), with a warning where it has no business there. On a network the internet is behind and does not reach into (`internet: outbound`), each port is accepted from the network's own range alone (Q-330) |
| `services[].devices` | list of [device words](#devices) | absent | no | The devices it opens, each a word of the one vocabulary it shares with the kiosk (Q-193): `gpu`, `audio`, `microphone`, `camera`, `serial`, `kvm`, `gpio` -- and `tun`, the tunnel's device; each a grant beyond the baseline, the held finding `service-granted` ([below](#grants-beyond-the-baseline)). Each once; another word, or a device file, refused at its line; `tpm` refused naming why, as [the TPM is no service's](#no-service-holds-the-tpm) (2026-12-29). Absent, none: a `/dev` of its own |
| `services[].capabilities` | list of capability names | absent | no | The capabilities it is granted beyond the baseline, each by the kernel's name, `CAP_NET_ADMIN`, from the program manifest's closed list ([below](#grants-beyond-the-baseline)). Each once, each the held finding `service-granted`; `CAP_NET_BIND_SERVICE`, which `speaks` derives, one outside the list, and `CAP_SYS_RAWIO` with no device beside it refused at its line |
| `services[].families` | list of address families | absent | no | The address families it opens beside its network's, `AF_NETLINK`, `AF_PACKET`, `AF_PPPOX`, `AF_BLUETOOTH`, `AF_ALG` ([below](#grants-beyond-the-baseline)). Each once, each the held finding `service-granted` |
| `services[].root` | `true` | absent | no | That it runs as root, full root and said so: the critical held finding `service-as-root` ([below](#grants-beyond-the-baseline)). Written only as `true`; `false`, which says nothing, refused |
| `services[].credentials` | list | absent | no | The secrets it is handed as it starts, in its own credentials directory ([Credentials](#credentials)) |
| `services[].credentials[].name` | file name | — | yes | The name its program reads the secret under, `$CREDENTIALS_DIRECTORY/<name>`: letters, digits, `-`, `_` and `.`, not beginning with `.`, 255 bytes at most, each once |
| `services[].credentials[].secret` | vault reference | — | yes | The vault's entry, `vault:<entry>`; a value written in its place refused without its text said, and an entry the vault does not hold refused by `validate` |
| `services[].state` | list | absent | no | What its program makes at its first start outside its state directory, each a `file` or a `directory` in or below `/etc/<name>`, `/opt/<name>` or `/usr/lib/<name>` ([What its program makes](#what-its-program-makes-at-its-first-start)) |
| `services[].state[].file` | absolute path | — | one of the two | A file its program makes there, beneath the directory of the service's name, never that directory itself, nor beneath another path kept: a link in the image to its place in the state directory, whose directory systemd makes |
| `services[].state[].directory` | absolute path | — | one of the two | A directory its program makes there, as a whole: a link in the image to its place in the state directory, which systemd makes |
| `services[].requires` | list of service names | absent | no | The other services of the project's it requires: it is started after each, not where one fails to start, and stopped or restarted with one that is on purpose. Each a service the file declares, once, never itself; requirements that go round are refused, naming the way round |
| `services[].reads` | list of absolute paths | absent | no | The paths it reads beyond the system's own files: each has to be there for the service to start, and is waited for where a mount brings it. Read-only, as everything is to it. Refused: `/`; anything under `/etc`, `/usr` -- every service reads those already, read-only, so naming one does nothing -- `/boot`, `/home` and `/root` -- hidden from every service -- `/proc`, `/sys`, `/dev`, `/run`, `/tmp` and `/var/tmp` -- the kernel's or the boot's, made anew, or a service's own already; a path with whitespace; and each path twice |
| `services[].metrics` | block | absent | no | The endpoint the program serves its own metrics at, in Prometheus's exposition format ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md)). The plane's collector reads it on the machine's loopback, so the port needs no network and no `speaks`; every series it keeps carries `workload`, `job`, `machine` and `instance` (and `site` at a site of the project), set by the collector over any the endpoint serves (`honor_labels: false`; a served label of one of those names is kept as `exported_<name>`). Absent, the workload is observed by what the platform reads of it alone |
| `services[].metrics.port` | port, 1 to 65535 | — | with `metrics` | The port it serves its metrics on. Where it is the port a login guards (`forward_auth`, roadmap M5.95), the held finding `metrics-bypasses-login` |
| `services[].metrics.path` | absolute path | `/metrics`, assumed | no | The endpoint's path: letters, digits and `-._~` between slashes, with no query, `.` or `..` |
| `services[].metrics.bearer_token` | vault reference | absent | no | The vault's entry of the bearer token the endpoint asks for, given the collector as a file and to nobody else; the held finding `metrics-bearer-token` |
| `services[].metrics.series_limit` | count | 20000 | no | The most series one scrape keeps; the rest are dropped and the scrape kept (vmagent's `series_limit`, never `sample_limit`). Above the standard, the held finding `metrics-series-limit-raised`; 0, which keeps nothing, and 20000, which says nothing, are turned away |
| `services[].dashboards` | list of relative paths | absent | no | Dashboards people made for it in Grafana, each a `.json` file of the repository by its path from this file, in Grafana's classic format or as a v2 resource. Read and checked as input from a person before anything is built: refused at its line and at the JSON path inside it where it names a data source not the workload's own, links or loads outside the project's domain, renders HTML, or does what a dashboard may not ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md)). Each path once |

### Why the block is shaped so

By [the configuration's rules](../schema/rules.md) (Q-331):

- **`command`, not `run` or `exec`**: a program to run is `command`
  everywhere, as on a kiosk, a variable and a test.
- **`speaks`, never `ports`** (Q-336): a configuration says which service
  is reachable, how and from where, and the firewall follows. A port number
  says nothing of what answers on it -- 5432 may be a database or not -- so
  the service names its protocol, whose standard gives the port and whose
  judgement the risk analysis reads. A port is written only where the
  software listens elsewhere, a difference of its environment as
  WireGuard's `port` is; and what the catalogue does not describe is said as
  such, by transport and port, judged by nobody until the configuration
  acknowledges what it is. What opens any of it is `reachable_from` alone.
  A service's `ports` is refused at its line, naming Q-336 and
  [decision 0082](../decisions/0082-no-compatibility-before-1-0.md):
  nothing is translated before 1.0.
- **`package` on the service**: where the program comes from is a property
  of the service, and the slices that bring software with a checksum or a
  signature add their sources beside it, exactly one of them written.
- **`reachable_from`**, spelled as on SSH.
- **No field for the unit's hardening**: what a service may do is decided by
  the module, the same for every service, and no directive of it is named or
  lifted by a service ([§12](../../CONTRIBUTING.md#12-the-hardening-maxim),
  [§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)).
  What a service is granted beyond it is a closed set of grants --
  capabilities, address families, devices and root -- each a held finding
  acknowledged with its reason (the owner's F2;
  [grants](#grants-beyond-the-baseline)).

## Devices

A service names the devices it opens by the words of **one vocabulary**,
which it shares with the kiosk ([Q-193](../planning/decided.md#the-kiosk);
`atomos_config::schema::devices`): one table says, for each word, the
device files a person finds, the kernel's classes of them that the unit's
device policy admits, and the group the files are of, which the unit joins.
The kiosk's grant of its card's render node is the table's `gpu`, the same
row. What the policy admits is the device as [the program
manifest](systemd-unit.md) names it (decision 0323), defined once: where a
named device opens the word's files, the word is that device -- `gpu` is
`GraphicsCompute`, `kvm` `Virtualisation`, `tun` `Tunnel`, the same
devices atomos's own units are granted -- and only what no named device
holds is the word's own lines (`Word`), none of which names a named
device's file or a class that holds one. The TPM's resource manager,
`Tpm`, is no word's: [atomos's own units' alone](#no-service-holds-the-tpm).

| Word | Opens | Classes (`/proc/devices`) | The policy admits | Group |
| --- | --- | --- | --- | --- |
| `gpu` | `/dev/dri/renderD128` | `drm` | `GraphicsCompute`: `/dev/dri/renderD128` | `render` |
| `audio` | `/dev/snd/controlC<card>`, `pcmC<card>D<device>p`, `seq`, `timer` | `alsa` | `char-alsa` | `audio` |
| `microphone` | `/dev/snd/pcmC<card>D<device>c`, `comprC<card>D<device>`, `hwC<card>D<device>`, and what `audio` opens: a capture opens the card's control device first | `alsa` | `char-alsa` | `audio`, `atomos-microphone` |
| `camera` | `/dev/video<n>`, `/dev/media<n>` | `video4linux`, `media` | `char-video4linux`, `char-media` | `video` |
| `serial` | `/dev/ttyS1` to `/dev/ttyS3`, `/dev/ttyUSB<n>`, `/dev/ttyACM<n>` | `ttyS`, `ttyUSB`, `ttyACM` | the three `ttyS` files, `char-ttyUSB`, `char-ttyACM` | `dialout` |
| `kvm` | `/dev/kvm` | `misc` | `Virtualisation`: `/dev/kvm` | `kvm` |
| `tun` | `/dev/net/tun` | `misc` | `Tunnel`: `/dev/net/tun` | none: everybody's (`0666`); a grant beyond the baseline, below |
| `gpio` | `/dev/gpiochip<n>` | `gpiochip` | `char-gpiochip` | `atomos-gpio` |

**Two locks, both needed.** The control group's device policy -- closed for
every unit of atomos's (`DevicePolicy=closed`) -- admits the word's classes
or files and nothing else; the files' owner and mode admit the word's group.
A class is admitted where all of it is the word's; a file where the class
holds more: `misc` holds `kvm`, `tun` and much else; `drm`'s primary node
`card0` sets the screen's modes, which no service does; and the number of
the serial lines `ttyS1` to `ttyS3` is the virtual consoles' too. The first
serial line, `ttyS0`, is no service's: it is the machine's console line, on
which atomos asks for the vault's passphrase, and a service granted it would
read along. The groups are udev's own rules', read on Debian 13's
`50-udev-default.rules` (`renderD*` `0660` `render`, `kvm` `0660`, `tun`
`0666`).

### No service holds the TPM

The TPM is no word of the vocabulary (Q-193 as amended by the owner's
answer of 2026-12-29, D-20261229-2152-8: "only atomos talks to the TPM: no
configuration word gives a service the TPM device, and services receive
their keys through atomos"). The kernel's resource manager, `/dev/tpmrm0`,
filters no command: whatever opens it may set the endorsement hierarchy's
authorization, empty until then, and so stop the device's identity until
the TPM is cleared, or lock out the lockout hierarchy's own authorization
-- acts that need no authorization but one left empty. No use of a
service's is known that needs the whole TPM. So `devices: [tpm]` is
refused at its line by `validate`, saying why and the record, never read
as another word (decision 0082). The resource manager (the program
manifest's `Tpm`, `DeviceAllow=/dev/tpmrm0`) and its group `tss` are
atomos's own units' alone: through a role ([decision
0065](../decisions/0065-the-signed-pcr-policy.md)) the device signer and
the keyring's two units that open the vault's seal; still without one, the
SSH host key's sealing units and the updater's units that read the TPM --
the velocity brake's clock and the minimum's floor and raise. A service's
unit, closed by its device policy (`DevicePolicy=closed`), is admitted
none of it, and its account is no member of `tss`.

A service's keys are atomos's to give. A key in the TPM is the device
signer's to keep, `atomos-device-signer` (roadmap M4.69), which signs
typed requests of the purposes it knows for the units the image admits:
today the journal's anchor alone. A purpose for a service's own key, and a
way to hand a service a secret of the project's vault -- which the owner's
second sentence asks for: "whatever atomos offers for secrets is usable by
the services people build on atomos, through the project's YAML or in a
fork" -- are not built yet. Until they are, a service keeps its keys as
any program does, in what it keeps (`/var/lib/<name>`), which on a machine
with a pool lies on the pool under the pool's key.

**What the kernel puts in one class, the group tells apart.** ALSA's
playback and capture devices are both `alsa`, so the policy cannot keep a
service that plays sound from listening. atomos gives the devices that may
capture a group of their own, `atomos-microphone`, `0660`, by a rule of
udev's in `/etc/udev/rules.d/70-atomos-devices.rules`, wherever a service
is granted `audio` or `microphone`: a PCM's capture devices
(`pcmC<card>D<device>c`), and the compressed and the hardware-dependent
devices (`comprC<card>D<device>`, `hwC<card>D<device>`), whose names do not
say which way they go -- a compressed stream may be captured, and a
hardware-dependent device speaks to the card's own processor. `audio`
plays through the PCM's playback devices, and does not listen. A person at the seat keeps their devices, which logind gives them
beside the group.

**`gpio` is the one word beyond Q-193's list**, for a device on a board's
GPIO pins: the kernel's GPIO character devices, which a program asks for
lines by uAPI v2 (`GPIO_V2_GET_LINE_IOCTL`), never the retired sysfs
interface. The kernel's own rule leaves them root's alone (`0600`) and no
distribution names a group for them, so atomos gives them `atomos-gpio`
by the same file of rules -- on a running kernel proven for the sound
card's rule of that file, and for a GPIO chip once one runs in a test
(see *GPIO without a chip* below).

**What was there at boot counts** (Q-231): systemd turns a class into its
device number as the unit starts, from the classes the kernel has
registered by then. A device of a class the kernel knew appears for a
service already granted its word -- a second camera, a USB adapter of a
kind already plugged in; a class whose driver the kernel loads later -- a
USB serial adapter plugged in for the first time -- is admitted from the
service's next start. Changed hardware means a reboot.

**Every word is a grant beyond the baseline** (the owner's F2, 2026-12-22,
"atomos always points out": amended 2026-12-29 by the coordinator's ruling
over Q-193's devices granted without one). Each word a service writes is a
held finding of its own, `service-granted`, which a person acknowledges once
with its reason: low for a word that opens hardware behind its driver, high
for `kvm` and `tun`, which open a subsystem of the kernel itself -- its
hypervisor, its network stack. `tun` was refused before F2 (2026-12-25):
making a tunnel takes the power to administer the network as well,
`CAP_NET_ADMIN`, which a service is granted only under
[`capabilities`](#grants-beyond-the-baseline); a VPN of the machine's own
stays atomos's ([`wireguard`](wireguard.md)).

## Grants beyond the baseline

A service someone brings into their project gets exactly the rights it
needs, as atomos's own do, whoever wrote it (the owner's F2, 2026-12-22
22:23): a closed set, each a positive grant its unit says and each
pointed out as a held finding, acknowledged with its reason in
`acknowledge` and bound to the grant by its digest
([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)):

```yaml
# laptop.atomos.yaml
services:
  - name: tunnel
    command: [/usr/local/bin/tunnel, --interface, tun0]
    capabilities: [CAP_NET_ADMIN]   # the kernel's name (capabilities(7))
    devices: [tun]
acknowledge:
  - warning: service-granted
    subject: tunnel CAP_NET_ADMIN
    digest: adb58316f837f2c0d5c785dba4b8034369599e3ec7ba9a0e022650e3ca0c9fb7
    because: it sets its tunnel's addresses and routes, which nothing narrower does
  - warning: service-granted
    subject: tunnel device tun
    digest: 161bcd1913fad56c3318939f9550edc5a6c64288308a36bac713186f6e7a7249
    because: the tunnel's device is what it carries its traffic through
```

| Grant | Field | What the unit says | Finding |
| --- | --- | --- | --- |
| A capability | `capabilities`, each by the kernel's name: `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_CHOWN`, `CAP_SYS_TIME`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_KILL`, `CAP_AUDIT_WRITE`, `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_BPF`, `CAP_SYS_NICE`, `CAP_WAKE_ALARM` -- the program manifest's closed list, each one capability | `CapabilityBoundingSet=` and `AmbientCapabilities=` with it, beside `CAP_NET_BIND_SERVICE` where it answers on a port below 1024 | `service-granted`, `<name> CAP_...` |
| An address family | `families`: `AF_NETLINK`, `AF_PACKET`, `AF_PPPOX`, `AF_BLUETOOTH`, `AF_ALG` | `RestrictAddressFamilies=` with it, after the network's three | `service-granted`, `<name> AF_...` |
| A device | `devices`, each a word of [the one vocabulary](#devices): `tun` among them | `DeviceAllow=` with what its word opens (`/dev/net/tun rw` for `tun`), and its group | `service-granted`, `<name> device <word>`: low, high for `kvm` and `tun` |
| Root | `root: true`, last, and only where no grant above does | `User=root`, its capabilities still those granted, the rest of the baseline kept, a PID namespace of its own | `service-as-root`, critical, `<name>` |

**Root is full root, and said so.** A process of root's that reaches
systemd's socket or the system bus administers the machine whatever its
capabilities, and a service reaches local sockets: so `root: true` is the
machine's administrator, which the finding says, and nothing narrows it but
what it does by mistake -- its bounding set is still its grants, its file
system read-only but its own directories, its system calls filtered. It is
the one case of root a project argues rather than atomos (`Root::Granted`),
and the unit module writes it for a service of the project's alone, whose
code comes from the image (below); atomos's own units run as root only as
one of the cases §12b argues (Q-220, amended 2026-12-29 for a project's
services alone). A service that runs as root has no account of its own:
what it keeps is root's.

**Native code from the image alone** (the foreign-software report's
D-30): every service's unit says `ExecPaths=/usr -/opt` and
`NoExecPaths=/`, so the kernel executes no file and maps no file to execute
from outside the trees the image lays -- its program, the libraries it
loads and the programs it starts. A self-updater that fetches a new binary
of itself, a native plugin (a shared object) unpacked under
`/var/lib/<name>`, a binary dropped in `/tmp` fail as they are run or
loaded; the state directory's dataset is mounted `noexec` beside it. Its
`command` names its program under `/usr` or `/opt`, refused anywhere else
at its line.

**Interpreted code is outside it.** The kernel refuses execution only to a
file executed or mapped from outside those trees; an interpreter the image
lays reads whatever it is handed as data. `/usr/bin/python3
/var/lib/<name>/plugin.py`, a Java virtual machine loading a jar from
`/var/lib`, `sh /tmp/x` and a just-in-time compiler's code in anonymous
memory all run. A service whose program is an interpreter, or that updates
itself by scripts, is held by D-30 to nothing of that: what it runs is its
own, and its grants are acknowledged knowing it.

**Its exposure.** Each grant opens a check of `systemd-analyze security`
and so raises the unit's score: a capability its bounding set's check (and
the ambient capabilities'), a family its own, a device the machine's `/dev`
under the closed policy, root the account's. The unit builder derives the
unit's ceiling from the walls it writes, grants among them, by the one
derivation every unit of the image has (`X-AtomosExposure=`, roadmap
M4.116), and the running machine holds the unit to exactly that ceiling
(`services:confined/<name>`): a service granted root or `CAP_SYS_ADMIN` is
held at the score its grants make, which its acknowledgement accepts, and
a wall taken from it on the machine is red. The risk analysis of `atomos
doc` shows each service of the project's with its ceiling beside the one it
would have granted nothing, so that what the acknowledged grants cost is
read where they are answered.

`CAP_SYS_RAWIO` stands only beside a device word, and alone it is refused
at its line (the coordinator's ruling of 2026-12-30): what it is for -- a
command passed through to a disk, a register, memory -- goes through a
device, and `PrivateDevices=`, which a service granted no device has, takes
it out of the bounding set again. Beside the device it is for, the unit
gives up the private `/dev`, as every device word does, and the device
policy opens that one device by name; the exposure this costs is the
ceiling the risk analysis shows. Port input and output of its own
(`@raw-io`) is never opened for a service of the project's: a program that
needs it is a question with that program's name.

## Credentials

A service is handed its secrets as it starts, each by the name its program
reads it under and the vault's entry it is (Q-128, decision 0033):

```yaml
# laptop.atomos.yaml
vault:
  unlock: passphrase

services:
  - name: notifier
    command: [/usr/local/bin/notifier]
    credentials:
      - name: auth-key
        secret: vault:notifier-auth-key
```

The keyring reads the entry from the vault and gives it to the unit alone,
by the services' part of its table (`/etc/atomos/credentials.d/services`,
`give<TAB>notifier.service<TAB>auth-key<TAB>notifier-auth-key`), as systemd
loads it (`LoadCredential=auth-key:/run/atomos-keyring/give`): in memory, in
the service's own credentials directory, `$CREDENTIALS_DIRECTORY/auth-key`
(`/run/credentials/notifier.service/auth-key`), readable by its account alone
and gone when it stops. Never in the image, its environment or its command.
A reference the vault does not hold is refused by `validate`, as every
`vault:` reference is; the unit starts after the keyring.

A service granted root is handed no credential, refused at the
credential's line: the keyring takes a process of root's that asks it for
systemd setting a unit's credentials up, and so gives a unit of root's none
(CONTRIBUTING §12b). Grant it the capabilities it needs instead of root.

## What its program makes at its first start

A program that makes a file at its first start where it insists on it --
a node's key, an installation's identifier, a keystore's seed -- names the
path under `state` (the foreign-software report's D-26), a `file` or a
`directory`:

```yaml
# laptop.atomos.yaml
services:
  - name: tunnel
    command: [/usr/local/bin/tunnel, --interface, tun0]
    state:
      - file: /etc/tunnel/node.key
      - directory: /etc/tunnel/peers
```

The path is left out of the image, which lays a link there to the same path
below the service's state directory --
`/etc/tunnel/node.key` to `/var/lib/tunnel/etc/tunnel/node.key` -- and the
unit has systemd make the directory it lies in there, the service's own
(`StateDirectory=tunnel tunnel/etc/tunnel`). The program opens and writes
the file through the link; what it made is kept as the rest of what the
service keeps is ([below](#what-a-service-keeps), decision 0094), and found
again by the version after an update.

A path lies in or below the directory of the service's own name in a tree
the image lays and nothing on the machine writes -- `/etc/<name>`,
`/opt/<name>` or `/usr/lib/<name>` -- so a program that insists on
`/etc/tailscale` runs as a service named `tailscale`. The rest of `/etc`
and `/usr` is read by the image's own programs, root among them: a link in
`/etc/udev/rules.d` or `/usr/lib/tmpfiles.d` would hand the service's
account what root acts on, so such a path is refused at its line, as is a
path of a character other than letters, digits, `.`, `_` and `-` (systemd
reads a `%` in the unit's list as a specifier), a path kept twice or inside
another -- nothing is kept through another's link, out of the directory --,
and a `file` that is the directory of the service's name itself: a service
named `profile` keeps no `/etc/profile`, which every login shell of root's
reads. A `..` is refused with every path that needs normalising. The build refuses the service where the image lays a file or a
link at a path already, or lays the directory `/etc/<name>` or
`/usr/lib/<name>` itself, which is then one of the image's programs'.

**A file, or the directory it lies in.** Behind a `file` the directory
around the link is the image's, read-only: the program may open, write and
replace the file's contents in place, but a program that writes a new copy
beside it and renames it over the old -- the usual way to save a file
whole --, that makes the file only where no name is there yet (`O_EXCL`,
which a link answers as there), or that refuses to open a link, fails there. For
such a program, keep the `directory` the file lies in.

## What a service keeps

What a service writes into its state directory, `/var/lib/<name>`, is a
**dataset of its own, named by it**, on the pool that holds the machine's
state ([decision 0094](../decisions/0094-one-state-model.md), on ZFS, the
one file system, [decision 0054](../decisions/0054-zfs-the-one-filesystem.md)):
`data/releases`, mounted at `/var/lib/releases`, which the service's unit
waits for (`RequiresMountsFor=`) and never starts on the layer underneath.
It is encrypted with the pool's own key, as the person's data is -- not the
early key the journal and atomos's own places have, which open before the
vault: a service whose data is under the vault starts once the vault opens
-- nothing is run from it (`noexec`), and it is backed up with the pool and
restored with it. Its root belongs to the service's own account, its own
alone to enter (`0700`), as systemd gives it at each start, and which
`storage:owned/var/lib/<name>` holds it to. A new version of the service, from a new image, starts on the
same dataset (decision 0098): the image changes and what the service kept
does not -- the version after, pushed, written into the other slot and
started, finds what the version before made there
(`a_service_keeps_what_it_wrote_on_its_dataset_through_an_update`).

On a machine **without a pool** what it writes is in memory and lost at
every start, as every place of the state model is there; the build says so
among its decisions (`state`), service by service. The dataset is the
service's alone: a dataset the state pool declares of its name, or a
dataset or mount the file lays at or below its state directory, is refused
at the build, naming both.

## Requires

A service that needs another of the project's names it in `requires`,
systemd's own word for what it says (`Requires=`): its unit requires the
other's and is ordered after it
(`Requires=`, `After=`), so that it is started once the other is, is not
started when the other fails to start -- the journal says the dependency
failed -- and is stopped or restarted when the other is on purpose. A
crash of the other is not followed: each is started again by its own
`Restart=on-failure`, and the program that requires another meets its absence
as it meets a network's -- what systemd's `BindsTo=` would add, stopping it
with every crash of the other, is a choice no service has made yet. A
requirement of a service the file does not declare is refused at its line,
naming the services it declares; requirements that go round are refused
naming the way round, found by the
one dependency model's engine
([decision 0159](../decisions/0159-the-dependency-model-s-engine.md)).

## Prerequisites

- **A declared network** for each name `reachable_from` gives, one the
  internet does not reach into; on a network the internet is behind, its
  `range`, or a fixed address whose prefix says it.
- **The program in the image**: from `package`, or from what the image has.
  The build does not run it; a program that is not there is a unit that fails
  at boot and says so, and `services:running/<name>` fails with it.
- **What it reads, there when it starts**: `/srv/work/releases` made on the
  machine, and every file in it readable by the service's account,
  `releases`: by everybody, or given to it.
- **The groups its devices' files are of**, in the image: `audio`,
  `video`, `dialout`, `kvm`, `render` and `tss` are the distribution's,
  made from its declarations of accounts; a service granted a word whose
  group the image lacks is refused at the build, naming both. The groups
  atomos gives devices itself are made by the module.
- **Its account, and the groups atomos gives its devices, declared by the
  project**: each service's account and the group of its name, and
  `atomos-gpio` and `atomos-microphone` where a word needs them, are what
  the file's `services` declare (`atomos_config::accounts::of_services`),
  as `users` declares its accounts. The module makes these and no other,
  and the build holds the finished image to exactly them before anything
  is packed (C-COMPOSITION-11, [the accounts Debian
  makes](../build/accounts.md#what-the-build-holds-the-image-to)).
- It declares [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md),
  [`apt`](apt.md) and [`account`](account.md), the conventions it writes
  through.

## Declared ports

Exactly the ports of what `speaks` names, on exactly the networks
`reachable_from` names, each in [the one list of openings](firewall.md) with
its reason and its protocol -- `service releases (http), which this file
asked for`, `(unlisted)` for software the catalogue does not describe -- and
a ceiling of its own per
client: 300 new connections a second over TCP, 50 at once, which no person
reaches and a flood does; over UDP, 300 packets a second, which a program
that streams over UDP may find too few (the slice that needs more brings a
field for it). On a network the internet is behind and does not reach into,
each is accepted from the network's own range and from IPv6's link-local
addresses alone (Q-330).

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`echo`](../rights/echo.md), [`intranet`](../rights/intranet.md),
[`releases`](../rights/releases.md).

The unit is atomos's own, written through [`systemd-unit`](systemd-unit.md),
so the whole baseline is in it -- `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `SystemCallFilter=@system-service memfd_secret`,
`MemoryDenyWriteExecute`, `DevicePolicy=closed` among it -- and nothing a
service says takes any of it away. What a service is granted beyond it, and
why:

| Directive | Why |
| --- | --- |
| `User=<name>`, `Group=<name>` | An account of its own, named as the service, with no shell and no home, made by the module: what it keeps outlives a start, and a user of the moment would leave it to whoever is given its uid next (§12b). Files it makes readable by nobody else |
| `PrivateDevices=yes` | Where it names no device: a `/dev` of its own with the pseudo devices in it and nothing else -- device access is a positive grant (§12) |
| `DeviceAllow=`, `SupplementaryGroups=` | Where it names devices: each word's classes or files in the unit's closed device policy, and the groups their files are of -- the machine's `/dev`, every other device closed to it ([devices](#devices)) |
| `Requires=`, `After=` | Each service it requires: started before it, it not where one fails to start, and stopped or restarted with one that is on purpose ([requires](#requires)) |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | It answers on its ports and may ask the network; netlink, raw packets and every other family stay closed but what [`families`](#grants-beyond-the-baseline) grants. Who reaches it is the firewall's to say |
| `CapabilityBoundingSet=` | Empty: none of root's power, but what [`capabilities`](#grants-beyond-the-baseline) grants |
| `ExecPaths=/usr -/opt`, `NoExecPaths=/` | Native code from the image alone: no file outside the trees the image lays is executed or mapped to execute (D-30); interpreted code is not held by it ([above](#grants-beyond-the-baseline)) |
| `LoadCredential=<name>:/run/atomos-keyring/give`, `After=atomos-keyring.service` | Each of its [credentials](#credentials), given by the keyring as it starts |
| `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` | Instead, where it answers on a port below 1024: binding one is the one thing it is granted, ambient as well, as a program that is not root has no other way to hold it |
| `RuntimeDirectory=<name>`, `StateDirectory=<name>`, `StateDirectoryMode=0700` | The two places it writes, both its own: what lasts until it stops, and what lasts beyond its stop -- [a dataset named by it](#what-a-service-keeps) on a machine with a pool, in memory on one without -- the second its own alone to enter, so that no other service lists what it keeps |
| `X-AtomosOperatorService=<name>` | The mark, which systemd reads past, by which the build's audit of the finished image knows the state directory as a service's of the project's, kept in a dataset of its own ([decision 0094](../decisions/0094-one-state-model.md)), rather than refuse it as one the state model does not know |
| `RequiresMountsFor=` | Its state directory, and each path `reads` names: waited for, where a mount brings it -- never the layer underneath |
| `ReadOnlyPaths=` | Each path `reads` names: there, or the service does not start and says why |
| `Type=exec` | Up once the program has been started: one that is not there, or cannot be run, is a unit that failed |
| `Restart=on-failure` | Started again when it fails, never when it was stopped on purpose |

**No logs directory.** What the service says goes to the journal; no service
atomos runs keeps a log file of its own
([§12d](../../CONTRIBUTING.md#12d-everything-logs-to-the-journal)), and
`journal:no_log_files` asks every booted machine whether anything under
`/var/log` is one.

`systemd-analyze security` scores the release page's unit 1.6 -- 1.5 without
the capability -- and the running machine holds it under the ceiling its
unit says (`X-AtomosExposure=`, `services:confined/<name>`), which the unit
module derives from what it writes, with no room above it.

**A service reached from the internet is an ordinary setting** (Q-336): the
network the internet reaches into is named in its `reachable_from` like any
other, and the build warns, with the reason, only where the service has no
business there ([the schema](../schema/README.md#what-the-internet-reaches),
[Pitfalls](#pitfalls)); a device elsewhere may still reach a service through
a WireGuard access. A service on an
inward network speaks whatever its program speaks: atomos cannot see whether
that is encrypted, and the release page is plain HTTP by the owner's decision,
its integrity carried by the checksums and signature beside each release
(Q-332).

## The unit, as written

The release page's, [below](#example):

```ini
[Unit]
Description=The service releases, which the configuration declares
RequiresMountsFor=/var/lib/releases /srv/work/releases

[Service]
Type=exec
ExecStart=/usr/sbin/nginx -e stderr -c /etc/releases/nginx.conf -g "daemon off;"
Restart=on-failure
User=releases
Group=releases
StateDirectory=releases
RuntimeDirectory=releases
StateDirectoryMode=0700
X-AtomosOperatorService=releases
ReadOnlyPaths=/srv/work/releases

# Decided by atomos, not by the service (§12).
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateDevices=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=disconnected
TemporaryFileSystem=/dev/shm:mode=1777
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service memfd_secret
SystemCallErrorNumber=EPERM
MemoryDenyWriteExecute=yes
UMask=0077
DevicePolicy=closed

[Install]
WantedBy=multi-user.target
```

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/services.rs`:

| Assertion | Why it is there |
| --- | --- |
| The unit runs the program, as an account of its own the module makes, with a `/dev` of its own, its two directories, the internet's address families and the baseline; no logs directory, and no network namespace of its own | What a service is granted, and only that |
| A port below 1024 is the one capability granted, ambient too; above it, the bounding set is empty | The capability where it is needed, and nowhere else |
| What it reads is in `ReadOnlyPaths=` and `RequiresMountsFor=`; nothing where it reads nothing | A path it cannot start without, waited for |
| Its package is installed in one step however many services run it; a service of a program the image has installs nothing | One package, one install |
| A unit the package ships that the preset disables loses every link to it -- the one its script made and one that names it by another name, as `systemctl preset` takes them -- and a unit of the operator's, a drop-in and every other unit's link stay | The package's units do not start, and nothing else is touched |
| A unit or a state directory a package has of the service's name is refused, naming it | atomos writes no unit over a package's (§12a), and no package's directory becomes a service's |
| `systemd_verifies_the_unit_a_service_is_written_as` (oracle) | `systemd-analyze verify` reads both shapes the build writes without a word |
| A service granted four words has each word's classes and files in its policy, the groups of their files, and the machine's `/dev`; one granted none keeps a `/dev` of its own | The vocabulary's rows, and only those |
| The groups atomos gives devices are made, and their rules written -- the capture devices' wherever `audio` alone is granted | `audio` plays and does not listen |
| A word whose group the image lacks is refused naming both; a step granting a word the planner does not produce says so | No unit that could not join its group |
| A service is required and ordered after what it requires | `Requires=`, `After=` |
| `systemd_verifies_the_unit_a_service_is_written_as` (oracle) | `systemd-analyze verify` reads both shapes the build writes, and a service granted devices that requires another beside it, without a word |

**Golden cases**: `services/release-page` and `services/unprivileged`, in
`crates/atomos-modules/tests/golden/`.

**The configuration** (`crates/atomos-config/tests/services.rs`): every
refusal on the block's own terms and against the file -- each field, a port
another service, SSH, the resolver, a WireGuard access or a link
answers on, the package said twice, a name an account has -- the openings,
the decision the build prints, and every claim below, where it holds and
where it does not.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked | Broken by |
| --- | --- | --- | --- |
| `services:enabled/<name>` | L2 | `systemctl is-enabled` says `enabled` | `systemctl disable`, and enabled again |
| `services:running/<name>` | L3 | Its manager says the unit active -- read of systemd's manager itself, once an ask, as `steady` reads it ([`unit-active`](../boot/testd.md#the-file-it-reads)) | The unit stopped, and started again |
| `services:steady/<name>` | L3 | Its manager started it again on its own no time in the boot (`NRestarts`), each run asked having lasted ten seconds, from the boot's first ask of it on, the restarts the test's own acts made it forget counted -- a program that ends and is restarted runs at every single ask, and is no service ([`unit-steady`](../boot/testd.md#the-file-it-reads)) | As its kind is: a drop-in the test image carries, copied over the unit, ending each run three seconds after it starts (`RuntimeMaxSec=`), which `Restart=on-failure` starts again; taken away, and the manager's count forgotten |
| `services:listens/<name>/<transport>/<port>` | L3 | A listener of the unit's is at each port `speaks` declares -- a TCP socket listening, a UDP socket bound and not connected -- of its own processes, or of the socket unit that starts it, which the answer names ([`unit-listens`](../boot/testd.md#the-file-it-reads)) | The unit stopped, and started again |
| `services:command/<name>` | L2 | systemd runs the program the file names, every word of it | A drop-in with another program, taken away again |
| `services:confined/<name>` | L3 | `systemd-analyze security` scores the unit at most at the ceiling its unit says (`X-AtomosExposure=`), its grants among its walls | A drop-in setting the baseline back to systemd's defaults |
| `services:package/<name>` | L2 | dpkg says the package is installed | dpkg's database told it is removed, and put back |
| `services:reads/<name><path>` | L2 | The path is among what the unit reads | A drop-in emptying the list |
| `services:device/<name>/<word>` | L2 | The word's first file or class is in the unit's device policy | A drop-in emptying the policy's list |
| `services:groups/<name>` | L2 | The unit joins the groups its devices' files are of | A drop-in emptying the list |
| `services:device_rules` | L2 | udev's rules that give atomos's groups their files -- the capture devices' and the GPIO controllers' -- as written, where a service is granted a word that needs one | As its kind is: the file changed |
| `services:requires/<name>/<required>` | L2 | The unit requires the required service's | A copy of the unit without its requirements in `/run/systemd/system.control`, which systemd reads before `/etc`, taken away again |
| `services:reachable/<name>/<network>/tcp/<port>` | L4 | The port answers from each network `reachable_from` names, at the machine's address there -- over TCP: a program that answers in its own protocol over UDP answers a scanner nothing | As its kind is: the prober's own traffic dropped |
| `services:unreachable/<name>/<network>/<port>` | L4 | And from every other declared network it does not | As its kind is: the port opened from there |
| `services:narrowed/<name>/<network>/tcp/<port>` | L4 | In place of the first, on a network the internet reaches into where `countries` narrows the service (decision 0092): the prober, at an address no country holds, is refused before the SYN proxy or the service hears it | The set of the countries made the whole internet's; mended by the loader run again |

Where `running`, `steady` or `listens` does not hold, the failure says why in
the program's own words, in one sentence the test daemon builds of what
systemd and the journal say ([a unit's run, said](../boot/testd.md#a-units-run-said)):
the unit's state, its `Result`, how its main process last ended, how often
its manager started it again, and the last lines it said -- for a program
that cannot read its configuration,

```text
greeter.service is failed (failed): its last run ended start-limit-hit, its
main process with exit status 1; started again by its manager 4 times in this
boot; its manager logged its last main process's end as exited, status 1; it
said last: "greeter: cannot read /etc/greeter/greeter.toml: No such file or
directory (os error 2)" | ...
```

and for one that listens elsewhere than `speaks` says, every port it does
listen at: "greeter.service listens on tcp/9090; `speaks` declares
http/8080". Read these before the program's own logs: the cause is
usually in its last line. `services:reachable` is the prober's, asked from
a network, which cannot read the machine; the result record sets it
beside the unit's own claims.

Beside them the firewall's own claims of every opening: the rule accepted from
the network's range and no further on a network the internet is behind
(`firewall:within/…`, `firewall:not_beyond/…`), and what a scan of each
network finds answering (`firewall:answers/<network>`), the service's TCP
ports among it.

**Booted.** The threat protection's gateway serves a page narrowed to
countries as a service (`a_router_refuses_what_its_threat_feed_lists`),
every claim of it held, broken and mended. On a machine with a pool, each
service opens the devices its words grant and no other, refused by the
kernel where a lock says so
(`a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone`):
a GPIO file of `atomos-gpio`'s opened past both locks by `gpio` and refused
by its group to `serial`, a file of everybody's refused to `serial` by the
device policy, a sound card's capture read by `microphone` and refused to
`audio` by its group, whose playback `audio` writes, the TPM's resource
manager refused to a service by its group and a file of its number,
everybody's, by the device policy, while atomos's own unit that reads the
TPM opens it on the same start (`updates:anchor_indices`) -- and as its account,
in its sandbox, it writes its runtime directory and its dataset alone, its
`/tmp`, `/var/tmp` and `/dev/shm` memory nothing outside sees. And the
version after an update finds what the version before kept, in its state
directory and at the path below `/etc` the image links there
(`a_service_keeps_what_it_wrote_on_its_dataset_through_an_update`). A
tunnel its project brings itself -- a program the test builds, placed
under `/opt` by `files` -- holds `CAP_NET_ADMIN` and no other capability in
each of the kernel's sets, opens the tunnel's device, reads the key it is
handed from the vault and makes its node key below `/etc` in its state
directory, every claim of its grants, its credential, what it keeps and
where it executes from held
(`a_tunnel_its_project_brings_holds_its_grants_alone_and_reads_its_key`).

**GPIO without a chip.** Debian's kernel builds no GPIO simulator
(`CONFIG_GPIO_SIM` and `CONFIG_GPIO_MOCKUP` are not set) and QEMU emulates
no GPIO chip one of its drivers serves, so the test makes the files of the
kernel's GPIO character devices itself, as udev makes a chip's: an open
both locks let through reaches the GPIO layer, which answers that no chip
is there (`ENXIO`). The two locks are proven so. udev giving a real chip's
file the group `atomos-gpio` is not proven on a kernel: the rules file says
it, and the sound card's rule of the same file is proven on one, by the
same mechanism. The pair on a simulated chip through udev's real rule comes
with atomos's own kernel, which builds `gpio-sim` among its test-only
modules ([the roadmap](../planning/roadmap.md), M24.16).

## Pitfalls

**A network the internet reaches into makes the service public** (Q-336). It
is named like any other network, and the build says nothing for a service
that speaks what belongs there -- HTTPS, mail. For one that speaks what does
not -- DNS, DHCP, a clock, a database, an administration interface such as
SSH -- or what nobody has judged, software the catalogue does not describe,
it says so, once for the service with each such protocol and its ports in
it ([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)),
and the configuration acknowledges it by the service and those protocols,
`web redis`, with its own reason. The judgement is the protocol's, and so
is the acknowledgement's subject: moving a database to another port
changes nothing of either.

**A port is the machine's for one thing.** One program binds a port on every
address the machine has, whichever network it is opened on, so a service on
SSH's 22 is refused even where SSH answers on another network:

```yaml refused services.speaks
# laptop.atomos.yaml
networks:
  - network: home
  - network: admin
    role: provider
users:
  - name: nick
    service: false
ssh:
  reachable_from: [admin]
  users:
    - user: nick
      keys: [generate]
services:
  - name: tunnel
    command: [/usr/bin/socat, "TCP-LISTEN:22,fork", "TCP:10.99.0.1:22"]
    speaks: [ssh]
    reachable_from: [home]
```

**What every service reads already is not a path to read.** `/etc` and
`/usr` are read-only to every service and readable by it; naming them does
nothing, and a field that does nothing is refused:

```yaml refused services.reads
# laptop.atomos.yaml
networks:
  - network: home
services:
  - name: releases
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
    reads: [/etc/releases]
```

**The package is said once**, on the service, and not in `packages` too:

```yaml refused services.package
# laptop.atomos.yaml
networks:
  - network: home
packages: [nginx]
services:
  - name: releases
    package: nginx
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
```

**A service is named as no account.** systemd runs a service as an account of
its name where one exists, rather than as a user of its own: `www-data`, which
every Debian has, is refused.

```yaml refused services.name
# laptop.atomos.yaml
services:
  - name: www-data
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
```

**A program that forks into the background is a unit that stops.** systemd
keeps the program it started; one that daemonises -- nginx without
`daemon off;` -- leaves it, and the unit with nothing in it is stopped and
started again until systemd gives up.

**A log file is not the journal.** A program writes where it is told: nginx
writes its errors to `/var/log/nginx` unless `-e stderr` says otherwise
before its configuration is read, and the service cannot write there. Point
every log at standard error or the journal's socket, as the example does.

**Node.js runs without its compiler.** `MemoryDenyWriteExecute` leaves it
no page it may write and then run, and Node.js 20 without `--jitless` ends
as it starts; with it, the interpreter runs every script and WebAssembly is
not there. Its engine V8 still takes a memory protection key as it starts,
whatever it is told, for the code WebAssembly would compile: the unit's
filter refuses it, V8 goes on without, and the machine's test counts that
one refusal as borne by the program, declared beside its walls
(`atomos_program_manifest::A_NODE_SERVICE_BEARS`, roadmap M4.346). Every
other refusal of Node.js's fails the test.

## Example

The test laptop's release page (Q-332): Debian's nginx, on port 80 of the
home network -- behind somebody else's router, and accepted from its own range
alone -- serving `/srv/work/releases`, with its configuration from `files`:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false

files:
  - from: ./releases-nginx.conf
    to: /etc/releases/nginx.conf

services:
  - name: releases
    package: nginx
    command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
    speaks: [http]
    reachable_from: [home]
    reads: [/srv/work/releases]
```

`releases-nginx.conf`, beside the configuration
([the file](fixtures/releases-nginx.conf)):

```nginx
worker_processes 1;
pid /run/releases/nginx.pid;

events {
    worker_connections 256;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    # Every request to the journal: a service's standard error is the
    # journal's socket, which no program can open by a path.
    access_log syslog:server=unix:/run/systemd/journal/dev-log,nohostname,tag=releases;

    # What nginx keeps for a moment, in the runtime directory the unit gives it.
    client_body_temp_path /run/releases/body;
    proxy_temp_path /run/releases/proxy;
    fastcgi_temp_path /run/releases/fastcgi;
    uwsgi_temp_path /run/releases/uwsgi;
    scgi_temp_path /run/releases/scgi;

    server_tokens off;
    sendfile on;

    server {
        listen 80;
        root /srv/work/releases;
        index index.html;
        autoindex off;
    }
}
```

Its errors go to standard error from the start, `-e stderr` on the command
line, before the file is read; every request goes to the journal by its
syslog socket. It writes nothing but its runtime directory -- the pid file and
what it keeps for a moment -- and reads its pages from the one path the
service says it reads, every file of which has to be readable by everybody.

A program the image has already, on a port above 1024, reading nothing,
needs no capability and no package -- and, speaking nothing the catalogue
describes, it is written by its transport and port:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false

services:
  - name: echo
    command: [/usr/bin/socat, "TCP-LISTEN:7000,fork", "EXEC:/usr/bin/cat"]
    speaks: [tcp/7000]
    reachable_from: [home]
```

## See also

- [`systemd-unit`](systemd-unit.md), which writes the unit and carries the
  baseline.
- [`firewall`](firewall.md), which opens the ports from the one list of
  openings.
- [The application protocols](../schema/protocols.md), what a service
  speaks and how the risk analysis judges it.
- [`files`](files.md), which brings the service's own configuration.
- [`ssh`](ssh.md), the other service reached by `reachable_from`.
- [Observing a workload](../../manual/src/guides/services/observe-a-workload.md),
  the folder, data sources and dashboards every service gets.
