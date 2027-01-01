# printing

## Summary

atomos's print service on a machine whose people print ([decision
0249](../decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md),
roadmap M12.72 and M12.103): `atomos-printd`, a program of atomos's own, the
one way a program of the machine prints. On a machine with a desktop session,
and on the machine that provides its site's print service, it lays the
service's account, its socket and its unit, and the build puts the program
in. The service's unit comes with its own `AppArmor` profile, enforced
(the coordinator's rulings of 2026-12-31 on coretech-r116 B116-2 and on
printdevices' third round): completed from the trace of a QEMU run in
which a real print job goes to the test printer -- the simulated printer
in the test's network, never one of the house -- and passing that run
enforced (roadmap M12.103); never with a row among the units that run
unprofiled. Its loader is wanted by the service's socket, so that the
profile is in the kernel's policy from the boot, and required by its unit,
so that the service never runs unconfined. The module plans legacy steps:
it stands in `ci/legacy-modules.tsv` by the owner's grant of its row
(Q-716, D-20261227-1555-2) until 2027-02-28, converted with the other
modules.

| Where | What it lays |
| --- | --- |
| A desktop session | The account `atomos-printd`; `atomos-printd.socket`, a stream at `/run/atomos-printd/ipp`, everyone's to connect to; `atomos-printd.service`, which the socket starts; OpenSSL, which the program links. Its unit reaches no network: it names no device, and nothing binds it to its site's print service until roadmap M12.72 -- its programs print nowhere yet, which every build says ([`desktop-prints-nowhere`](../warnings/desktop-prints-nowhere.md)) |
| The machine that provides the print service (`hardcopy_devices`) | The same, and `/etc/atomos-printd/printers`, its devices as the configuration names them; its unit reaches exactly them, and the firewall's output chain holds its account to them. The router lets nothing of it through to them yet (roadmap M12.103), which every build says ([`printers-not-routed`](../warnings/printers-not-routed.md)) |

The service is an IPP printer on its socket (RFC 8011 over HTTP, RFC 8010
section 4) and an IPP client over IPPS alone to the printers. The kernel
names each caller (`SO_PEERCRED`), the print rights say which printers its
account may print to, and the service sees and cancels its own jobs alone.
Each job's document waits in the service's state directory until the job is
over, and each job's outcome is said on the journal. The service empties
that directory as it starts: a job a restart or a reboot ended is lost, and
its person prints it again.

**Printers are not searched for** (the owner, D-20261224-1340-2): a device
is fixed infrastructure, which the configuration names where it is -- its
IPv4 address, or its name in its network's zone -- with the fingerprint of
the key confirmed for it. The service asks that place and no other, and
takes the device by its key alone. No browse, no multicast DNS, no
avahi-daemon (Q-574). A device is what it states (D-20261224-1400): it is
listed as a printer where its IPP description answers under its key and
says it prints; a scanner that answers no IPP is listed as none, and a
device whose key is not confirmed is listed as not confirmed and sent
nothing. The default printer is the first device of the list that prints.

## Parameters

Where it runs follows from the machine: a desktop that prints is atomos's
standard, never written but to depart from it (decision 0282), and the
machine that provides its site's print service writes its devices.

| Read from | What it decides |
| --- | --- |
| `desktop` | The print service, where a person's programs print |
| `hardcopy_devices` | The print service its site prints through, on this machine: its devices, each `name`, where it is (`address`, or `hostname` in its network's zone) and the `fingerprint` of its key; and the service's reach, derived to exactly them |

The block is written on the single machine of a site that provides the
print service (the owner, D-20261224-1340-2, -1431, -1431-2): refused on a
class, on a second machine of one site (naming both), and in a project
without a plane, where a machine prints by USB alone (D-20261224-1431).
Each device lies in a network of the project, which the build derives and
prints in its decisions, and which the service's machine is not on: it
reaches its devices through the router, whose rules are then their single
path (D-20261224-1433). A device by its name needs the machine's own
resolver (a `dns` block, or a network it provides), which the service asks
on the loopback -- the one place it reaches beside its devices: on a
machine that runs none, such a device is refused at its line. A device's
address, and a name's network's range, lie in the local network's ranges
-- private (RFC 1918), shared (RFC 6598) or link-local (RFC 3927), the
ones the service's own admission takes -- or the device is refused at its
line, never built to be refused as it is reached.

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: printers
    range: 10.231.0.0/24
    internet: none
machines:
  - name: files
    instances: one
plane: files
```

```yaml
# files.atomos.yaml
hardcopy_devices:
  - name: second-floor
    address: 10.231.0.20
    fingerprint: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU
  - name: colour
    address: 10.231.0.21
```

The build renders them into root's directory `/etc/atomos-printd` (the
unit's `ConfigurationDirectory=`, read-only to the service), which the
service reads at each use; who may print to each is a file of its own,
`print.permission`'s (Q-366), written there until the rights are run-time
data (D-20261224-1431-2):

| File | One line each |
| --- | --- |
| `/etc/atomos-printd/printers` | `<name> ipps://<host>/ipp/print [<fingerprint>]`: rendered of `hardcopy_devices`, in its order; never written by hand |
| `/etc/atomos-printd/rights` | `<printer> <account>`: an account that may print to the printer |

## Prerequisites

[`apt`](apt.md) installs OpenSSL; [`account`](account.md) makes the
service's account; [`systemd-unit`](systemd-unit.md) writes its socket and
its unit under the baseline every unit carries.

## Declared ports

None to the network: the socket is a local one, `/run/atomos-printd/ipp`.
The service connects out to its devices' IPPS port, 631, and nothing else:
the firewall's output chain lets its account out to the set
`printing.devices` on that port (and to the machine's own resolver on the
loopback, port 53, where a device is written by its name) and counts and drops
whatever else it sends (`printing.refused`); the answers come back as part
of the conversation.

## Hardening

Held until its own profile is traced and enforced (see the summary): what
follows is the unit an image holds once it carries the service.

The unit is written through the unit module, under its baseline: its own
account, `atomos-printd`, and not a user of the moment, since what it keeps
between its runs -- a job waiting for its printer -- is its own and no later
service is given its uid; no capability; a `/dev` of its own
(`PrivateDevices=yes`); `Type=notify`, ready once it says so; started by its
socket alone, handed the socket (`StandardInput=socket`), and ended a minute
after its last connection once no job is left; its threads bounded by the
program's own count for the devices the machine names (`TasksMax=`,
`atomos_config::printing::threads`): its own, one for each of the 16
connections it answers at once, and a worker for each device -- 17 on a
desktop, which names none, so that the workload's units fit its bound of
tasks at a desktop image's least memory (decision 0152 §4). A thread the
bound leaves none for -- a connection's whose predecessor's thread has not
yet ended -- is no end of the service: the connection is answered `503`
and said (`print-connection-turned-away`), and a printer's worker that
could not start leaves its jobs queued, each said (`print-job-waiting`),
until one is started for them: with the printer's next job, the service's
next connection, or within a minute, as the service looks once a minute
while a job is left.
Over IP it reaches exactly its devices, held by the kernel
(`IPAddressDeny=any`, `IPAddressAllow=` each device's address, a name's
network's range, and the machine's own resolver, `127.0.0.1/32`, where a
device is written by its name), IPv4 alone; on a machine that provides no
print service, no network at all (`PrivateNetwork=yes`, local sockets
alone). The service itself still refuses an address outside the local
networks, a name included that resolves there. Its state directory is
its own alone (`StateDirectoryMode=0700`). The directory's two files lie
in root's directory, `/etc/atomos-printd` (`ConfigurationDirectory=`),
which the unit reads and cannot change, never in the service's own: a
service that owned their directory could put a link where root later
writes. The socket is `0666`: every person's programs may ask, and the service judges
each one. The booted machine holds the unit under its exposure ceiling
(`hardening:confined/atomos-printd.service`) and its socket listening
(`hardening:listening/atomos-printd.socket`,
`hardening:listening_at/atomos-printd.socket`), and its profile enforced
and loaded before the unit (`hardening:apparmor/enforced/atomos-printd`,
`hardening:apparmor/loaded_before/atomos-printd.service`). On the machine that
provides the print service, the devices file is the one the build renders
(`printing:devices`), each confirmed key in it (`printing:key/<name>`), and
the unit's `IPAddressAllow=` the derivation's (`printing:reach`).

**Its reach is its devices' alone** (roadmap M12.103): the unit's
`IPAddressAllow=` and the firewall's set are one derivation
(`atomos_config::printing::reach`), printed in the build's decisions as
"hardcopy device". A desktop's service, which provides none, reaches no
network until the service its site prints through is its next hop: the
binding of the desktops to their site's service -- an IPPS listener on the
providing machine, each desktop's service handing its jobs on to it -- is
roadmap M12.72's, and waits; and so does the router's rule that lets the
providing machine through to its devices, roadmap M12.103's.

## Cut to atomos

**Checked:** 2026-12-24

A program of atomos's own, cut to the protocols it speaks: IPP/1.1
([RFC 8011](https://www.rfc-editor.org/rfc/rfc8011), with
[RFC 8010](https://www.rfc-editor.org/rfc/rfc8010)'s encoding) on its local
socket, with the subset of CUPS's operations a dev environment's libcups asks
(decision 0249); onward IPP over TLS 1.3 alone
([RFC 7472](https://www.rfc-editor.org/rfc/rfc7472)'s `ipps`), to the
address named, the printer taken by its key. No CUPS daemon, no filters, no
drivers, no discovery. IPP/2.0 is not met: ipptool's ipp-2.0 suite finds
attributes missing that PWG 5100.12 sections 5.1 and 8 ask of a 2.0
printer (norms-r38, 2026-12-31); it comes where 06-ippconformance's item 1
computes the version per printer.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/printing.rs`:

| Assertion | Why it is there |
| --- | --- |
| A desktop machine lays the account, the unit and the socket, and OpenSSL, and a machine without a desktop none of it | Where it runs follows from the machine alone |
| A desktop's unit: its own account, notify, started by its socket, its threads bounded, no network at all, no capability, no device; the socket a stream at the program's own path, `0666` | The hardening above, as systemd reads it |
| The providing machine's devices file, its unit's `IPAddressAllow=` and the firewall's set and rules, of an address with a key and a name without | The devices handed and reached as the configuration names them |
| `atomos-config`'s `tests/project/hardcopy.rs`: the claims of the providing machine (`printing:devices`, `printing:key/<name>`, `printing:reach`) and none where no device is named, the warnings `printers-not-routed` and `desktop-prints-nowhere`, a device outside the local network's ranges and a name on a machine without its own resolver refused at their lines | The running machine held to what is derived, and what waits said |
| A property over devices: the unit's allowed addresses, the devices' places and the firewall's set are one list | One derivation, never two |
| The socket's path and the unit's name are the program's and the configuration's alike | One place for each, held equal |
| `systemd_analyze_scores_the_print_service_under_its_ceiling` (oracle, mechanism stage) | The unit scores under the ceiling the booted machine is held to |

**On a running machine (L3).** On the machine that provides the print
service, built from its project's YAML: the devices file the build
renders, each key confirmed and the unit's reach, asked by the derived
claims above. On the providing machine with the test's devices behind it
(`atomos-testd serve-printers`), real jobs, sent by root through the
service's socket, reach the office printer, named by its address, and the
colour printer, named by its name, which the machine's own resolver
answers: each printer takes one document, and each job's end is on the
journal, completed; the scan-only device beside them is listed as no
printer. Once with every profile in complain mode, its trace held to the
one checked in, and once under the service's own profile, enforced, with
nothing denied. The form in which a job reaches its printer is not held
there: that is the raster's (07-printraster).
A desktop prints nowhere until roadmap M12.72 binds it to its site's
service, and so no desktop's printing is claimed yet.

## Pitfalls

**A device that states neither PWG Raster nor Apple Raster, or raster only
in types atomos does not write, is listed, saying so in one sentence** (its
`printer-state-message` and the journal), with the keyword of
printerraster's one rule (`atomos_printer_raster::choose`) in its
`printer-state-reasons`: `atomos-no-raster-format`, or
`atomos-no-raster-type`. Those are the two forms atomos sends pages in.
Such a device is listed stopped and not accepting jobs, and a job for it is
refused with that sentence: it is never sent PDF, even where it takes PDF.
Until the service renders pages (07-printraster), a job is sent as PDF to a
device that takes PDF and a raster form atomos writes.

**A device whose key changed is listed stopped and not accepting jobs**,
its `printer-state-message` saying in plain words that its identity
changed and that an administrator must confirm its key again: a person
sees why the printer does not print, rather than a printer gone.

**An address that is not of the local networks is refused**, a DNS name that
resolves to one too: a printer on another site is reached through that
site's print service, never directly.

**A device written by its name needs the machine's own resolver.** The
service asks it on the loopback, and its unit reaches that resolver's port
53 and its devices alone -- never another machine's resolver. A machine
that runs none (it provides no network and has no `dns` block) is refused
such a device at its line, and a device written by its address does not
depend on any. Its reach
is then the device's network's whole range, as its address is the zone's
to say.

## Example

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
```

## See also

- [decision 0249](../decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md) -- the print service, and its amendment of 2026-12-24: printers are not searched for
- [desktop](desktop.md) -- the session whose programs print
- [systemd-unit](systemd-unit.md) -- the baseline its unit is written under
- [the roadmap](../planning/roadmap.md), M12.72 and M12.103 -- the service, and what it lands with
