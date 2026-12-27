# printing

## Summary

atomos's print service on a machine whose people print ([decision
0249](../decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md),
roadmap M12.72 and M12.103): `atomos-printd`, a program of atomos's own, the
one way a program of the machine prints. On a machine with a desktop session
it lays the service's account, its socket and its unit, and the build puts
the program in.

| Where | What it lays |
| --- | --- |
| A desktop session | The account `atomos-printd`; `atomos-printd.socket`, a stream at `/run/atomos-printd/ipp`, everyone's to connect to; `atomos-printd.service`, which the socket starts; OpenSSL, which the program links |

The service is an IPP printer on its socket (RFC 8011 over HTTP, RFC 8010
section 4) and an IPP client over IPPS alone to the printers. The kernel
names each caller (`SO_PEERCRED`), the print rights say which printers its
account may print to, and the service sees and cancels its own jobs alone.
Each job's document waits in the service's state directory until the job is
over, and each job's outcome is said on the journal. The service empties
that directory as it starts: a job a restart or a reboot ended is lost, and
its person prints it again.

**Printers are not searched for** (the owner, 2026-12-24): a printer is
fixed infrastructure, named where it is -- its `ipps` address or a DNS name
of the project's -- with the key confirmed for it. The service asks that
address and no other, and takes the printer by its key alone. No browse,
no multicast DNS, no avahi-daemon (Q-574).

## Parameters

None of its own yet. Where it runs follows from the machine, and a desktop
that prints is atomos's standard, never written but to depart from it
(decision 0282). The printers are the configuration's to name (the owner,
D-20261224-1340-2: "The configuration says where each is"); their block
comes with the schema the study 00-printserver writes, the printers each by
its address and key, and the project's print service.

| Read from | What it decides |
| --- | --- |
| `desktop` | The print service, where a person's programs print |

Until then, two files stand in, written by hand as root into root's
directory `/etc/atomos-printd` (the unit's `ConfigurationDirectory=`, read-only
to the service), which the service reads at each use:

| File | One line each |
| --- | --- |
| `/etc/atomos-printd/printers` | `<name> <ipps-uri> <key> [default]`: the printer's name on the machine, its address (`ipps://192.168.10.20:631/ipp/print`, or a DNS name), the key confirmed for it (`SHA256:` and the digest), and `default` on one line at most |
| `/etc/atomos-printd/rights` | `<printer> <account>`: an account that may print to the printer |

## Prerequisites

[`apt`](apt.md) installs OpenSSL; [`account`](account.md) makes the
service's account; [`systemd-unit`](systemd-unit.md) writes its socket and
its unit under the baseline every unit carries.

## Declared ports

None to the network: the socket is a local one, `/run/atomos-printd/ipp`.
The service connects out to its printers' IPPS ports, which the firewall's
output chain lets out and whose answers come back as part of the
conversation.

## Hardening

The unit is written through the unit module, under its baseline: its own
account, `atomos-printd`, and not a user of the moment, since what it keeps
between its runs -- a job waiting for its printer -- is its own and no later
service is given its uid; no capability; a `/dev` of its own
(`PrivateDevices=yes`); `Type=notify`, ready once it says so; started by its
socket alone, handed the socket (`StandardInput=socket`), and ended a minute
after its last connection once no job is left; its threads bounded by the
print service's count (`TasksMax=`, `atomos_printd_interface::MOST_THREADS`).
Over IP it reaches the local networks alone, held by the kernel
(`IPAddressDeny=any`, `IPAddressAllow=` RFC 1918's, RFC 6598's and
IPv4's link-local block and IPv6's unique local one -- exactly what its own
admission takes, `atomos_mdns::admission::is_local` -- not IPv6's
link-local block, where no printer is reached), never the internet and
never the machine's own loopback; and the service itself refuses an address
outside them, a name included that resolves there. Its state directory is
its own alone (`StateDirectoryMode=0700`). The directory's two files lie
in root's directory, `/etc/atomos-printd` (`ConfigurationDirectory=`),
which the unit reads and cannot change, never in the service's own: a
service that owned their directory could put a link where root later
writes. The socket is `0666`: every person's programs may ask, and the service judges
each one. The booted machine holds the unit under its exposure ceiling
(`hardening:confined/atomos-printd.service`) and its socket listening
(`hardening:listening/atomos-printd.socket`,
`hardening:listening_at/atomos-printd.socket`).

**Its reach is the local networks', not yet its printers' alone.** Once the
project names the printers, the unit's `IPAddressAllow=` and the firewall
hold the service to exactly their addresses (the study 00-printserver,
roadmap M12.103).

## Cut to atomos

**Checked:** 2026-12-24

A program of atomos's own, cut to the protocols it speaks: IPP/1.1 and 2.0
([RFC 8011](https://www.rfc-editor.org/rfc/rfc8011), with
[RFC 8010](https://www.rfc-editor.org/rfc/rfc8010)'s encoding) on its local
socket, with the subset of CUPS's operations a dev environment's libcups asks
(decision 0249); onward IPP over TLS 1.3 alone
([RFC 7472](https://www.rfc-editor.org/rfc/rfc7472)'s `ipps`), to the
address named, the printer taken by its key. No CUPS daemon, no filters, no
drivers, no discovery.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/printing.rs`:

| Assertion | Why it is there |
| --- | --- |
| A desktop machine lays the account, the unit and the socket, and OpenSSL; a machine without a desktop none of it | Where it runs follows from the machine alone |
| The unit: its own account, notify, started by its socket, its threads bounded, the local networks alone over IP, no capability, no device; the socket a stream at the program's own path, `0666` | The hardening above, as systemd reads it |
| The socket's path and the unit's name are the program's and the configuration's alike | One place for each, held equal |
| `systemd_analyze_scores_the_print_service_under_its_ceiling` (oracle, mechanism stage) | The unit scores under the ceiling the booted machine is held to |

**On a running machine (L3).** `crates/atomos-cli/tests/qemu/desktop_session.rs`,
`a_desktop_s_person_prints_to_the_printer_the_directory_names_and_not_to_an_impostor`:
a desktop with simulated IPP Everywhere printers on its network; the person's
job arrives whole at the printer named, its outcome on the journal; a
printer whose key is not the one confirmed sees the TLS handshake and
nothing more, and the person reads which printer did not prove itself; an
account without the right is refused.

## Pitfalls

**A printer that takes no PDF is refused, saying why**, until the service
renders pages (roadmap M12.74).

**An address that is not of the local networks is refused**, a DNS name that
resolves to one too: a printer on another site is reached through that
site's print service, never directly.

**A printer named by its DNS name needs a resolver on the local networks.**
The service asks the machine's resolver as every program does, and its unit
reaches no address but the local networks': where `/etc/resolv.conf` names
a resolver on the internet or on the machine's own loopback, the name is
not resolved and the printer is not reached. A printer named
by its address does not depend on it; the study 00-printserver settles how
the service resolves once its reach is its printers' alone.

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
