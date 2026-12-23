# Monitoring: the owner's baseline

**Date:** 2026-12-07. **Source:** the owner, with the status page of his own
router (a Debian machine with ZFS, PPPoE, dnsmasq, chrony, nftables, a UPS)
as an example. Not urgent; kept for M7 (observability), so that it is there
when M7.6's dashboards and M7.7's alerts are built.

## What the owner said

- **This is a floor, not the scope.** Every area below is shown wherever the
  image has it -- a machine without a UPS shows no UPS. atomos collects far
  more (round 16, M7), and in clusters more again.
- **Dashboards follow the project and the environment.** What Grafana shows
  is made from the configuration, per project and per machine kind, not one
  fixed board for all. *(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): "per machine kind"
  reads per what each machine contains (Q-465).)*
- **Clean, and built for insight.** What is shown, and how, must not
  overwhelm: each view answers the questions that decide something, and
  nothing is shown twice or three times. A value may appear again in another
  context where that context is the point -- the question is always which
  insight the view is for. The example page is, in the owner's words,
  already overloaded.

## The example's areas

Its layout: a verdict first ("2 of 15 areas need attention"), one line per
area, then the load and room gauges, then history (6 h, 24 h, 7 days), then
each area in detail.

| Area | What it shows | In round 16 / the roadmap |
| --- | --- | --- |
| Internet and PPPoE | Online, latency to two resolvers, loss; session up since; reconnections in 24 h (restarts not counted); public IPv4; throughput down and up | Partly (M7.2); **the session's reconnections and its address are new** |
| DNS | Resolving; cache size and answers from cache; upstreams | **New**: cache hit rate |
| DHCP | Leases per network, pool use per network, requests refused in 24 h, the lease table | **New**: pool use and refusals |
| Time | Synchronised, reference, stratum, offset; clients served on the LAN | M7.2 (time sync); **clients served is new** |
| Firewall | Policy per direction, IPv6 state, whether it survives a reboot, ports open from the internet, connection-tracking use against its limit | **New** as one area; claims exist (firewall:) |
| SSH | Where it listens, password login off, root by key only, failed logins in 24 h | **New**: failed logins as a metric |
| Services and timers | Each service and since when; each timer's last and next run | M7.4; **timers' next run is new** |
| Pool | State, fragmentation, last scrub and its result, data errors, read cache and its hit rate, each device's read, write and checksum errors | M7.3 / V5 (pools' room and errors) |
| Backup | Last run and result, new data, versions kept (oldest, newest), the rotation rule, snapshots | V6 / M7.2 (backup age and result) |
| Disks | Per disk: model, health, temperature, hours, bad sectors or wear, last self-test | M7.3 |
| Hardware | Watchdog, power-on policy after a power loss, ECC corrected and uncorrectable, BMC event log, **firmware crash reports (ACPI BERT)** with kind, severity and whether a report repeats an earlier one, board sensors (temperatures, fans, voltages) | M7.3 (EDAC, IPMI); **BERT, the power-on policy and the BMC log are new** |
| UPS | Model, state, mains voltage, load, charge, runtime, battery voltage, battery installed and its age, transfers, shutdown delay, events of 30 days | M7.2 (UPS); **battery age is new** |
| System and updates | Running kernel against the newest, uptime, load, frequency governor, release, **end of security support and days left**, pending updates and security ones, last update run | M7.2 (update state); **security support end is new** |
| Network ports | Per port: link, speed, bridge, devices seen behind it (bridge forwarding table, 7 days), MTU, bytes, errors and drops | **New**: devices behind a port, drops |
| Error messages | New errors since the last look, warnings in the same span, a link to the log view | M7.5 |

History charts in the example: processor, memory, processor temperature,
latency, throughput, UPS load and charge, system load, tracked connections,
DHCP leases.

## For whoever builds M7.6 and M7.7

- Start from the questions, not the metrics: is anything wrong now, what
  changed, what will run out (room, battery, support), what happened while
  nobody looked (a crash report, a power loss, reconnections).
- The verdict line and the per-area line are the page; detail is one step
  down, never on the first screen.
- What the example repeats -- the PPPoE state in the summary, the area and
  the port table -- is shown once where it is decided on.
