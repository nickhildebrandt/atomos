# 0506 -- The two readings of `systemd-analyze security`

**Date:** 2026-12-28
**Question:** Does `systemd-analyze security` score a unit the same on the
running machine as `--offline` scores the unit's files? The unit builder
derives each unit's exposure ceiling from its walls and writes it into the
unit (`X-AtomosExposure=`, roadmap M4.116). The running machine holds the
unit to that ceiling (`hardening:exposure/every_unit_held`). The build's
oracles can only ask `--offline`. Where the two readings differ, the
derivation (`atomos_modules::systemd::exposure::Reading`) must model both,
and the ceiling must be the running machine's.
**Answer:** **They differ in two checks**, read from systemd's source
(its two functions that gather what a unit says), the first measured:

- **`PrivateMounts`** (measured, section 1). The running machine counts
  the setting as set wherever the unit implies a mount namespace of its own
  (`PrivateTmp=yes`, `ProtectSystem=`, and the like), whether the unit says
  nothing of `PrivateMounts=` or says `no`. It counts it unset otherwise.
  `--offline` counts it set when the unit says nothing, and unset when the
  unit says `no`, whatever else the unit says.
- **What of `IPAddressAllow=` is the loopback's** (read from the source,
  section 2). The running machine counts an allowed prefix as the
  loopback's only when it is `127.0.0.0/8` or `::1/128` exactly.
  `--offline` counts any prefix inside the loopback's ranges.

## Method

### 1. `PrivateMounts`, measured

Each unit was started by the system manager with its settings
(`systemd-run`), and scored twice while it ran: over the bus, as the running
machine reads it, and `--offline` from a file of the same settings in a tree
of its own. `SYSTEMD_ANALYZE_DEBUG=1` with `--json=short` gives each check's
badness. The machine's own systemd cannot be asked by a test (CONTRIBUTING
§7), so this was measured once, on a build VM, from the root of the
block's tree.

- **Machine:** atomos-build16, a build VM of Debian 13, systemd 257
  (257.13-1~deb13u1), the version the images run. The score is a function
  of the unit's settings and systemd's code, not of the hardware, so the
  hardware was not recorded.
- **Script:**
  [pm-probe.sh](0506-the-two-readings-of-systemd-analyze-security/pm-probe.sh),
  the lab's as it ran, run as
  `bash docs/measurements/0506-the-two-readings-of-systemd-analyze-security/pm-probe.sh`.
  For each row, with `<settings>` its settings:

  ```sh
  printf "[Service]\nExecStart=/usr/bin/sleep 60\n<settings>\n" > "$d/etc/systemd/system/$u.service"
  sudo -n timeout 30 systemd-run --quiet --unit=$u -p <setting> ... /usr/bin/sleep 60
  SYSTEMD_ANALYZE_DEBUG=1 timeout 30 systemd-analyze security --no-pager --json=short $u.service
  SYSTEMD_ANALYZE_DEBUG=1 timeout 30 systemd-analyze security --offline=true --root=$d --no-pager --json=short $u.service
  ```

- **Log:** not in the repository, for it names the account that drove the
  run (4,114 bytes, SHA-256
  `991d1bc2c7e89c0a36b7a3db24504bc9907ff14540f2356c8a6f17e259c002d3`).

| Settings | Running | `--offline` |
| --- | --- | --- |
| (none) | 1 | 0 |
| `PrivateTmp=yes` | 0 | 0 |
| `PrivateMounts=no`, `PrivateTmp=yes` | 0 | 1 |
| `PrivateMounts=no` | 1 | 1 |
| `PrivateMounts=yes` | 0 | 0 |
| `ProtectSystem=full` | 0 | 0 |

The badness of the `PrivateMounts` check, of range 1 and weight 1000.

### 2. The loopback's addresses, read

`src/analyze/analyze-security.c` at v257. The running machine's reading
(`acquire_security_info()`) takes the allowed prefixes from the bus and
counts one as the loopback's only where it is exactly `127.0.0.0/8` or
`::1/128`. The offline reading (`get_security_info()`) takes them from the
unit's parsed context and counts any prefix inside the loopback's ranges.
Not measured: no unit of the examples allows a narrower loopback prefix,
and the derivation's own test holds both readings to the source.

## Conclusion

- The derivation reads a unit both ways (`Reading::Running`,
  `Reading::Offline`). The ceiling a unit says is the running reading: what
  the running machine holds the unit to.
- The build's oracles compare the offline reading with
  `systemd-analyze security --offline`, check by check, for every unit of
  every example and a unit of each class of setting.
- The unit test `private_mounts_is_read_as_each_of_systemd_s_readings_reads_it`
  holds the table above row by row. The unit test
  `the_loopback_s_addresses_are_read_as_each_of_systemd_s_readings_reads_them`
  holds section 2.
- A systemd other than 257 is measured again before the images take it.
