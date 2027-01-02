# 0225 -- Unbound as its own account from its first instruction

**Date:** 2026-12-23
**Question:** Can Debian 13's Unbound run as its own account from its first
instruction, with `CAP_NET_BIND_SERVICE` ambient and nothing else -- and
then, which `username:` does its configuration say, how does its control
socket reach mode 0660 for its group under the baseline's `UMask=0077`, and
which way of reloading it makes `systemctl reload` return once it has read
its configuration again?
**Answer:** It runs, with either `username:`; `username: ""` is the one
that asks nothing of the kernel it may not do. **The control socket is
0660, the account's and its group's, whatever the umask**: Unbound changes
its mode itself, for every socket under a path, before and apart from the
`username:` it drops to (`daemon/remote.c`, 1.26.3); a member of the
group reaches it, a stranger is refused. **`Type=notify-reload` does not
work with it**: Unbound says `RELOADING=1` without `MONOTONIC_USEC=`, and
systemd 257, which matches the reload it signalled by that time, waits 90 s
and fails the reload. **`ExecReload=/usr/sbin/unbound-control reload`
returns once Unbound is ready again, in 30 of 30**; `ExecReload=` with a
`SIGHUP` returned before it in 2 of 30, and in every one read of a larger
configuration, and a configuration Unbound
cannot read stopped the resolver, where `unbound-control` refused the
reload and Unbound answered on.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build`, 64 vCPUs, Linux
  6.12.122+deb13-cloud-amd64, systemd 257 (257.13-1~deb13u1), util-linux
  2.41.5, shared with other lanes' gates.
- **Unbound:** 1.26.3-0+deb13u1, as `ci/oracles/packages.lock` pins it and
  `cargo xtask oracles lay` lays it out -- the same package an image
  installs. The binary carries `READY=1`, `RELOADING=1` and `STOPPING=1`.
- **The account:** a user namespace of the lane's own account with its
  subordinate IDs mapped (`unshare --map-root-user --map-users=auto
  --map-groups=auto`), an `unbound` account (4101) and its group, a
  member of the group (4102) and a stranger (4103); Unbound started as
  its unit starts it: `setpriv --reuid=unbound --regid=unbound
  --init-groups --inh-caps=+net_bind_service
  --ambient-caps=+net_bind_service --bounding-set=-all,+net_bind_service`,
  under `umask 0077`, in `/run/unbound` made `unbound:unbound` 0750, its
  `sd_notify` datagrams read by a listener on `NOTIFY_SOCKET`.
- **The reloads:** the account's own systemd manager (`systemd-run
  --user`), Unbound on port 20000 and above with 60,000 local records, so
  that a reload takes about 0.7 s (and once with 150,000, 10 reloads);
  30 reloads each way, the journal's order of systemd's `Reloaded` and
  Unbound's `start of service` read for each.

## Results

| Run as `unbound`, `CAP_NET_BIND_SERVICE` ambient | `username: "unbound"` | `username: ""` | no capability |
| --- | --- | --- | --- |
| Starts, binds 127.0.0.1:53 | yes | yes | no: `can't bind socket: Permission denied` |
| Capabilities (`CapEff`, `CapBnd`, `CapAmb`) | `0x400` each | `0x400` each | -- |
| Said at start | `unable to initgroups unbound: Operation not permitted` | nothing of its account | -- |
| `/run/unbound/control` | `srw-rw----` `unbound:unbound` | `srw-rw----` `unbound:unbound` | -- |
| A member of the group: `unbound-control status` | answered | answered | -- |
| A stranger | `connect: Permission denied` | `connect: Permission denied` | -- |
| `SIGHUP`: notifications | `RELOADING=1` 5 ms after it, `READY=1` 6 ms later | the same | -- |
| After a reload: the socket, a member's `reload` | 0660, `ok` | 0660, `ok` | -- |

Both also warn that `so-sndbuf 4194304 was not granted`, as they do as root
under the drop-in this replaces, whose bounding set held no
`CAP_NET_ADMIN` either: Unbound's own default send buffer, which only
`SO_SNDBUFFORCE` sets above `net.core.wmem_max`.

| systemd reload, Type=notify | `Reloaded` after Unbound's `start of service` | A configuration Unbound cannot read |
| --- | --- | --- |
| `ExecReload=/usr/bin/kill -HUP $MAINPID` | 28 of 30 with 60,000 records; none of the last 3 of 10 with 150,000, where systemd said `Reloaded` 58 ms after `Reloading`, before Unbound had even begun again: the kill's end reached systemd before `RELOADING=1` | reload failed; Unbound ended (`fatal error: Could not read config file`), the unit inactive |
| `ExecReload=/usr/sbin/unbound-control reload` | 30 of 30 | reload failed, said by `unbound-control`; Unbound running and answering with the configuration it had |
| `Type=notify-reload` | never: `Reload operation timed out` after 90 s, twice of two | -- |

With Debian's two units, its helper and its System V script not unpacked, the package's `postinst` (the pinned
deb, its hash checked) still asks `deb-systemd-helper` (init-system-helpers
in trixie) to enable `unbound.service` and `unbound-resolvconf.service`, as
an install does, before atomos's unit is written. Asked so in an empty root
(`DPKG_ROOT`): `unmask` 0; `was-enabled` true, as for every first install;
`enable` 1, `error: unable to read <root>unbound.service`, once for each
unit, which the script's `|| true` passes over; and nothing written -- no
link, no record under `deb-systemd-helper-enabled`, so the build has nothing
to take back and nothing to say of it (Q-398).

## Why

- Unbound chmods a control socket under a path to 0660 right after making
  it, for every `username:`, and chowns it only when it has a user to drop
  to (`daemon/remote.c`, `add_open`, 1.26.3): run as its own account, the
  socket is that account's and its group's by construction.
- With `username: "unbound"` Unbound calls `initgroups`, which needs
  `CAP_SETGID`; with `""` it calls nothing of the kind -- systemd has
  already set the account's groups (`User=`).
- `unbound-control reload`'s answer comes before Unbound has left its loop:
  Unbound closes the program's connection (`clean_point`), leaves the loop,
  and only then sends `RELOADING=1` (`do_reload`, then `daemon_fork`'s
  `sd_notify` in `daemon/daemon.c`), while the program reads to the end of
  the connection and ends. systemd waited for `READY=1` in 30 reloads of
  30 because it read the notification before the program's end each time
  -- a race Unbound won, by the few steps between the two, not an order it
  promises: a reload can still return before the configuration is read. A
  signal's sender ends before Unbound has even noticed the signal, which
  lost the same race in 2 of 30.
- systemd 257 takes `RELOADING=1` as the answer to a reload it signalled
  (`Type=notify-reload`) only with a `MONOTONIC_USEC=` after the signal;
  Unbound 1.26.3 sends none.

## Consequences

- Unbound's unit is atomos's own, from `atomos_modules::unbound::unit`:
  `Type=notify`, `User=unbound`, `CAP_NET_BIND_SERVICE` alone,
  `RuntimeDirectory=unbound` 0750 (`GroupAccess::Connect`),
  `ExecReload=/usr/sbin/unbound-control reload`; its configuration says
  `username: ""` (roadmap M4.141, [unbound](../modules/unbound.md#hardening)).
- A breaker that tells the resolver a fragment and reloads it, and the
  service that tells it the names of the leases after its reload, found the
  new configuration read when `systemctl reload` returned, every time
  measured; as that is measured and not promised, the names of the leases
  are told again after every reload all the same.
- Debian's `/etc/init.d/unbound`, which ran the same helper, and its
  `insserv` ordering are not unpacked either: with no script there, the
  package's `postinst` runs no `update-rc.d` and the image has no runlevel's
  link of Unbound's.
- `Type=notify-reload` waits for an Unbound that sends `MONOTONIC_USEC=`
  with `RELOADING=1`.

## Reproduce

On a build VM, from a checkout of the commit, as an account with
subordinate IDs: `cargo xtask oracles lay` for the pinned Unbound, then the
namespace run
above; and the oracle
`a_member_of_the_resolver_s_group_reaches_its_socket_as_its_unit_starts_and_reloads_it`
of `atomos-modules`' `hardened` tests, which asks the same of the unit the
build writes.
