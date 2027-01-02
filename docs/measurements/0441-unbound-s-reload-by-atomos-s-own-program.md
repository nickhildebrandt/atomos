# 0441 -- Unbound's reload by atomos's own program

**Date:** 2026-12-26
**Question:** Does `atomos-unbound-reload`, run as Unbound's unit runs its
`ExecReload=`, end only once Unbound has read its configuration again and
serves it -- where `reload`'s answer alone, at which Debian's
`unbound-control reload` returned, comes before? And where a fragment of
the configuration cannot be parsed, what does the unit's journal hold, and
in which order?
**Answer:** **The program ended after Unbound's `RELOADING=1` and `READY=1`
in 30 reloads of 30**, the status it asked naming the modules read anew
each time; **`reload`'s answer alone came before `READY=1` in 30 of 30**.
Each reload by the program took 283 to 394 ms, the median 289 ms, with
60,000 records. A fragment Unbound cannot parse ended Unbound at the
reload; Unbound's own words naming the fragment's file and line, then
`Could not read config file`, stood before the program's failure, which
names the configuration and the fragments' directory.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build8`, 64 vCPUs, Linux
  6.12.122+deb13-cloud-amd64, systemd 257 (257.13-1~deb13u1), shared with
  other lanes' gates.
- **Unbound:** 1.26.3-0+deb13u1, as `ci/oracles/packages.lock` pins it
  (sha256 `be65bf1f2e4c35c9a97b93152c5a3b3c6ff7958b3ee7bb9925c91b078e62abe9`)
  and `cargo xtask oracles lay` lays it out -- the package an image
  installs.
- **The program:** `atomos-unbound-reload` built from the block's tree
  (`atomos_testkit::workspace::program`, the debug profile), run in the
  namespaces as Unbound's unit runs it: no argument, on
  `/run/unbound/control`, its standard error appended to the file
  Unbound's standard error goes to, as the unit's journal holds both.
- **The resolver:** a user, a mount and a network namespace of the lane's
  account (`unshare --user --map-root-user --mount --net --fork
  --kill-child`), a tmpfs on `/run` and the test's directory mounted on
  `/run/unbound`; Unbound `-d` on 127.0.0.1@5353 with `module-config`
  changed every round, 60,000 `local-data` records read from a file of
  their own (as 0225 had them, so that a reload takes a moment), the
  fragments of `<dir>/atomos.d/*.conf` read last (`include-toplevel:`), as
  an image reads `/etc/unbound/atomos.d`, and `NOTIFY_SOCKET` a datagram
  socket of the test's, which reads every notification.
- **The rounds:** 30, as 0225 made of `unbound-control reload`. In each,
  the configuration written with the next modules, the program run and
  its end waited for, then the notifications Unbound had sent by then
  read; then the configuration written again, `reload` alone told by the
  client (one exchange, as Debian's program made it) and whether
  `READY=1` had come by its answer read, then the status waited for.

## The command line

```
laid=$(cargo xtask oracles lay)
ATOMOS_ORACLES="$laid" cargo test --locked -p atomos-unbound-reload \
  --test resolver -- --ignored --nocapture the_reload_returns_once
```

on the build machine, from a checkout of the block's tree (2026-12-26
21:13--21:21 CET); the test is the method:
`crates/atomos-unbound-reload/tests/resolver.rs`, which asserts each
round's order and says the counts and the times on its standard error.

## Results

| Reload | Ended after `RELOADING=1` and `READY=1` | Status naming the modules read anew |
| --- | --- | --- |
| `atomos-unbound-reload`, as the unit runs it | 30 of 30 | 30 of 30 |
| `reload` alone (Debian's program's one exchange) | 0 of 30: its answer came before `READY=1` in 30 of 30 | -- |

The program's 30 reloads, from the word to its end, sorted, in ms:
283, 284, 285, 286, 286, 287, 287, 288, 288, 288, 289, 289, 289, 289, 290,
292, 292, 293, 294, 296, 296, 297, 298, 311, 312, 317, 322, 325, 329, 394.

A fragment `zz-broken.conf` holding `server:` and `no-such-option: yes`:
the program exited 1, Unbound exited 1, and the one file of both standard
errors held, in this order, Unbound's
`<dir>/atomos.d/zz-broken.conf:2: error: ...`, Unbound's `fatal error:
Could not read config file`, and the program's `<3>the resolver took the
reload and did not answer again: it ended, as it does on a configuration
it cannot parse -- /etc/unbound/unbound.conf or a fragment of
/etc/unbound/atomos.d -- whose file and line its own words name in its
unit's journal, before this line; or it did not answer within the time
given: ...`.

## Why

- Unbound answers `reload` with `ok` and only then leaves its loop, reads
  its configuration, builds everything again and says `RELOADING=1` and
  `READY=1` (`daemon/remote.c`, `do_reload`; `daemon/unbound.c`,
  `run_daemon`; `daemon/daemon.c`'s `sd_notify`, 1.26.3). Here, unlike
  under 0225's systemd, the test read the notifications the moment the
  answer came: it never found `READY=1` there, 30 times of 30 -- the
  answer is not the end of the reload, and 0225's 30 of 30 was systemd
  reading late, not an order.
- Its control socket stays open across the reload; the program's second
  connection, `status`, waits in its queue and is accepted only by the
  loop that runs with the configuration read again, which says `READY=1`
  before it serves. So the program ends after `READY=1` by Unbound's
  code, and systemd, which counts a `Type=notify` unit's reload done when
  its `ExecReload=` ends, sees the same order.
- Unbound parses its configuration itself, at the reload, and ends where
  it cannot (`fatal_exit`); its parser's words name the file and the
  line. The program's status connection then breaks, after them.

## Consequences

- `ExecReload=/usr/lib/atomos/atomos-unbound-reload` stays (roadmap
  M4.141, M4.200; [decision 0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md),
  its amendment of 2026-12-26), which cites this measurement in place of
  the oracle's output.
- A configuration Unbound cannot parse ends the resolver at the reload --
  a changed property against 0225's `unbound-control`, which refused the
  reload; the unit's journal holds Unbound's words before the program's
  failure. Accepted by decision 0313's amendment for the reasons it gives.
- Kept as an oracle of the mechanism stage (`ci/oracles.tsv`), so that a
  newer Unbound that answers otherwise is found there.
