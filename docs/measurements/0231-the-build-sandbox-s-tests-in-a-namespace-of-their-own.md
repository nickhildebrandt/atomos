# 0231 -- The build sandbox's tests in a namespace of their own

**Date:** 2026-12-23
**Question:** Can the flakes stage's sixth row (CONTRIBUTING §10) run
the tests that make the build sandbox in a user and network namespace of
their own? Today they run that row on the machine's network
(`ci/flakes-machine-bound.tsv`). The build sandbox maps the person's
subordinate IDs through the set-user-ID `newuidmap` and `newgidmap`
(decision 0055). In the row's namespace those programs are no one's
(user_namespaces(7), "Set-user-ID and set-group-ID programs"), so the
kernel refuses their write to `uid_map`.
**Answer:** **Yes, by two changes to the row's namespace and no new
privilege.**
- The namespace maps the person's own IDs and their subordinate range,
  each to itself. `unshare` writes this map from the initial namespace
  through the set-user-ID `newuidmap` and `newgidmap`, the programs and the
  range decision 0055 gives the build sandbox; the atomos-engine oracle of
  section 2 already maps that range through `unshare --map-auto`.
- The test binary keeps CAP_SETUID and CAP_SETGID in that namespace, as
  ambient capabilities. `newuidmap` then runs there without its
  set-user-ID bit but with the inherited capability. The kernel admits the
  nested map: the writer has CAP_SETUID in the parent namespace, and every
  lower ID is mapped there (user_namespaces(7), "Defining user and group
  ID mappings").

With both changes, each of the list's five entries -- four binaries and
one test of libtest's -- passes, and without the capabilities each fails.

The capabilities must go only to those entries. Given to every binary of
the row, they fail two tests that rightly assert a process without
capabilities (section 3); no failure there comes from the map.

## Setup

- **Hardware:** Azure Standard_D64ads_v7: 64 vCPU AMD EPYC 9V45, 251 GiB.
  - atomos-build14: section 1, and section 2's test/policy and oracle;
  - atomos-build11: section 2's test/offline and test/programs;
  - atomos-build2: the first probe and section 3.
- **Software:** Debian 13, kernel 6.12.122+deb13-cloud-amd64, util-linux
  2.41.5, uidmap 1:4.17.5-0+deb13u1.
- **The user:** the lane's slot user, uid and gid 1025, with
  `/etc/subuid` and `/etc/subgid` at 1738400:65536.
- **The tree:** 9e17afac89 with the machineboundtests block staged.
- **The binaries:** built by `cargo test -p <crate> --test <target>
  --no-run`, unoptimized, as the flakes stage builds them.

The namespaces compared, each made by the person's own process:

| Name | Made by | Inside, before the test |
|---|---|---|
| `stage` | `unshare --user --map-current-user --net --keep-caps` (ci/flakes.py's) | the loopback up, ports 40000-41023, `setpriv --inh-caps=-all --ambient-caps=-all` |
| `b` | `unshare --user --net --map-users=1025:1025:1 --map-users=1738400:1738400:65536 --map-groups=1025:1025:1 --map-groups=1738400:1738400:65536 --keep-caps` | the same, but `setpriv --inh-caps=-all,+setuid,+setgid --ambient-caps=-all,+setuid,+setgid` |
| `b-nocaps` | as `b` | as `stage`: no capability |

Inside `b`, `/proc/self/uid_map` reads `1025 1025 1` and `1738400 1738400
65536`.

## 1. test/sandbox, 300 rounds

- **Setup:** atomos-engine `test/sandbox` (45 tests), 300 rounds in `b`
  and 300 in `b-nocaps`, 16 at once (`xargs -P 16`), with `TZ` set to
  Australia/Lord_Howe.
- **Load on build14:** it carried other lanes' gates beside the runs:
  - load average at the end 52.6 / 100.2 / 97.6;
  - CPU pressure (some, avg300) 19.9 %.

| Namespace | Passed | Mean | Max |
|---|---|---|---|
| `b` | 300 of 300 | 8.9 s | 13.3 s |
| `b-nocaps` | 0 of 300 | 1.0 s | 1.3 s |

Every `b-nocaps` round fails at the sandbox's set-up with the error below.
Across its 45 tests, 5 pass (those that make no sandbox) and 40 fail:

```
newuidmap: write to uid_map failed: Operation not permitted
```

A probe on atomos-build2 gave the same in `stage`: 5 of 45 pass.

## 2. The other listed binaries, one round each

| Binary | `b` | `stage` |
|---|---|---|
| atomos-modules `test/policy` (4 tests) | passed, 0.2 s | failed: "laying the root ... newuidmap ... Operation not permitted" |
| atomos-engine `test/offline` | passed, 18.4 s | failed at "lay the root from the test archive", the same error |
| atomos-engine `test/programs` (3 tests) | passed, 1.8 s | 1 passed, 2 failed |
| atomos-engine lib, `sandbox::system::tests::a_sys_of_its_own_mounts_where_the_machine_s_cannot_be_bound_or_shown` (`--ignored --exact`) | passed | failed at system.rs:196, the same error from `unshare --map-auto` |

`test/offline` and `test/programs` serve their test archive on the
loopback of the namespace they run in. In `b` that namespace is their
own.

## 3. The whole sixth row, with `b` for every binary

- **Change:** ci/flakes.py was changed on a copy of the tree, never this
  block's diff:
  - `in_a_network_of_its_own` made `b`'s maps;
  - `inside` kept CAP_SETUID and CAP_SETGID;
  - the list was empty.
- **Command:**
  `ATOMOS_FLAKES_ROUNDS=1 ATOMOS_FLAKES_ROWS=6 vm-gate.sh <tree> -- flakes`.
  It ran on atomos-build2: 5544 binaries, 16 at a time, the stage 8 min
  30 s.
- **The list's five entries:** each ran in its own `b`, and none failed.
- **Two new failures:** each fails only because the binary holds the two
  capabilities:

| Test | Said |
|---|---|
| atomos-config `expectations::updates::pushed::tests::the_receiver_s_sandbox_claims_hold_in_such_a_sandbox_and_bite_outside_it` | its first claim asks a process of an account's for no capability: "the receiver runs with capabilities CapEff: 00000000000000c0" (0xc0 = CAP_SETGID and CAP_SETUID) |
| atomos-syscall `thread::tests::the_groups_are_left_only_with_the_right_to` | thread.rs:350, `left: 256, right: 0`: a user who is not root expects `setgroups` refused (EPERM); with CAP_SETGID it succeeds |

- **The other failures:** they are the row's failures at the pin and do
  not depend on `b`:
  - atomos-ci `process`;
  - atomos-cli `documented`;
  - atomos-scand's two;
  - atomos-search-feed `grant`'s four.

## Conclusion

The sixth row can give every test a namespace of its own.
- Its namespace maps the person's own IDs and their subordinate range,
  each to itself, for every binary. Nothing in section 3 fails for that
  map.
- Only the binaries that make the build sandbox keep CAP_SETUID and
  CAP_SETGID there.
- No binary then runs on the machine's network.

The capabilities are the namespace's own. A process that makes a user
namespace has every capability in it (user_namespaces(7)), so the grant
is no privilege over the machine. A test that holds them meets other
conditions than one without, so they go to no binary that does not make
the sandbox.

The change belongs to the stage's Rust port (decision 0200; roadmap M0.87,
cirust6). Until then, `ci/flakes-machine-bound.tsv` names the five.
