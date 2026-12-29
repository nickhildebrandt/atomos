# 0510 -- Compiling the system services' AppArmor profiles of four examples

**Date:** 2026-12-29
**Question:** What would compiling an image's AppArmor policy cost where it
is compiled, and is every profile the manifest's compiler writes one
AppArmor's parser takes? Roadmap M4.9 compiles each system service's
profile from its manifest (`atomos_program_manifest::Profile`); the policy
the kernel loads is the parser's binary form of it. Compiled at build, the
image carries the binary policy, which systemd's manager loads before any
unit (`/etc/apparmor/earlypolicy`) -- a program of the image run by the
build, which is the owner's to grant (CONTRIBUTING §15.18's form); compiled
at boot, every start pays the compilation, and the image carries the parser
and its compiler. This is the number that choice is put to the owner with.
**Answer:** **Every profile is taken, and the compilation costs 30 to 75 ms
of one processor per image, 9 to 21 ms on all of them, on the build
machine.** AppArmor 4.1.0's parser compiles each example's set without an
error: the office's gateway 35 profiles in 48 to 49 ms, the studio's router
49 in 71 to 75 ms, its file server 36 in 47 to 49 ms, the laptop of the
desktop's example 22 in 30 to 31 ms, on one processor of an AMD EPYC 9V45;
0.58 to 1.32 MB of binary policy. The profiles are the manifest's alone --
no trace's reads yet, and none of a session's services (class T) -- so a
compilation at boot would cost more than this on the image's processor, and
every boot, where a compilation at build costs it once. And a path a
profile quotes is read as that path alone, each character of a pattern's
escaped -- but for `?`, whose escape the parser drops: `"/srv/\[ab\]\?\^"`
becomes the expression `/srv/\[ab\]?\^`, in which `?` makes the `]` before
it optional. The compiler refuses a path with a `?` for it.
**Amended 2026-12-29** (the coordinator's ruling of 09:55 on the review of
block apparmor1): the choice this measurement was to put is settled the
other way -- no parser runs at build or on any host, neither in a test nor
in the build (CONTRIBUTING section 15); the image's own parser loads the
profiles at boot, for the image's own kernel. What that costs at boot, on a
guest, is [measurement 0526](0526-loading-the-system-services-apparmor-profiles-at-boot.md);
the parser's runs on the build machine below stand as what they measured,
and no test runs them again.

## Input

The goldens `crates/atomos-modules/tests/golden/apparmor/<example>.txt` of
block apparmor1 (base develop fb96b963e00), written by the unit builder's
test `the_examples_profiles_are_held_to_their_goldens` over the examples
`office/gw01`, `studio/router`, `studio/files` and `laptop-desktop/kq7zvx`:
every system service's profile as the image lays it under
`/etc/apparmor.d`, each split into a file of its own by the line
`== /etc/apparmor.d/<name>` that heads it. Each profile is written against
`abi <abi/4.0>`, which the parser reads from its own
`/etc/apparmor.d/abi/4.0`. They are the goldens as they stood at 03:00; the
block's review then moved two services of the desktop's laptop -- the login
stack's holders of a session's console -- to class T, took
`WorkingDirectory=` and `EnvironmentFile=` out, said each rule once and
added `ptrace (readby)`: a few lines fewer per profile, two profiles fewer
on the laptop, which the block's oracle test compiled on every run of the
mechanism stage until the coordinator's ruling took every parser off the
host; a test guest's parser compiles them now (measurement 0526).

For the quoting, one profile of its own, `thing`, whose rules are the paths
`"/srv/100% sure"`, `"/srv/a\*b"`, `"/srv/\{a,b\}"`, `"/srv/\[ab\]\?\^"`,
`"/srv/it's \"q\"\\x"`, `"/srv/#x"` and `/srv/a*b` unquoted, each `r`.

| Example | Profiles | Text (bytes) | Binary policy (bytes) |
| --- | --- | --- | --- |
| office-gateway | 35 | 55,644 | 920,843 |
| studio-router | 49 | 79,502 | 1,319,969 |
| studio-files | 36 | 57,607 | 969,484 |
| laptop-desktop | 22 | 34,184 | 579,654 |

## Hardware

A build machine of the project (Azure, 64 virtual processors of an AMD EPYC
9V45, Debian 13, kernel 6.12.122+deb13-cloud-amd64), its load average 8.6
over the last minute and 14.9 over five as the runs ended, of its 64
processors; the parser Debian 13's `apparmor` 4.1.0-1.

## Command lines

For each example, in a directory of its own (`$d/<example>`), compiled
without loading (`-Q`), without reading or writing a cache (`-K`, `-T`),
the abi read from `/etc/apparmor.d` (`-b`), as an unprivileged user:

```
/usr/sbin/apparmor_parser -Q -K -T -b /etc/apparmor.d -o "$d/<example>.bin" "$d/<example>"/*
/usr/sbin/apparmor_parser -Q -K -T -j 1 -b /etc/apparmor.d -o /dev/null "$d/<example>"/*
/usr/sbin/apparmor_parser -Q -K -T -b /etc/apparmor.d -o /dev/null "$d/<example>"/*
```

the first once, its exit status and the binary's size read; the second
(one job) and the third (the parser's own number of jobs, one per
processor) five times each, each timed by `date +%s%N` before and after.
And, for the quoting, the expressions the parser matches files by:

```
/usr/sbin/apparmor_parser -Q -K -M /etc/apparmor.d/abi/4.0 -D rule-exprs "$d/thing"
```

## Results

| Example | One job, five runs (ms) | All jobs, five runs (ms) |
| --- | --- | --- |
| office-gateway | 48, 49, 48, 49, 48 | 14, 13, 13, 13, 13 |
| studio-router | 75, 73, 75, 71, 74 | 21, 21, 20, 21, 21 |
| studio-files | 49, 47, 47, 47, 49 | 11, 12, 11, 11, 11 |
| laptop-desktop | 30, 31, 31, 31, 31 | 9, 9, 9, 9, 9 |

The first compilation of each exited 0.

| The rule's path | The parser's expression |
| --- | --- |
| `"/srv/100% sure"` | `/srv/100% sure` |
| `"/srv/a\*b"` | `/srv/a\*b` |
| `/srv/a*b`, unquoted | `/srv/a[^/\x00]*b` |
| `"/srv/\{a,b\}"` | `/srv/\{a,b\}` |
| `"/srv/\[ab\]\?\^"` | `/srv/\[ab\]?\^` |
| `"/srv/it's \"q\"\\x"` | `/srv/it's "q"\\x` |
| `"/srv/#x"` | `/srv/#x` |

## Reading

- Every profile the compiler writes is one AppArmor 4.1's parser takes, for
  four images of three kinds: the generator's syntax holds, checked by the
  parser the policy is compiled with rather than by a reading of the
  manual.
- A quoted path is the path alone, each character a pattern takes
  escaped, and a glob unquoted is a pattern -- except the escaped `?`,
  which the parser passes on bare, where an expression reads it as
  "optional": a defect of 4.1.0's, not the manual's reading. A profile
  cannot say a `?`, and the compiler refuses the service whose manifest
  names one, naming it; the block's oracle test held the rest until the
  ruling took the parser off the host, and the compiler's unit tests hold
  it to `apparmor.d(5)` since.
- About 1.5 ms of one processor per profile on this machine, linear in the
  profiles' number. On a router's or a laptop's processor, slower than a
  core of a server, and with the trace's reads added to each profile, a
  compilation at every boot would cost several times as much, before the
  first service could start -- the profiles have to be loaded before any
  unit they confine. Compiled at build, it costs this once per image.
- Not measured: the parser on the images themselves, which carry none (the
  base has no AppArmor user space yet: debianexit's recipes row `apparmor`
  is dropped); the load of the binary policy by the kernel, which takes
  root (a build machine's runs have none); and the profiles with their
  traces, which need the policy loaded in complain mode first.
