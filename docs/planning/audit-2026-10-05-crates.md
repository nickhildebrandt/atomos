# Audit of 2026-10-05, third pass — the crates the first two did not reach

The configuration's schema and its claims, the modules, the module kit, the
base image's reader, the cache, the template language, the vault, the settings
file, the daemon that answers claims and the test kit. Five reviews, read
against CONTRIBUTING; every item is checked against the code before anything is
changed, and one that turns out to be a decision goes to
[the log](../QUESTIONS.md). This page goes when every line is done.

Items are named by where they were found: **K** the module kit, the base image
reader, the cache and the templates; **S** the schema and its coherence; **M**
the modules; **V** the vault, settings, daemon and test kit; **E** the claims.

## Open — what can make a wrong image, or let something out

| # | What | Where |
| --- | --- | --- |
| M15 | The one-writer check (§11c) records nothing for a step that ran the sandbox — the package's changes and the module's own writes after it alike — so what an installing module writes itself (`/etc/nftables.conf`, the wants links, dnsmasq's and chrony's files) can be written over by another module without a word. Telling the two apart needs the tree to keep a module's writes beside a package's, and a cached layer to remember which were which | `run.rs`, `rootfs.rs`, `layer.rs` |
| S7 | A secret typed where a reference belongs can be printed by a parse error's context lines | `lib.rs` |
| V5 | A command's exit status is ignored by command claims | `testd/answer.rs` |

## Open — claims that cannot fail, or fail on a machine that works

| # | What | Where |
| --- | --- | --- |
| E1 | `hardening:blocked/not_squashfs` asks `modprobe --dry-run` of a module that is always loaded | `expectations/hardening.rs` |
| E2 | `target:first_boot_runs_once` asks `systemctl show` for a condition it does not print | `expectations/delivery.rs` |
| E3 | Port claims carry no protocol and are derived for UDP services | `expectations/firewall.rs`, `mod.rs` |
| E4 | `networks:wlan_secret_not_in_image` reads a file nothing writes, and passes on the error | `expectations/networks.rs` |
| E5 | `packages:none_half_installed` excludes only `unpacked` | `expectations/packages.rs` |
| E6 | Group and host name needles match inside longer words | `expectations/users.rs`, `system.rs` |
| E7 | The no-password claims pass an empty password field | `expectations/users.rs`, `system.rs` |
| E8 | `services:state` fails for a service with a dynamic user, whose state directory is a link | `expectations/services.rs` |
| E9 | `AllowUsers` needles match a prefix of another user's name | `expectations/ssh.rs` |
| E10 | The resolver and NTP reachability claims across a route contradict the baseline's local-address drop | `expectations/firewall.rs` |
| E11 | The PPPoE address claim's needle is never printed | `expectations/networks.rs` |
| E12 | The storage claims pass when their command fails | `expectations/storage.rs` |
| E13 | Two origins name a field and point at another line | `expectations/files.rs`, `firewall.rs` |
| E14 | Users claims are labelled L3 and are reports of databases | `expectations/users.rs` and others |
| V6 | The time zone claim compares offsets: Paris passes for Berlin | `testd/answer.rs` |

## Open — what misleads, and what is untidy

| # | What | Where |
| --- | --- | --- |
| K10–K14 | Docs that describe other code: the digest message, the step's canonical form, `Sources`, the config blob, the cache's oversized entry and its staging leftovers | `oci`, `modulekit`, `cache` |
| K15 | Public items only tests use; a test that cannot fail; a digest checked twice, once badly | `oci`, `template` |
| S8 | Two firewall refusals ignore ports and rate | `coherence/firewall.rs` |
| S10 | A WLAN network without the `wifi` driver | `coherence/network.rs` |
| S11–S15 | Remedies that lead into another refusal, errors at the wrong line, a comment after `variables` refused, a library's remedy shown to the operator, smaller untidiness | `atomos-config` |
| M8–M14 | Stale or wrong comments and pages (ssh conditions, locale, cron, state, os-release), package directories removed, public items, unit fields unescaped | `atomos-modules` |
| V9–V11, V13, V15 | The settings writer's quoting, the test kit's escape sequences, version messages, tests that cannot fail, untidiness | `settings`, `testkit`, `testd`, `vault` |
| E15 | Untidiness in the claims | `atomos-config` |

## Done

| What | Commit |
| --- | --- |
| The base image's tree: a layer's `..` and a hard link's `..` are refused; the tree a layer or the sandbox hands over is held to what a module's writes are — usable names, nothing below a link or a file, a hard link naming a file that is there — before anything is written out on the build machine; a module's hard link likewise. Removing a directory beside a sibling that continues its name (`doc`, `doc-base`) took only the directory. Every gzip member is read; an owner past 32 bits is refused rather than wrapped to root; a layer's markers reach only the layers below it, a file that replaces a directory takes its contents, and a hard link keeps the file it named when a later layer changes that name. A layer that is not gzip, or carries a global PAX header, says so. A manifest asked for by digest is checked against it (K1–K9) | `b73e5a4` |
| Text that reached generated files as written: `+9.9.9.9` and `/+24` passed as addresses (Rust reads `+24` as 24; dnsmasq and nftables refuse the text); a shell with a newline or a colon made a second line in `/etc/passwd`; a key with a newline made an `authorized_keys` line nothing checked. Each is refused at the check step. A `/0` prefix panicked four checks, and the property tests never generated one, nor a provider that got past level one — they do now, and fail on the old code. An upstream resolver that is this machine's own address, or its network's broadcast, is refused like the loopback; `root` is refused as an account to declare; a user named like a group the image has is refused rather than given a second group of that name (S1–S5, S9, M6) | `6578522` |
| dnsmasq: every file in `/etc/dnsmasq.d` is one configuration, and the router, resolver, clock and domain of a served network were untagged, so a second network's were ignored as duplicates and its clients told to route through the first. Ranges and options are tagged with their network and the domain bound to its subnet. Clients asking for this machine's name got `127.0.1.1` from `/etc/hosts`; each network now answers it with the address the machine has there. Tried against the real dnsmasq in a network namespace before and after. A new test asks every file claim of the image the modules build, which found the range claim still looking for the old line (M1, M4) | `555cde2` |
| The ruleset's sets were names joined with `_`, which group and network names may contain: a group `ssh_office` beside the SSH limit on `office`, or a group `x_bound` beside the bound half of `x`, became one set declared twice, and nftables refused the whole ruleset. Every set is named by whose it is and the names involved, joined with dots no configuration name can contain (`group.printers.bound`, `served.dns.private`, `ssh.office`), from one function the claims use too; the nftables oracle loads the colliding case and refuses it on the old names. A time zone that names a region (`Europe`) passed as a zone (M2, M7) | `6b3d428` |
| The module epochs read `use crate::{a, b}` as one empty name, so `networks` did not reach `networkmanager`, `files` reached nothing and `time` did not reach `dnsmasq`: a change there served the old layers. The template crate that renders the ruleset was not in the foundation; a source the script could not read counted as empty, where §13 says the build fails. Each is fixed in both epoch scripts, and a test reads the generated table (M5) | `d9564f7` |
| A service could take the name of a unit the image runs, and its unit in `/etc/systemd/system` replaced the packaged one — `nftables` was a machine whose firewall never loaded. The check step refuses the names of the units atomos's modules enable and the `systemd-` and `atomos-` namespaces, a test holds that list to the units the modules really enable, and the build refuses a name a package installed a unit under (S6, M3) | `4e15a68` |
| The claims daemon answered `no-private-keys` with ok for a root it could not list, and skipped every directory and file it could not read; excused a host key in any `etc/ssh` however deep, so one baked into a root filesystem kept inside the image passed; opened pipes in its walk and waited for ever, and ran commands without a limit, leaving the run without its summary. What it cannot read fails the claim, the exemption is the walked root's own `etc/ssh`, only regular files are read, and a command is stopped after a minute and named (V1, V2, V4) | `399b0b3` |
| The vault: the file it is written through was reused if one was there, keeping that file's mode and following a link in its place, so the secrets could land readable or elsewhere — it is created exclusively now. An entry twice opened with the last one; it is damage. An empty secret, from an empty line or standard input that ended, was stored as one. A header's cost had a floor and no ceiling, and the key is derived before anything can be checked, so a rewritten header held the command for hours. The init remedy for a script asked for one line where two are read. Three statements in the vault's docs described behaviour it does not have (V3, V7, V8, V12, V14) | this commit |
