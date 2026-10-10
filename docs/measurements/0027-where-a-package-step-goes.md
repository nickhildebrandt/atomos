# 0027 — Where installing packages goes

**Date:** 2026-10-10
**Question:** The owner's (2026-10-10): split the package step's time into
download, unpack and configure; try what dpkg can do by itself; and judge a dpkg
clone, a dpkg patch for parallel unpacking, and fetching the `.deb`s ourselves.
**Answer:** **Unpacking is 18–25 % of a cold run and dpkg has nothing that
speeds it up; fetching ourselves is no faster than apt; the time a build loses
is the step structure** — the gateway's eleven package steps took 38.4 s where
one apt run of the same packages takes 12.8 s. Keeping apt's own parse of the
package lists beside the shared lists took the eleven steps to **30.7 s**, the
cold build from 54.6 s to 42–47 s.

---

## Input

- **The base image**: `debian:trixie-slim`, the layer the acceptance tests keep
  (`sha256:ecb15e…`), unpacked as mapped root in a user namespace and entered
  with `chroot`, `/proc` mounted and `/dev` bound.
- **atomos's apt and dpkg settings**, written as the `apt` module writes them —
  `force-unsafe-io`, the path exclusions, no translations, compressed indexes —
  and the module's options: `--no-install-recommends --no-install-suggests
  --assume-yes --quiet -o Dpkg::Options::=--force-confold`, the module's
  environment (`DEBIAN_FRONTEND=noninteractive`, `INITRD=No`, `LC_ALL=C.UTF-8`).
- **A dpkg that keeps time**: `-o Dir::Bin::dpkg=` a wrapper that runs
  `/usr/bin/dpkg` and records each call's action (`--unpack`, `--configure`) and
  duration.
- **Two sets of packages**: the **gateway**'s — `linux-image-amd64
  systemd-boot-efi intel-microcode amd64-microcode firmware-linux-nonfree
  firmware-misc-nonfree nftables chrony network-manager dnsmasq-base dnsmasq
  openssh-server busybox tcpdump vim locales keyboard-configuration man-db
  btrfs-progs`, 125 `.deb`s, 186 MB — and the **kiosk**'s, the same without the
  network services and with `weston chromium chromium-l10n libpam-systemd`, 351
  `.deb`s, 460 MB.
- **The machine**: AMD Ryzen 7 PRO 8700G, 16 threads, NVMe, Linux 6.12; an
  ordinary connection to `deb.debian.org`.

The scripts are `lab.sh` (a whole set), `step.sh` (one small step's commands)
and `dl.sh` (apt's download alone), [below](#the-scripts). The scratch
directory they name is any directory; the blob is the base image's layer in the
acceptance tests' download cache.

## 1. The split, one apt run per set

`apt-get update`, then `apt-get install --download-only` into an empty archive,
then `apt-get install` from the downloaded files. Two runs each:

| | index | download | `apt-get install` | of which unpack | of which configure | apt around dpkg |
| --- | --- | --- | --- | --- | --- | --- |
| gateway, run 1 | 1.02 s | 6.00 s | 11.76 s | 3.32 s | 5.51 s | 2.93 s |
| gateway, run 2 | 1.00 s | 4.98 s | 11.76 s | 3.30 s | 5.38 s | 3.07 s |
| kiosk, run 1 | 1.10 s | 18.87 s | 22.58 s | 9.64 s | 7.20 s | 5.74 s |
| kiosk, run 2 | 1.08 s | 11.65 s | 22.77 s | 9.76 s | 7.22 s | 5.79 s |

Shares of a cold run: gateway — index 5 %, download 30 %, **unpack 18 %**,
configure 30 %, apt 16 %; kiosk — index 3 %, download 30–49 %, **unpack 25 %**,
configure 19 %, apt 15 %. With the packages already downloaded, which is the
usual case for a machine that builds, unpacking is 26 % (gateway) and 41 %
(kiosk). apt hands dpkg all unpacking in one call and all configuring in one:
for the kiosk 8.76 s and 7.13 s.

## 2. What dpkg can do by itself

- **`DPKG_DEB_THREADS_MAX`** is documented for compressors. Unpacking
  Chromium's package — 90.6 MB, `data.tar.xz` in **14 xz blocks**, so it could be
  decompressed in parallel — took **2.02 s with one thread and 2.02 s with
  all**: dpkg's decompression is single-threaded whatever it is told.
- **The system's decompressor instead of dpkg's own** is not a switch: Debian's
  dpkg is linked with liblzma and calls no `xz`. And it would not help much:
  `xz -T0` on Chromium's payload is 0.29 s against 2.00 s, but over all 351 of
  the kiosk's packages — almost all of them small, single-block — `xz -T0` per
  package takes **6.88 s against dpkg-deb's 6.01 s**.
- **Parallel download** is apt's already, over one connection with pipelining.

So: nothing to build here.

## 3. A clone, a patch, or fetching ourselves

- **Decompression is most of unpacking**: dpkg-deb reads every kiosk package's
  payload in **6.01 s**, of the 9.7 s the unpack takes. Sixteen packages at
  once take **1.03 s**. A dpkg patched to unpack packages in parallel could
  therefore save **about 6 s of a kiosk's ~40 s cold**, **about 2 s of a
  gateway's** — the upper bound, before the file writing it would share.
- **Fetching the `.deb`s ourselves**, back to back with apt on the same link:

  | | kiosk, 351 `.deb`s, 460 MB |
  | --- | --- |
  | apt, one pipelined connection | 11.60 s, 15.82 s, 18.57 s |
  | four persistent connections | 11.78 s |
  | two persistent connections | 12.73 s |
  | eight persistent connections | 23.12 s |
  | a connection per file, four at once | 26.7 s, 32.4 s, 42.9 s |

  apt's one connection is as fast as the best parallel fetch; more connections
  are slower. The link and the mirror set the pace, not apt.

## 4. What the step structure costs

A real build, `examples/office-gateway.atomos.yaml`, packages already downloaded,
its own store, `-v` for each step's time:

| step | before | with apt's list parse kept |
| --- | --- | --- |
| close everything but 6 opening(s) and 1 route(s) | 2.0 s | 1.4 s |
| install a kernel to boot | 7.0 s | 6.5 s |
| make the manual pages readable | 2.7 s | 1.9 s |
| keep the clock, and serve it on 192.168.10.0/24 | 3.4 s | 2.8 s |
| lay the keyboard out as de | 3.7 s | 3.0 s |
| speak de_DE.UTF-8 | 3.8 s | 3.1 s |
| let NetworkManager own the interfaces | 3.8 s | 2.8 s |
| ask 9.9.9.9 and 149.112.112.112 about the rest | 3.0 s | 2.2 s |
| install busybox, tcpdump, vim | 3.1 s | 2.4 s |
| install the ssh server | 3.2 s | 2.5 s |
| mount /var/lib/postgresql, /srv | 2.7 s | 2.0 s |
| **eleven package steps** | **38.4 s** | **30.6 s, 30.8 s** |
| **the whole cold build** | **54.6 s** | **42.4 s, 47.5 s** |

One small step's commands, in a tree that already holds a gateway, three
packages each (`step.sh`):

| | index (`update`) | `install` (dpkg in it) | `autoclean` |
| --- | --- | --- | --- |
| both of apt's binary caches off, as before | 0.40–0.43 s | 1.12–1.25 s (0.04–0.07 s) | 0.41–0.46 s |
| the lists' parse kept beside the lists | 0.42–0.44 s | 0.26–0.28 s | 0.15–0.16 s |
| both kept | no faster | | |

The rest of a small step is the sandbox's boundary — the tree written out and
read back — which grows with the tree from about 0.25 s
([0006](0006-the-package-step.md)) to about 0.85 s at the gateway's last package
step.

## Conclusion

- **dpkg's own options: nothing.** Measured, not assumed.
- **A dpkg clone: no.** It would have to match dpkg's script, trigger and
  database semantics exactly, or the machine stops being one apt can manage —
  Q-031's line — for at most the unpacking's share.
- **A dpkg patch for parallel unpacking: not now.** At most ~6 s of a kiosk's
  cold build and ~2 s of a gateway's, for a fork carried across every dpkg
  release, against the gains below that cost nothing of the kind.
- **Fetching ourselves: no.** apt's pipelined connection is already as fast as
  the link.
- **Built: apt's parse of the lists is kept** with the lists the build shares
  (`Dir::Cache::srcpkgcache`), which never reach the image. −7.7 s per cold
  gateway build, every package step of every build faster.
- **What remains is the step structure**, and three ways to cut it are a
  question for the owner (Q-117): one index check per build, adjacent package
  steps as one apt run, and an overlay at the sandbox's boundary.

## The scripts

Each is run as mapped root: `unshare --map-root-user --map-auto --mount --pid --fork bash <script> <arguments>`.

### `lab.sh`

```bash
#!/bin/bash
# Measures where a package step's time goes: index, download, unpack,
# configure, and apt around them. Runs as mapped root in a user namespace,
# in a chroot of the trixie base image, with atomos's apt and dpkg settings.
# Usage (outside): unshare --map-root-user --map-auto --mount --pid --fork bash lab.sh <set-name> <packages...>
set -u
LAB=$LAB_DIRECTORY
BLOB=/home/nick/tcc/atomos/target/tmp/acceptance-downloads/blobs/90/ecb15ebb389405c9fa3c6d01d1f22d7be80cbb79a2691150993046f3a23dc7
name="$1"; shift
R="$LAB/root-$name"
rm -rf "$R"; mkdir -p "$R"
tail -c +17 "$BLOB" | gzip -dc | tar -x -C "$R" --numeric-owner

cat > "$R/etc/dpkg/dpkg.cfg.d/99-atomos" <<'EOF'
force-unsafe-io
path-exclude /usr/share/locale/*
path-include /usr/share/locale/all_languages
path-exclude /usr/share/lintian/overrides/*
path-exclude /usr/share/linda/*
path-exclude /usr/share/doc/kde/HTML/*/*
path-exclude /usr/share/gnome/help/*/*
path-exclude /usr/share/omf/*/*-*.emf
EOF
cat > "$R/etc/apt/apt.conf.d/99-atomos.conf" <<'EOF'
Acquire::Languages "none";
Acquire::GzipIndexes "true";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Apt::AutoRemove::SuggestsImportant "false";
EOF
rm -f "$R"/etc/apt/sources.list.d/* "$R/etc/apt/sources.list"
cat > "$R/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: trixie-security
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
mkdir -p "$R/usr/local/sbin"
cat > "$R/usr/local/sbin/dpkg-timed" <<'EOF'
#!/bin/sh
s=$(date +%s%N)
/usr/bin/dpkg "$@"; rc=$?
e=$(date +%s%N)
a=other
for x in "$@"; do case "$x" in --unpack|--configure|--install|--triggers-only|--remove|--purge) a=$x;; esac; done
echo "$a $(( (e - s) / 1000000 )) $#" >> /var/log/dpkg-timed
exit $rc
EOF
chmod 755 "$R/usr/local/sbin/dpkg-timed"
cp /etc/resolv.conf "$R/etc/resolv.conf"
mount -t proc proc "$R/proc"
mount --rbind /dev "$R/dev"

ms() { date +%s%N; }
in_root() { /usr/sbin/chroot "$R" env -i PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive DEBCONF_NONINTERACTIVE_SEEN=true INITRD=No LC_ALL=C.UTF-8 LANG=C.UTF-8 "$@"; }
common=(--no-install-recommends --no-install-suggests --assume-yes --quiet --option=Dpkg::Options::=--force-confold)

t0=$(ms); in_root apt-get update --quiet >/dev/null 2>"$LAB/$name.update.err"; t1=$(ms)
in_root apt-get install "${common[@]}" --print-uris "$@" 2>/dev/null | grep "^'" > "$LAB/$name.uris"
t2=$(ms); in_root apt-get install "${common[@]}" --download-only "$@" >/dev/null 2>"$LAB/$name.download.err"; t3=$(ms)
bytes=$(du -sb "$R/var/cache/apt/archives" | cut -f1)
debs=$(ls "$R"/var/cache/apt/archives/*.deb | wc -l)
t4=$(ms); in_root apt-get install "${common[@]}" --option=Dir::Bin::dpkg=/usr/local/sbin/dpkg-timed "$@" >"$LAB/$name.install.out" 2>"$LAB/$name.install.err"; rc=$?; t5=$(ms)
unpack=$(awk '$1=="--unpack"{s+=$2} END{print s+0}' "$R/var/log/dpkg-timed")
configure=$(awk '$1=="--configure"||$1=="--triggers-only"{s+=$2} END{print s+0}' "$R/var/log/dpkg-timed")
other=$(awk '$1!="--unpack"&&$1!="--configure"&&$1!="--triggers-only"{s+=$2} END{print s+0}' "$R/var/log/dpkg-timed")
calls=$(wc -l < "$R/var/log/dpkg-timed")
echo "set=$name rc=$rc debs=$debs bytes=$bytes update_ms=$(( (t1-t0)/1000000 )) download_ms=$(( (t3-t2)/1000000 )) install_ms=$(( (t5-t4)/1000000 )) unpack_ms=$unpack configure_ms=$configure dpkg_other_ms=$other dpkg_calls=$calls"
cp "$R/var/log/dpkg-timed" "$LAB/$name.dpkg-timed"
```

### `step.sh`

```bash
#!/bin/bash
# One small package step's fixed costs, in a tree that already holds a
# gateway's packages: what each of the module's three commands takes.
set -u
LAB=$LAB_DIRECTORY
R="$LAB/root-gateway2"
mount -t proc proc "$R/proc"
mount --rbind /dev "$R/dev"
ms() { date +%s%N; }
in_root() { /usr/sbin/chroot "$R" env -i PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive DEBCONF_NONINTERACTIVE_SEEN=true INITRD=No LC_ALL=C.UTF-8 LANG=C.UTF-8 "$@"; }
common=(--no-install-recommends --no-install-suggests --assume-yes --quiet --option=Dpkg::Options::=--force-confold)
pkg="$1"; shift
extra=("$@")
in_root apt-get install "${common[@]}" --download-only "$pkg" >/dev/null 2>&1
t0=$(ms); in_root apt-get "${extra[@]}" update --quiet --option=APT::Update::Error-Mode=any >/dev/null 2>&1; t1=$(ms)
in_root apt-get "${extra[@]}" install "${common[@]}" --simulate "$pkg" >/dev/null 2>&1; t2=$(ms)
: > "$R/var/log/dpkg-timed"
in_root apt-get "${extra[@]}" install "${common[@]}" --option=Dir::Bin::dpkg=/usr/local/sbin/dpkg-timed "$pkg" > "$LAB/step-$pkg.out" 2>&1; t3=$(ms)
in_root apt-get "${extra[@]}" autoclean --quiet >/dev/null 2>&1; t4=$(ms)
dpkg_ms=$(awk '{s+=$2} END{print s+0}' "$R/var/log/dpkg-timed")
echo "pkg=$pkg update_ms=$(( (t1-t0)/1000000 )) resolve_only_ms=$(( (t2-t1)/1000000 )) install_ms=$(( (t3-t2)/1000000 )) of_which_dpkg_ms=$dpkg_ms autoclean_ms=$(( (t4-t3)/1000000 ))"
grep -E '^Processing triggers' "$LAB/step-$pkg.out" | tr '\n' ';'
echo
```

### `dl.sh`

```bash
#!/bin/bash
LAB=$LAB_DIRECTORY
R="$LAB/root-kiosk2"
mount -t proc proc "$R/proc"; mount --rbind /dev "$R/dev"
rm -f "$R"/var/cache/apt/archives/*.deb
s=$(date +%s%N)
/usr/sbin/chroot "$R" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin apt-get install --reinstall --download-only --no-install-recommends --assume-yes --quiet $(awk '{print $2}' "$LAB/kiosk2.uris" | sed 's/_.*//') >/dev/null 2>&1
e=$(date +%s%N)
echo "apt download $(( (e-s)/1000000 )) ms, $(ls "$R"/var/cache/apt/archives/*.deb | wc -l) debs"
```
