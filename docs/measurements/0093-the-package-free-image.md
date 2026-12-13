# 0093 — The package-free image: `examples/ci` before and after

**Date:** 2026-12-13
**Question:** What does taking the package tooling out of a finished image
([decision 0062](../decisions/0062-the-package-free-image.md), Q-402,
M15.29) save on `examples/ci`, against the 7.2 to 8.1 MB of each compressed
root [measurement 0090](0090-interpreters-and-package-tooling.md) expected,
what goes, and what stays and why?
**Answer:** **The root filesystem is 6,483,968 bytes smaller (187,973,632 to
181,489,664 -- 3.4 %), and the qcow2 disk 6,553,600 bytes.** Eight packages
go, 1,510 paths; unpacked, the tree is 18.3 MB smaller (317.3 to 299.0 MB).
**Perl stays**: sixteen programs of packages that stay start with
`#!/usr/bin/perl` -- `openssl`'s `c_rehash` the first of them -- and Debian
lets a package rely on Essential `perl-base` without declaring it, so each
is a dependency on it, and the owner's rule keeps what is really needed
(decision 0062). The saving is below 0090's estimate, which counted Perl
among what goes. Nothing is said; the record's `tooling` names what went,
and `perl-base` as kept, by `/usr/bin/c_rehash starts #!/usr/bin/perl`.
Three paths are new: the image's list of its packages and the keymap's
drop-in (M15.31).

---

## Input and hardware

- **`examples/ci`**, `runner.atomos.yaml` with `outputs: [qcow2]`, built
  twice by release binaries: before, the branch's base (develop
  bae4f2cc, the system in a verity slot); after, the same with the stage
  *Remove package tooling*. 171 packages, the same by name and version in
  both records.
- AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, NVMe, btrfs, Linux
  6.12.121+deb13-amd64, under `nice -n 19`.

## Sizes

| | Before | After | Saved |
| --- | ---: | ---: | ---: |
| Root filesystem (`runner.root.raw`, squashfs, zstd) | 187,973,632 | 181,489,664 | 6,483,968 (3.4 %) |
| Its verity tree (`runner.root-verity.raw`) | 2,990,080 | 2,891,776 | 98,304 |
| Boot image (the UKI, which no longer carries the system) | 43,355,136 | 43,358,208 | -3,072 |
| Disk (`runner.qcow2`) | 235,274,240 | 228,720,640 | 6,553,600 |
| Paths in the root | 15,817 | 14,310 | 1,507 |
| The tree unpacked (`du -sb`) | 317,299,937 | 298,986,108 | 18,313,829 |

Where the unpacked bytes went, by directory:

| | Before | After |
| --- | ---: | ---: |
| `/usr/bin` | 32,924,461 | 29,358,049 |
| `/usr/share/perl5` (debconf's modules) | 215,379 | 11,921 |
| `/usr/lib/x86_64-linux-gnu/perl-base` | 3,498,108 | 3,498,108 |
| `/var/lib/dpkg` | 8,019,445 | -- |
| `/usr/share/doc` | 13,944,952 | 13,480,127 |

`/usr/share/doc` keeps each removed package's `copyright`; what goes there
is their changelogs.

## What goes

adduser, apt, debconf, debian-archive-keyring, dpkg, libapt-pkg7.0, sqv,
ucf -- the tooling's roots, and `libapt-pkg7.0` as the only `optional`
package nothing else wants. `gpgv` was not in the image to begin with:
`sqv` verifies apt's signatures on trixie.

Not gone, and rightly: `liblz4-1`, `liblzma5` and `libxxhash0`, which only
apt and dpkg **depend** on, are `Suggests` of systemd, which opens them by
`dlopen` for the journal's compression; the stage counts what apt's
`autoremove` counts (`Pre-Depends`, `Depends`, `Recommends`, `Suggests`).

## What stays, and why

`perl-base`, and with it debconf's three Perl modules' packages
(`liblocale-gettext-perl`, `libtext-charwidth-perl`,
`libtext-wrapi18n-perl`), which only go with Perl. These programs of
packages that stay run Perl, none of them declaring it:

| Package | Programs |
| --- | --- |
| openssl | `c_rehash`, `/usr/lib/ssl/misc/CA.pl`, `tsget.pl` |
| linux-base | `linux-check-removal`, `linux-run-hooks`, `linux-update-symlinks`, `linux-version` |
| init-system-helpers | `deb-systemd-helper`, `deb-systemd-invoke`, `update-rc.d` |
| libpam-runtime | `pam-auth-update`, `pam_getenv` |
| console-setup, keyboard-configuration | `ckbcomp`, `kbdnames-maker` |
| groff-base | `grog` |
| passwd | `/usr/share/doc/passwd/examples/passwd.expire.cron` |

The record names the first, in path order of the tree:

```json
"tooling": {
  "removed": ["adduser", "apt", "debconf", "debian-archive-keyring", "dpkg",
              "libapt-pkg7.0", "sqv", "ucf"],
  "kept": [{"package": "perl-base",
            "because": "/usr/bin/c_rehash starts #!/usr/bin/perl"}]
}
```

`openssl` and `init-system-helpers` are in every image, so Perl stays in
every image built today. The release runner's image (`laptop`) keeps more:
`build-essential` brings `dpkg-dev`, which depends on dpkg, so the whole of
the tooling stays there, kept by `dpkg-dev depends on dpkg`, and its
`git` depends on `perl` besides.

## The tree, after

- `/usr/lib/atomos/packages`: the record's 171 packages but the eight that
  went, each `Package:`, `Version:`, `Architecture:`.
- `/etc/systemd/system/console-setup.service.d/20-atomos-cached.conf`: the
  unit runs `/etc/console-setup/cached_setup_font.sh`; the caches under
  `/etc/console-setup` are the build's, at time stamp 0.
- `/usr/share/doc/{apt,dpkg,...}` hold only `copyright`.
- No `/var/lib/dpkg`, `/var/lib/apt`, `/etc/apt`, `/etc/dpkg`,
  `/var/cache/debconf`, `/var/lib/ucf`, deb-systemd-helper's record, and no
  `apt-daily*` or `dpkg-db-backup` timers.

## Commands

```
# The release binaries of each tree, copied aside; the configuration copied
# with outputs: [qcow2].
nice -n 19 bin/atomos build runner.atomos.yaml --output out/runner
# The root unpacked, and compared.
unsquashfs -d root out/runner.root.raw
du -sb root; (cd root && find . | sort) > paths
diff before/paths after/paths
# The programs that run Perl.
find root -type f -perm -u+x -exec grep -l -m1 -a '^#!.*perl' {} +
```
