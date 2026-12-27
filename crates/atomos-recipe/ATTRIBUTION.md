# Attribution

This crate's code is atomos's own. Three of its files are made by others'
programs or taken from another project, and are named here with where they
come from (CONTRIBUTING.md §11: a file under another licence than its
crate's names it in the crate's attribution).

## Debian's kernel configuration

`data/configurations/debian-6.12.122-1-amd64.config` is the configuration
Debian built its kernel 6.12.122 for amd64 with, as its package
`linux-image-6.12.122+deb13-amd64` 6.12.122-1 installs it at
`/boot/config-6.12.122+deb13-amd64`, taken unchanged, byte for byte, as the
configuration the line's kernel starts from (roadmap M24.13, the recipe
`data/recipes/linux.yaml`, which pins its SHA-256). The package's
`copyright` file names the Linux kernel's files and Debian's packaging
`GPL-2` ("version 2 as published by the Free Software Foundation"); the
file is a record of Kconfig's answers, written by Kconfig. It is carried
in the repository as the line's data and read when the kernel is built
(`atomos_recipe::line::configuration`), held to its pin: it is compiled
into no program of atomos's.

## What the line's kernel took

`tests/fixtures/effective/linux-7.3.10.config` is the `.config` Linux
7.3.10's Kconfig wrote from the configuration above with the recipe's
switches after it (`make olddefconfig`), kept as the effective switches'
golden.

## kernel-hardening-checker's report

`tests/fixtures/kernel/hardening.json` is the report of
kernel-hardening-checker 0.6.17.1
(<https://github.com/a13xp0p0v/kernel-hardening-checker>, GPL-3.0-only) on
the golden above, in its JSON form, one check a line: its output, not its
code.
