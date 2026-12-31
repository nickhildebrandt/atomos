# Attribution

This crate's code is atomos's own, and so are the kernel's fragments
under `data/configurations/`: atomos's answers to Linux's Kconfig, each
group with its reason (roadmap M24.106), written once by Kconfig's
`make savedefconfig`. Some of its test fixtures are written by others'
programs, and are named here with where they come from (CONTRIBUTING.md
§11: a file under another licence than its crate's names it in the
crate's attribution).

## What the line's kernel took

`tests/fixtures/effective/linux-7.3.10.config` is the `.config` Linux
7.3.10's Kconfig wrote from the recipe's fragments with its switches after
them (`make olddefconfig`), kept as the effective switches' golden;
`tests/fixtures/kernel/defconfig-7.3.10` is what Kconfig's `make savedefconfig`
wrote of it (its `.sha256` beside it names the golden it was made of),
`tests/fixtures/kernel/previous.config` the `.config` the golden replaced,
and `tests/fixtures/kernel/listnewconfig-7.3.10.txt` what
`make listnewconfig` said of that previous resolution: Kconfig's output,
not its code.

## kernel-hardening-checker's report

`tests/fixtures/kernel/hardening.json` is the report of
kernel-hardening-checker 0.6.17.1
(<https://github.com/a13xp0p0v/kernel-hardening-checker>, GPL-3.0-only) on
the golden above, in its JSON form, one check a line: its output, not its
code.
