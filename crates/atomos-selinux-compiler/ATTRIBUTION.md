# Attribution

This crate's code is atomos's own. Three of its test fixtures are taken
from another project, and are named here with where they come from
(CONTRIBUTING.md §11: a file under another licence than its crate's names
it in the crate's attribution).

## Linux's own definitions of SELinux's classes, identifiers and capabilities

`tests/fixtures/linux-7.3.11/classmap.h`,
`tests/fixtures/linux-7.3.11/initial_sid_to_string.h` and
`tests/fixtures/linux-7.3.11/policycap_names.h` are the files of the same
names under `security/selinux/include/` of Linux 7.3.11, taken unchanged,
byte for byte, from the release the line's recipe
(`crates/atomos-base-line/data/recipes/linux.yaml`) pins by its SHA-256,
`linux-7.3.11.tar.xz` of kernel.org, checked against that pin on a build
VM (2027-01-01); they were first taken from 7.3.10 (2026-12-31), whose
files are the same bytes. Each states `SPDX-License-Identifier: GPL-2.0` in its
first line. They are the oracle the base policy's classes and permissions,
initial security identifiers and policy capabilities are held to
(`tests/kernel.rs`): read by the tests alone, compiled into no program of
atomos's.
