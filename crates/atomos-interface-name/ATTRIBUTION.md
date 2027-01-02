# Attribution

This crate, the one reader of a network interface's name, is atomos's own:
every file of it was written for atomos in the block interfacenameown of
2026-12-31 (roadmap M3.388; `[package.metadata.atomos.origin]` says
`own`), from the kernel's interface (netdevice(7), `IFNAMSIZ`, and the
names `dev_valid_name` in `net/core/dev.c` refuses), the published manual
pages systemd.link(5), systemd.net(5) and networkctl(1), and the answers
its oracles measured -- the kernel renaming a card, and udev reading a
`.link` file's `Name=`, both asked as black boxes. No source or test of
systemd, and no earlier crate of this name on any branch, was read to
write it, and no code of any other project is in it. It links nothing but
the Rust standard library and `atomos-error`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
`atomos-syscall` and `atomos-syscall-process` link, which the atomos
Shell, conveyed under GPL-2.0-only, links in turn, and the GPL, version 2,
takes in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4;
CONTRIBUTING §11, "A shared part offered under MIT as well"). Before the
offer, every file's origin was read, file by file (D-20261230-0011-3), as
above.

    Copyright (c) The atomos authors
