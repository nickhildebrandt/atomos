# systemd's sysusers.d files, as its build installs them

`sysusers.d/` holds the three sysusers.d(5) files systemd v263 installs
into `/usr/lib/sysusers.d/` when built by the line's recipe
(`crates/atomos-base-line/data/recipes/systemd.yaml`): every group's id fixed
by the recipe's `<group>-gid` switches (decision 0026 as amended), the
journal's group and the resolver's account by their ids under Q-125.

Made on a build VM (atomos-build11, 2026-12-24) by the recipe's plan --
`meson setup` with its switches, `meson compile`, `meson install
--destdir` -- in a Debian 13 build root; copied from the destination
unchanged. The tests of `atomos_engine::base` lay them as the systemd
recipe's build would, so that the base's accounts are what systemd
declares.
