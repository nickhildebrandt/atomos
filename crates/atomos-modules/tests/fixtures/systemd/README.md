# systemd's sysusers.d files, as its build installs them

`sysusers.d/` holds the three sysusers.d(5) files systemd v263 installs
into `/usr/lib/sysusers.d/` when built by the line's recipe
(`crates/atomos-base-line/data/recipes/systemd.yaml`): every group's id fixed
by the recipe's `<group>-gid` switches (decision 0026 as amended), the
journal's group and the resolver's account by their ids under Q-125.

Made on a build VM (atomos-build11, 2026-12-24) by the recipe's plan in a
Debian 13 build root and copied from the destination unchanged: the same
files as atomos-engine's `tests/fixtures/systemd/`, which a crate's tests
do not read across (CONTRIBUTING §5d rule 7). The account module's tests
lay them as layer zero, so that the accounts it takes over are the ones
systemd declares. They go when the facility builds the recipe and a test
reads its destination (roadmap M24.4).
