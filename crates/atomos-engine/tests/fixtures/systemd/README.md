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

# systemd's table of a root's links, as its release holds it

`base-filesystem-table.txt` holds the table `base_filesystem_create` lays
a root's links from (`src/shared/base-filesystem.c`, the rows from its
opening to its closing brace, byte for byte), below a first line that
names the release it was read from and the SHA-256 the systemd recipe pins
it by. The measurement `systemd_s_table_of_a_root_s_links_is_the_recipe_s_source_s`
of `atomos_engine::base` writes it, run with `ATOMOS_LINE_FILES` naming a
directory that holds the recipe's release and `ATOMOS_BLESS=1`; it was
written so on a build VM (atomos-build3, 2027-01-01) from v263's archive,
whose SHA-256 the recipe pins. The test of the laid base's links holds the
first line to the recipe's source, so that a new release of systemd's is
read again, and each link of the root to the row of the table that names
it (study systemdfirst, row 16).
