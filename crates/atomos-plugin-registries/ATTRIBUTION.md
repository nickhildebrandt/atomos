# Attribution

This crate is atomos's own (Apache-2.0). Its readers follow the readers
of the programs whose files they read, each named in its module's
documentation with the version and the lines it is held to; none of their
code is taken. Its tests read files of others', each from the upstream's
release current on 2026-12-25, byte for byte (held to the base's recipes'
pins when those recipes are added, roadmap M15.63):

- `tests/fixtures/gconv/gconv-modules` and `gconv-modules-extra.conf`,
  glibc 2.44's `iconvdata/` (SHA-256
  `c5b3ea3d8138394c288f05074ebb4b09ca14c34583ac40349599c3bfa6f9afab` and
  `22562b116ef77872fed7b72f10d35de855b53d0b315180e20162e81cd05f1f4c`);
  under the GNU Lesser General Public License 2.1 or later, as their
  headers say (`LICENSES/LGPL-2.1-or-later.txt`).
- `tests/fixtures/nss/nsswitch.conf`, glibc 2.44's example switch,
  `nss/nsswitch.conf` (SHA-256
  `d3982e2f4a4c42989df7d5a644bec7f55b12414333c01a7205f95e968aa22241`);
  under the GNU Lesser General Public License 2.1 or later, glibc's
  (`LICENSES/LGPL-2.1-or-later.txt`).
- `tests/fixtures/p11/p11-kit-trust.module`, p11-kit 0.26.6's
  `trust/p11-kit-trust.module` (SHA-256
  `c9bcaa8b0366e2bef1e89fb6af4f084932d53c76da846100824015f89ff75b31`);
  under the BSD 3-Clause License, whose text, p11-kit's `COPYING`, lies
  beside it (`LICENSE`).
- `tests/fixtures/pipewire/pipewire.conf.in` and `client.conf.in`,
  PipeWire 1.6.12's `src/daemon/` (SHA-256
  `ad8d088fc02f4e8669e1731861c5839acf498eb5621913d4fdfeefd5dd40586e` and
  `26c9b15080cfcaa24b807f89cec74865baa3bff00e0663dd0283d65e07bf27aa`),
  the templates meson configures, as the test configures them; under the
  MIT License, whose text, PipeWire's `COPYING`, lies beside them
  (`LICENSE`).
- `tests/fixtures/wireplumber/wireplumber.conf`, WirePlumber 0.5.21's
  `src/config/wireplumber.conf` (SHA-256
  `f85fb1f47a837342d87e253d19afee05a03c1bc66ace251fbbfe467c78687291`);
  under the MIT License, whose text, WirePlumber's `LICENSE`, lies beside
  it (`LICENSE`).

The fuzz targets' seeds of these formats (`fuzz/corpus/read_*`) are cut
from the same files.
