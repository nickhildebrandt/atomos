# The libraries a recipe replaces

Each directory is one release of another project's C library that a recipe
of the line builds a replacement for, kept as the interface gate
(`tests/interfaces.rs`) reads it: a header skeleton of the library, built
from its signed release on a build VM with the line's profile.

| Directory | Release | Its signature | Built with |
| --- | --- | --- | --- |
| `zlib-1.4/` | zlib 1.4 (2026-11-05), `zlib-1.4.tar.gz`, SHA-256 `02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584` | `zlib-1.4.tar.gz.asc`, good by Mark Adler's key `5ED4 6A67 21D3 6558 7791 E2AA 783F CD8E 58BC AFBA` | `./configure --prefix=/usr --libdir=/usr/lib --shared`, `make`, `make test` (passed), with the profile's `CFLAGS` and `LDFLAGS` (docs/build/recipes.md) |
| `bzip2-1.0.8/` | bzip2 1.0.8 (2019-07-13), `bzip2-1.0.8.tar.gz`, SHA-256 `ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269` | `bzip2-1.0.8.tar.gz.sig`, good by Mark Wielaard's key `EC3C FE88 F6CA 0788 774F 5C1D 1AA4 4BE6 49DE 760A` | `make -f Makefile-libbz2_so`, its own shared library's makefile, with the profile's compile flags added to its `CFLAGS` (the makefile takes no `LDFLAGS`) |

**A header skeleton** keeps the ELF header, the program headers, and the
bytes of the sections the loader reads for a library's names, symbols,
versions and protections -- `.interp`, `.note.*`, `.gnu.hash`, `.dynsym`,
`.dynstr`, `.gnu.version`, `.gnu.version_d`, `.gnu.version_r` and
`.dynamic` -- at their offsets and in the file's whole length; every other
byte is zero and the section headers are gone. So the one ELF reader,
which reads as the loader does through the dynamic section, says of the
skeleton what it says of the library, and the code is not carried.
`readelf -D -s` lists the same exported symbols, each with its version,
for each skeleton as `readelf --dyn-syms` for its library (2026-12-24,
atomos-build10), and so for `../outputs/libz.so.1` and
`../outputs/libbz2.so.1.0`, zlib-rs 0.6.10's and libbz2-rs 0.2.8's
libraries made the same way from the builds their recipes' plans print.
The gate names those versions; a recipe's bump fails it until its fixture
is made again, this way.
