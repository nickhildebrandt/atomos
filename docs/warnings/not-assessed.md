# not-assessed

**Part of an image could not be assessed for vulnerabilities.** · Category:
the scan · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged: it is about one bill of materials, not about the
configuration.

## What it says

`atomos scan` read an image's bill of materials and could not hold part of
it to any feed. It names how many components, and why for each kind:

```text
warning[not-assessed]: gw: 212 packages name no source package, which every vulnerability of Debian's is filed against
warning[not-assessed]: gw: 1 component names no version -- of a Debian package's source package, of a crate, or of a recipe of atomos's line -- which no feed can be held to: odd
warning[not-assessed]: gw: 3 components of an ecosystem a scan has no feed for yet (roadmap M4.82): a, b, c
warning[not-assessed]: gw: 1 package atomos built from a release of no upstream a scan knows: atomos-other
warning[not-assessed]: gw: 1 recipe of atomos's line taken above the image's base, whose upstream a scan knows no Debian source package of: kbd
warning[not-assessed]: gw: 1 program atomos laid, whose crates no list names: atomos-keyring
```

The report lists each component under `unassessed`, with its reason.

## Why it warns

A scan that says nothing of a package has not found it safe. Wherever part
of an image could not be assessed -- one rule for every package, Debian's,
atomos's own and another ecosystem's -- or nothing of it could be at all,
the scan **holds no verdict** and exits with 3 rather than 0: a pipeline
that gates on the scan is not let through by what was never looked at
([decision 0075](../decisions/0075-the-vulnerability-scan.md)). A package
atomos built is assessed as the upstream release it was built from
(`atomos-openzfs` as Debian's `zfs-linux`,
[the scan](../build/scan.md#a-package-atomos-built)), and is said here only
where that release is of no upstream a scan knows, or the bill names none.

The crates atomos's own programs are built from, which each program atomos
lays into an image names within it in the bill, as `pkg:cargo` components
([the bill of materials](../build/manifest.md#the-bill-of-materials)), are
held to OSV's records of `crates.io` ([the scan](../build/scan.md#a-crate),
roadmap M4.117): an image of atomos's says this warning only for what else
it holds. A crate of a registry other than `crates.io` is of an ecosystem
no feed covers, and so is a crate built from a repository or an archive of
its own (its `vcs_url` or `download_url`).

## What to do

For packages that name no source: the bill is none this atomos wrote, whose
bill names every package's source -- and, for a package atomos built, the
release it was built from; scan the bill of an image this atomos built. For components of
another ecosystem -- a container's package, a firmware, a crate of another
registry: nothing yet; roadmap M4.82 brings their feeds. For a program atomos
laid whose crates no list names: it was handed to the build with no list
beside it, as a working copy's `cargo build` makes a program; build with a
release's programs, or lay their lists beside them with
`ci/release-flags.sh`'s `release_lay`. For a
package atomos built from a release of no upstream a scan knows: that is a
fault of atomos's, which a test of its own should have caught -- report it;
until it is mended, follow that upstream's advisories.

A recipe of atomos's base line that an image took above its base
([what an image takes of the line](../build/recipes.md#what-an-image-takes-of-the-line))
is no package atomos built, and is said apart: it is held to the Debian
source package of its upstream, which the scan's list of the line's
recipes names (`atomos_scan::upstream::LINE`). One the list does not name
is a fault of atomos's as well -- report it; until it is mended, follow
that upstream's advisories.
