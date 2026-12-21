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
warning[not-assessed]: gw: 3 components of an ecosystem a scan has no feed for yet (roadmap M4.4): a, b, c
warning[not-assessed]: gw: 1 package atomos built from a release of no upstream a scan knows: atomos-other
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

## What to do

For packages that name no source: the bill is none this atomos wrote, whose
bill names every package's source -- and, for a package atomos built, the
release it was built from; scan the bill of an image this atomos built. For components of
another ecosystem: nothing yet; roadmap M4.4 brings their feeds. For a
package atomos built from a release of no upstream a scan knows: that is a
fault of atomos's, which a test of its own should have caught -- report it;
until it is mended, follow that upstream's advisories.
