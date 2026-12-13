# packages-without-checksum

**Installed packages are recorded without a checksum.** · Category: security ·
Acknowledgeable: No: it is about one build, not about the configuration.

## What it says

Packages are installed that the archive's current indexes do not name, and the
record has no checksum for them. Every package from the archive, the root's
among them, is installed from the indexes the build verified, so what is left
is a package atomos built itself and installed -- `atomos-openzfs`, whose
pedigree is roadmap M15.25 -- or one the archive no longer has at all.

## Why it warns

The bill of materials says what is in the image by name and checksum
([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md));
for these it has the name alone, and nothing that ties them to a file the
archive signed.

## What to do

Read which packages it names. One the archive has dropped is one Debian no
longer maintains in this release: install its successor in the configuration
if the image needs what it did. One atomos built is said until its own
record is written (M15.25).
