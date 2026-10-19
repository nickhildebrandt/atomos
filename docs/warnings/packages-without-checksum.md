# packages-without-checksum

**Installed packages are recorded without a checksum.** · Category: security ·
Acknowledgeable: No: it is about one build, not about the configuration.

## What it says

Packages are installed that the archive's current indexes do not name —
usually the base image's, superseded since — and the record has no checksum
for them.

## Why it warns

The bill of materials says what is in the image by name and checksum
([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md));
for these it has the name alone, and nothing that ties them to a file the
archive signed.

## What to do

Build again once the base image has caught up with the archive, or install the
package's current version in the configuration so that the archive's index
names it.
