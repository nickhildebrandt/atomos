# packages-without-checksum

**Installed packages are recorded without a checksum.** · Category: security ·
Acknowledgeable: No: it is about one build, not about the configuration.

## What it says

Packages are installed that the archive's current indexes do not name, and the
record has no checksum for them. The base image's packages are upgraded to the
archive's versions before anything is installed ([Q-284](../QUESTIONS.md)), so
what is left is a package the archive no longer has at all -- taken out of the
release, or renamed -- or a build whose upgrade could not bring one up.

## Why it warns

The bill of materials says what is in the image by name and checksum
([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md));
for these it has the name alone, and nothing that ties them to a file the
archive signed.

## What to do

Read which packages it names. One the archive has dropped is one Debian no
longer maintains in this release: install its successor in the configuration
if the image needs what it did, or build again once the base image no longer
carries it.
