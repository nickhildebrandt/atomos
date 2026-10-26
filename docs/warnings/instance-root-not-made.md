# instance-root-not-made

**The project's machines are to trust a root that is not made yet.** ·
Category: security · Acknowledgeable: No: it goes when the root is made.

## What it says

A machine of the project serves a site with a certificate of the internal CA
([`internal-certificate`](internal-certificate.md)), so every machine of the
project is to trust the CA's root -- derived, nobody writes it
([projects](../planning/projects.md#derivation)). The root is read from the
project's keys, `atomos.project.keys/ca-root.crt` beside the project file, or
from the directory `--keys` names, and it is not there. Said for each machine
built, naming the sites the root is for.

## Why it warns

An image built now does not trust the root: a machine of the project that
asks one of its sites -- a page, an API, a clock over NTS -- refuses the
certificate as it would a stranger's. Nothing is wrong with the configuration;
something is missing beside it, and the image is built without it rather
than not at all, so that a project can be built before its CA is made.

## What to do

Make the root, once for the project: `atomos vault ca`
([the CLI](../cli.md)) writes it into the project's vault and its certificate
into `atomos.project.keys/`. Then build again: every machine's image trusts
it.
