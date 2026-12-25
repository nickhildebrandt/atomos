# software-against-principles

**The image holds software that runs against atomos's principles.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the machine's file](README.md#acknowledging-a-finding),
naming the package as its subject.

## What it says

The finished image holds a package of atomos's hand list "against atomos's
principles", versioned with atomos and reviewed with every release
([decision 0162](../decisions/0162-one-software-advisory-step.md), [the
step](../build/scan.md#the-hand-lists)). It names the package, the version
the image holds, why atomos advises against it and the decision that says
so:

```text
warning[software-against-principles]: gw: python3 3.13.5-1 is against atomos's principles: no compilers or languages are in an image: foreign programs, and the languages they are written in, run in the dev environments (decision 0300, point 12)
```

A row names its package exactly: a library of a language
(`libpython3.13`) is none of them, nor a package of another name.

## Why it is held

No compilers or languages are in an image: foreign programs, and the
languages they are written in, run in the dev environments, where a person
uses apt and no automation of atomos's runs ([decision
0300](../decisions/0300-the-exit-from-debian.md), point 12). An image that
carries one carries what any script of anybody's runs on. Its severity
is its entry's impact, medium, raised by the machine's exposure and held
against its project's scale, as every held finding's.

Point 12 admits no exception, which makes this an error; it is a warning
until roadmap M24.19 has landed, for atomos's own prober, which carries
Python for ssh-audit as the makeshift record `PYTHON` says until then
([decision 0162](../decisions/0162-one-software-advisory-step.md), as
amended 2026-12-25). Once M24.19 has landed, it is an error: no
acknowledgement answers it.

## What to do

Take the package out of `packages:`, and run the program in a dev
environment. Or acknowledge it in the machine's file, with why the image
needs it; the acknowledgement answers that package whatever version the
image holds:

```yaml
acknowledge:
  - warning: software-against-principles
    subject: python3
    digest: <the digest its refusal says>
    because: the vendor's agent of the storage array is written in Python
```
