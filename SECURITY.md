# Security policy

atomos builds the systems people run their networks, servers and desktops
on, so a weakness in it is a weakness in every machine it built. This page
says how to report one, what happens after you have, which version is
supported, and how the weakness is disclosed.

## Reporting a vulnerability

Report a vulnerability privately, by email to the project's one contact
address:

**[info@ts13.de](mailto:info@ts13.de)**

Report it there and nowhere public. The repository on GitHub carries the
project's Git and nothing else: an issue, a pull request, a discussion or
GitHub's advisory form is not where a report is received, and one made
public there discloses the weakness before it is fixed.

What helps us act on a report:

- **The version:** the commit the weakness is in, or what
  `atomos --version` says, and for an image the version of atomos that
  built it.
- **Where it is:** the command, program, module or part of a configuration
  it is in, and the configuration that shows it, cut to the least that
  does.
- **What it allows:** who can do what they should not be able to, from
  where, and with what access to begin with.
- **How to reproduce it:** the steps, and what you saw happen.
- **Whether it is exploited:** whether you know it to be used against
  machines already.
- **Credit:** the name you want to be credited under, or that you want to
  remain anonymous.

Reports go by ordinary email; we publish no key to encrypt them with. Send
what is needed to understand and reproduce the weakness and no more: no
working exploit beyond what shows it, and no credentials, keys or personal
data of anyone.

## What happens next

1. **Acknowledgement within 7 days.** You receive an answer to your report
   within seven days of its arrival, from the same address.
2. **Assessment.** We reproduce the weakness, determine the versions and
   the machines it affects and how severe it is, rated by the base metrics
   of CVSS 4.0, and tell you what we found. If we judge that it is not a
   vulnerability of atomos, we say why.
3. **A fix and an advisory.** The fix is made in the next version (see
   the supported version below). With it, an advisory is published:
   what the weakness is, the versions it affects, its impact and
   severity, and what to do about it.
4. **Credit.** The advisory credits you by the name you gave, if you wish
   to be credited, and names nobody if you do not.

We keep you informed at every step until the advisory is published.

## Supported version

atomos is a rolling release: the newest version is the one supported
version. There are no fixed releases, no long-term version and no support
period per version. A weakness is mended in the next version, which is
published as every update is, and a machine is mended by updating to it:
its administrators build its image with the newest `atomos` and publish
it to the machine (`atomos publish`), or write it to the installation medium
of a machine that takes no push. An older version receives no fix of its
own. Until 1.0 the newest version is the newest commit of the branch
`develop`, carried to `main`, and an image built from an older commit is
built again from it.

How far behind the newest version a machine is, and since when, is read
from its own version beside the newest one:

- the command line says its version and the commit it was built from,
  `atomos --version`; a version is named for the day of its commit, such
  as `0.1.0-nightly.20261213`;
- an image says the moment it was built, which is its version, as
  `IMAGE_VERSION` in its `/usr/lib/os-release`;
- the newest version is the newest release published, where [the
  releases page](docs/releases.md) says releases are published.

The days between its version and the newest are how far behind the
machine is; it has been behind since the first version after its own was
published.

What this means for a machine that stays behind, and how a release is
made and kept, is in [the releases'
runbook](docs/upkeep/releases.md#a-machine-that-stays-behind).

## Coordinated disclosure

We agree with you on the date the weakness is disclosed, and until that
date neither of us publishes its details. Until then the fix is made and
tested on a branch that the public repository never receives, and nothing
built on it is published. On that date, or earlier if you agree, the fix
lands on `develop`, which makes it public, and the advisory is published
with it; until 1.0 that commit is the newest version (see the supported
version above). The release that carries the fix follows once the
release's tests have passed on it and it is signed.

What atomos keeps of the frameworks for handling vulnerabilities:

- **The Cyber Resilience Act**, Regulation (EU) 2024/2847 of the European
  Parliament and of the Council of 23 October 2024 on horizontal
  cybersecurity requirements for products with digital elements and
  amending Regulations (EU) No 168/2013 and (EU) 2019/1020 and Directive
  (EU) 2020/1828 (Cyber Resilience Act): atomos keeps a single point of
  contact for reporting vulnerabilities (Article 13(17)), the address
  above, and a policy on coordinated vulnerability disclosure (Annex I,
  Part II, point (5)), this page. atomos is free software offered as is,
  without warranty; the duties of a manufacturer are those of whoever
  places a product with atomos on the market. The reporting obligations
  of Article 14 are among them: the notification of an actively exploited
  vulnerability, or of a severe incident, to the CSIRT designated as
  coordinator and to ENISA through the single reporting platform, and the
  notice of Article 14(8) to the users it affects. atomos's own advisory
  tells every user of atomos the risk and its remedy.
- **IEC 62443-4-1:2018**, Security for industrial automation and control
  systems -- Part 4-1: Secure product development lifecycle requirements:
  how a report is handled, from its arrival to its advisory, is written in
  [the releases' runbook](docs/upkeep/releases.md#a-reported-weakness),
  guided by the standard's management of security-related issues and of
  security updates.
