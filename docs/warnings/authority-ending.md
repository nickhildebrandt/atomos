# authority-ending

**An organisation's authority the project names ends within two months.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when the project names the
authority that follows it, and no configuration decides the day.

## What it says

The authority -- named, with its SHA-256 fingerprint, the project's domain
it is trusted for, the day it ends and the days left -- is one of the
project's `authorities`
([decision 0391](../decisions/0391-an-organisation-s-authority-held-to-the-project-s-domain-by-a-cross-certified-anchor.md))
and ends within sixty days, as the instance's root is warned of sixty days
before its end. Said by `atomos validate` and `atomos build` of every
machine of the project, on the build host: an authority that has ended is
refused where the project is read.

## Why it warns

atomos never renews an organisation's authority: the organisation does,
and the project names the new one. Until it does, the day the old one ends
every certificate it signed is refused on the project's machines -- in the
browser, by curl and by every program that reads the machine's bundle --
the organisation's own sites among them. The running machine's claim
`trust:authority_lasts` fails on the same day as this warning appears.

## What to do

Name the authority that follows it in the project's `authorities` -- both,
until the old one has ended -- and build the machines again; every
machine then trusts the new one for the same domain.
