---
type: explanation
area: storage
---

# When everything was off

A power cut that takes a whole site, a month without power, every machine
of a project off at once: atomos is designed to come back from it without
a person deciding what starts first. This page explains the principle it
comes back by, why a person is still needed in a few places, and the two
papers that hold what that person needs when no machine answers: the
emergency sheet and the cold-start card.

The principle and the card are decided, and the card at the end of this
page is the one text its paper is printed from, after the emergency
sheet. Much of what the card describes is not built yet, and the card
marks each such step and point as the manual marks what is not built yet,
with its roadmap row where one carries it.

## Starting needs only what is below

A machine starts from what lies on it and beneath it. Whatever comes from
a higher layer -- another site, the Management Plane, a person -- arrives
later and only adds. So a site comes back in the order of its layers
without anyone ordering it: each router's own base first, then the
agreement of the project's sites, then the plane. Nothing on a lower layer
waits for a higher one. A machine that comes back before its router works
alone and joins when the router appears; a server that comes back before
its peers waits for them and says so. The cold-start card at the end of
this page lists the layers in their order and says what each brings back.

## No machine waits for a person to start

Servers and routers open their own vaults and start everything they can,
as unattended restarts for updates demand; what cannot start yet holds up
nothing else. No machine asks for a PIN as it starts, and no setting turns
one on: a person's own data stays closed until that person signs in. Today
a vault set to `unlock: passphrase` still asks for its passphrase at the
console as it starts (roadmap M20.4, not built yet).

## Reads need nobody, acts need the majority

What was granted before the outage keeps working: every machine judges
from its own last record, which anyone can verify and nobody needs to
confirm. A new act -- a grant, a wipe, a removal -- waits until most of the
project's sites answer each other. A lock does not wait: revoking the key
of a device, a person or an administrator acts at once wherever it
arrives, and is entered once the majority answers. A lock never takes the
last administrator who holds `full`. The majority of the sites is decided
and not built yet.

## When only a person can end a wait

Every wait has a name and says what it waits for, and most end by
themselves once it arrives: a clock not yet proven, a device renewing its
certificate. A person is needed only where a decision ends the wait, or
where the firmware itself refuses atomos; the card's second part lists
each such case and what the person does.

The firmware is the one place atomos cannot reach. Whoever can start
atomos Setup at a machine can wipe it, and atomos cannot prevent that, so
set a firmware password on every machine and keep it with the emergency
sheet: the person who clears a firmware's Secure Boot keys after a long
outage needs it.

## Two papers

When no machine answers, two papers hold what a person needs:

- **The emergency sheet** holds the project's recovery key, its words
  written in by hand, beside what a new administrator needs to find the
  project again. It can enter a new administrator where none can sign any
  more, and whoever holds it holds the project. Its words are made on the
  administrator's computer as the project is made, by `atomos init`, and
  `--blank-sheet-output <file>` writes the sheet before they are shown, a
  file of PDF for any printer: its 27 numbered boxes are empty, and the
  words go in by hand, never through a printer. Each print is recorded in
  the project's file, and `atomos validate`, `build` and `test` say when
  the project's name, domain or root is no longer what the sheet says.
  The sheet `atomos init` writes names no root, as the project's root is
  made after it, by the first build that needs it; a sheet that names the
  root comes with new words, by `atomos key rotate recovery
  --blank-sheet-output <file>`, and one for the same words is roadmap
  M18.66, not built yet.
- **The cold-start card** holds no secret: the order a site comes back
  in, where a person is needed and what is done before it happens. It is
  printed on pages of its own after the sheet.

The emergency sheet is kept in the business, and never with the
computers it could be stolen with: a project of one administrator whose
sheet travels in the laptop bag gives a thief as much of the project as
its administrator has. Keep the card beside the machines, and a copy with
the sheet.

## The cold-start card

{{#card cold-start}}

## Related

- [Planned operations and outages](planned-operations-and-outages.md)
- [Backups](backups.md)
- [Administrators and their rights](administrators-and-rights.md)
- [Trust and keys](trust-and-keys.md)
