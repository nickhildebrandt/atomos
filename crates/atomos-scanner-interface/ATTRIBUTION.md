# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| simple-scan | git+https://gitlab.gnome.org/GNOME/simple-scan | 8c6534208ed9881b1f42c79a69eac652e9944e1e | 8c6534208ed9881b1f42c79a69eac652e9944e1e | GPL-3.0-or-later |

This crate, the Document Scanner's client of the atomos scan service, is
part of the atomos Desktop's port of **GNOME Document Scanner**
(simple-scan; repository <https://gitlab.gnome.org/GNOME/simple-scan>).
GNOME is named here as the origin only.

Upstream reaches a scanner through SANE, in a thread of its own
(`src/scanner.vala`, Copyright (C) 2009-2015 Canonical Ltd., author
Robert Ancell): the devices listed, their options set, and the scan lines
read. Here the atomos scan service (`de.ts13.atomos.Scanner`, decision
0224) does that work, and this crate is its client. Nothing of upstream's
code is taken here; the crate is the port's own.

## Licence

GNOME Document Scanner is licensed GPL-3.0-or-later (`COPYING`, the
licence headers of its source files). This crate is GPL-3.0-or-later, as
every crate of the atomos Desktop that ports GNOME is (decision 0103): it
reads the scan service's replies into the records of
`atomos-document-scanner-model`, a port of GNOME Document Scanner, and
links it. The text is in `LICENSES/GPL-3.0-or-later.txt`.

## What atomos changed

The crate stands in for upstream's SANE thread:

- `reply`: the calls the app makes and each reply read into the model's
  records, held to the interface's types and bounds; a reply that says
  anything else is malformed, never taken in part.
- `service`: the scanners listed, a scanner's capabilities, a key a person
  confirmed, and a scan, its pages read from the pipes the service hands
  over; and what a failed call says to do, in the model's messages. Every
  call opens a connection of its own, and every wait and every page is
  bounded.

Its tests are the port's own too.

## Not taken

None.

## Files

- own -> `src/lib.rs`
- own -> `src/reply.rs` -- the scan service's calls and replies on the wire (decision 0224)
- own -> `src/service.rs` -- the scan service's client, in place of upstream's SANE thread in `src/scanner.vala`; nothing of it is translated
