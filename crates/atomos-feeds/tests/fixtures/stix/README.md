# STIX 2.1 examples of OASIS

The threat reports and one indicator of OASIS's own examples of STIX 2.1,
as published in `oasis-open/cti-stix2-json-schemas`, `examples/`, at commit
`9af1db41b7b86c06324f899649ae83480134f66e` (2026-01-19), unchanged:

- `apt1.json`: Mandiant's APT1 report as a STIX 2.1 bundle, 76 objects, 12
  indicators;
- `poisonivy.json`: FireEye's Poison Ivy report, 155 objects, 25 indicators;
- `indicator-for-c2-ip-address.json`: an indicator of a command-and-control
  address.

They are the oracle of the collection's reader (`src/stix.rs`) and of the
fetcher's tests of a collection (`src/program/collected.rs`): what the standard's
editors wrote, read as atomos reads a TAXII 2.1 collection's pages. Under
the BSD 3-Clause licence in `LICENSE`, OASIS Open's.
