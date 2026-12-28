# Attribution

The crate's code is atomos's own, under Apache-2.0, written new in a clean
room (decision 0402 §7): Suricata's documentation was its specification and
Suricata 8.0.9's behaviour, observed in a comparison lab outside the
repository, decided where the documentation is silent; nothing of
Suricata's source (GPL-2.0-only) was opened, read or taken over, and no
output of Suricata is in the repository.

## ET Open, the tests' rules

The tests read the ET Open rule set for Suricata 8 as Emerging Threats
publishes it (<https://rules.emergingthreats.net/open/suricata-8.0/>),
vendored whole as `tests/fixtures/et-open/emerging.rules.tar.gz`, version
11363, by the MD5 Emerging Threats publishes beside it and its SHA-256
(`tests/fixtures/et-open/pin.tsv`, written by
`cargo xtask intrusion-rules refresh`). The fuzz target
`read_intrusion_rules` takes some of its rules and the set's
`classification.config` as its seeds (`fuzz/corpus/read_intrusion_rules/`).

The archive's notice, `tests/fixtures/et-open/LICENSE`, says which rules
are under which licence: the rules with sids 2000000 to 2799999 are
Emerging Threats' under the BSD licence, `Copyright (c) 2003-2026,
Emerging Threats`, its text in `tests/fixtures/et-open/BSD-License.txt`;
every enabled rule of the set, the only rules the tests and the seeds
read, is in that range. The archive carries, disabled, rules under other
licences too, which nothing reads; ET Pro's rules are never vendored.
Both notices are kept as published, beside the archive.

The census's goldens (`tests/golden/census/`) are atomos's: counts, sids
and fast patterns the reader derives from the set.
