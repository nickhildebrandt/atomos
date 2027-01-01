# Attribution

This crate is licensed Apache-2.0, as the workspace is
(`[package.metadata.atomos.origin]` says `own`). This file names what its
tests hold under another licence than the crate's (CONTRIBUTING §11, "a
file inside a crate under another licence than its crate's ... named in
its `ATTRIBUTION.md`"). The crate's programs link none of it: each part
below is a test's alone.

## Firefox's cases of `CanonicalJSON`, MPL-2.0

`tests/remote_settings.rs`, the test
`firefox_s_cases_are_written_as_its_test_asserts`, holds the cases of
Firefox's own test of its canonical JSON form: each case's input and the
output that test asserts, written as Rust values and strings. Their source
is `toolkit/modules/tests/xpcshell/test_CanonicalJSON.js` in
mozilla-central, revision 652e50498933 of 2026-12-27
(<https://hg.mozilla.org/mozilla-central/>), licensed under the Mozilla
Public License, version 2.0, whose text is in `LICENSES/MPL-2.0.txt`. The
cases came here from `atomos-json`'s tests by the coordinator's ruling of
2026-12-31, to the crate whose content signatures are taken over that form
(roadmap M24.98), so that `atomos-json`, offered under MIT as well, holds
none of them. They are held under MPL-2.0, whose notice (its Exhibit A)
is:

    This Source Code Form is subject to the terms of the Mozilla Public
    License, v. 2.0. If a copy of the MPL was not distributed with this
    file, You can obtain one at http://mozilla.org/MPL/2.0/.

## OASIS's examples of STIX 2.1, BSD-3-Clause

`tests/fixtures/stix/` holds three examples of STIX 2.1 as OASIS publishes
them, unchanged; its `README.md` names their source and commit, and its
`LICENSE`, OASIS Open's, carries their licence and notice, which travel
with the data.
