// SPDX-License-Identifier: Apache-2.0

//! The image's account databases as the audit reads them: whole, or
//! refused (decision 0290).

use atomos_engine::audit;
use atomos_modulekit::rootfs::Entry;

use super::accounted;

/// Verifies: M15.6, decision 0290. Technique: error guessing -- a line of
/// `/etc/passwd` with a field too few. Oracle: passwd(5), the C library's
/// reader, which reads past such a line.
///
/// A line that is no entry is refused with the databases whole, naming the
/// file and the line, rather than judged without it.
#[test]
fn a_line_that_is_no_entry_refuses_the_databases() {
    let unread = accounted("etc/passwd", Entry::file("root:x:0:0:root:/root\n", 0o644));
    let Err(audit::Carries::Accounts { why }) = audit::fit_to_ship(&unread) else {
        panic!("a line that is no entry is refused");
    };
    assert_eq!(
        *why,
        atomos_accounts::tables::Unread::Entry {
            file: atomos_accounts::tables::PASSWD,
            source: atomos_accounts::Malformed {
                line: 1,
                source: atomos_accounts::Error::Passwd(atomos_accounts::passwd::Error::Fields(6)),
            },
        }
    );
}
