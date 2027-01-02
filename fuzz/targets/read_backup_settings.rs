// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-207, REQ-BACKUP-210. Technique: syntax. Oracle:
//! relation.
//!
//! The backup's two settings files (Q-454, decision 0367's one form), as
//! `atomos-backup-endpoint` reads them at every start: the endpoint's,
//! `/etc/atomos/backup/endpoint` -- the machine it answers for, the
//! datasets it sends, the pool a hub holds what it received in, and every
//! key it admits with its address and scope -- and a client's,
//! `/etc/atomos/backup/reached` -- the machine it is and every endpoint it
//! reaches by its address and key. The first byte's parity says which, odd
//! the endpoint's (`Served`) and even a client's (`Reaching`) (section 7:
//! every parser boundary). Read or refused, never a panic; settings read
//! are written again and read back as themselves.
//!
//! Checksums: none.

use atomos_backup_endpoint_interface::settings::{Reaching, Served};

/// One run: the rest of the input read as the settings the first byte
/// says.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    if first % 2 == 1 {
        if let Ok(served) = Served::read(&text) {
            let written = served.text().expect("settings read are written");
            assert_eq!(Served::read(&written), Ok(served));
        }
    } else if let Ok(reaching) = Reaching::read(&text) {
        let written = reaching.text().expect("settings read are written");
        assert_eq!(Reaching::read(&written), Ok(reaching));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
