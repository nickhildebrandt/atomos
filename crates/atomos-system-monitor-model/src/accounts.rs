// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/procinfo.cpp`; ported to Rust, the names read from
//! `/etc/passwd` by the model in place of `getpwuid(3)`.
//!
//! The user accounts' names, from `/etc/passwd` (passwd(5)), which a
//! search of the processes matches for a process's user ID, as upstream's
//! `getpwuid(3)` lookup names it.
//!
//! An account that is not in the file -- a service's `DynamicUser=`, which
//! systemd's own name service gives -- is shown by its number
//! ([`Accounts::name_of`]); reaching systemd's user database over Varlink
//! comes with the reading service (`docs/desktop/ports/system-monitor.md`).

use std::collections::BTreeMap;

use atomos_accounts::passwd;

/// The names of the accounts the file lists, by user ID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts {
    names: BTreeMap<u32, String>,
}

impl Accounts {
    /// The account named for `uid`, where the file lists one.
    #[must_use]
    pub fn name(&self, uid: u32) -> Option<&str> {
        self.names.get(&uid).map(String::as_str)
    }

    /// The name of `uid`'s user: its account's, or the number where it has
    /// none.
    #[must_use]
    pub fn name_of(&self, uid: u32) -> String {
        self.name(uid)
            .map_or_else(|| uid.to_string(), str::to_owned)
    }
}

/// Reads the file: an entry of passwd(5) a line, read by the one reader
/// of it (`atomos_accounts::passwd`), the name in its first field and the
/// user ID in its third, bytes that are no UTF-8 shown as the replacement
/// character. Where two lines give one ID a name, the first is taken, as
/// `getpwuid(3)` takes it. A line that names no account -- the C library's
/// `compat` entries (`+`, `+@group::::::`), a line half written while an
/// editor saves the file, an ID that is no number -- is passed over: the
/// file only names users, and the others are still named.
#[must_use]
pub fn read(written: &[u8]) -> Accounts {
    let text = String::from_utf8_lossy(written);
    let mut names = BTreeMap::new();
    for entry in passwd::entries(&text) {
        names
            .entry(entry.uid)
            .or_insert_with(|| entry.name.to_owned());
    }
    Accounts { names }
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn names_are_read_by_user_id_the_first_kept() {
        let accounts = read(
            b"root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000:Ada,,,:/home/ada:/bin/bash\n\ntoor:x:0:0::/:/bin/sh\n",
        );
        assert_eq!(accounts.name(0), Some("root"));
        assert_eq!(accounts.name(1000), Some("ada"));
        assert_eq!(accounts.name(61234), None);
        assert_eq!(accounts.name_of(1000), "ada");
        assert_eq!(accounts.name_of(61234), "61234");
    }

    #[test]
    fn a_line_that_is_no_account_is_passed_over() {
        let accounts = read(
            b"+\n+@admins::::::\nroot:x:0\nbob:x:zero:0:Bob:/home/bob:/bin/sh\nada:x:1000:1000::/home/ada:/bin/sh\n",
        );
        assert_eq!(accounts.name(1000), Some("ada"));
        assert_eq!(accounts.name(0), None);
        assert_eq!(accounts, read(b"ada:x:1000:1000::/home/ada:/bin/sh\n"));
    }
}
