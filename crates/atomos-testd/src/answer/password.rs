// SPDX-License-Identifier: Apache-2.0

//! Whether no password opens an account, read from the accounts' password
//! fields by the daemon itself (decision 0325): no image carries `passwd`,
//! the program that once said so.

use std::path::Path;

use atomos_error::said;

use super::{Answer, value};

/// Where the accounts' password fields are.
pub(super) const SHADOW: &str = "/etc/shadow";

/// Whether no password opens `account`: its entry in the shadow file at
/// `shadow` holds a password field that begins with `!` or `*`, which no
/// hash `crypt(3)` writes. Read here, since no image carries `passwd`, the
/// program that once said so (decision 0325).
pub(super) fn locked(shadow: &Path, account: &str) -> Answer {
    let text = match std::fs::read_to_string(shadow) {
        Ok(text) => text,
        Err(error) => {
            return Answer::failed_by(
                error.kind(),
                format!("{} cannot be read: {}", shadow.display(), said(&error)),
            );
        }
    };
    // An entry of the name alone has no password field, and fails as an
    // empty one does: nothing says it is locked.
    let field = text.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(account)).then(|| fields.next().unwrap_or_default())
    });
    match field {
        None => Answer::Failed(format!("{} has no entry for {account}", shadow.display())),
        // The mark that locks it its raw answer, never the field, whose
        // hash is a secret.
        Some(field) if field.starts_with(['!', '*']) => Answer::Ok(value(format!(
            "{account}'s password field begins with {}",
            field.get(..1).unwrap_or_default()
        ))),
        Some("") => Answer::Failed(format!(
            "{account}'s password field is empty, which lets a login with no password in"
        )),
        Some(_) => Answer::Failed(format!(
            "{account}'s password field holds a hash, which a password opens"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::Answer;

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_account_is_locked_where_no_password_opens_its_entry() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-shadow-")
            .tempdir()
            .expect("a directory of the test's own");
        let shadow = temporary.path().join("shadow");
        std::fs::write(
            &shadow,
            "root:*:20000:0:99999:7:::\nada:!:::::::\nbob:!$y$j9T$salt$hash:::::::\n\
             carl::::::::\ndora:$y$j9T$salt$hash:20000::::::\nada2:x\nerin\n",
        )
        .expect("written");
        let asked = |account: &str| super::locked(&shadow, account);
        let locked = |account: &str, mark: &str| {
            Answer::Ok(super::value(format!(
                "{account}'s password field begins with {mark}"
            )))
        };
        assert_eq!(asked("root"), locked("root", "*"), "Debian's `*`");
        assert_eq!(asked("ada"), locked("ada", "!"), "atomos's `!`");
        assert_eq!(
            asked("bob"),
            locked("bob", "!"),
            "a hash behind `!`, locked, and the hash never said"
        );
        let failed = |account: &str| match asked(account) {
            Answer::Failed(why) => why,
            other => panic!("{account}: {other:?}"),
        };
        assert!(failed("carl").ends_with("is empty, which lets a login with no password in"));
        assert!(failed("erin").ends_with("is empty, which lets a login with no password in"));
        assert!(failed("dora").ends_with("holds a hash, which a password opens"));
        assert!(
            failed("ad").ends_with(" has no entry for ad"),
            "a name is whole"
        );
        let _ = std::fs::remove_file(&shadow);
        assert!(failed("root").contains("cannot be read"));
    }
}
