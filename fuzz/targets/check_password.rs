// SPDX-License-Identifier: Apache-2.0

//! A new password judged by the project's policy (decision 0270): any text
//! is normalised and judged against the shipped list, never a panic, under
//! every minimum a project may write; a password taken is in its normal
//! form, within the lengths, holds no control character and is not on the
//! list; and the normal form of a normal form is itself.
//!
//! Checksums: none.

use atomos_password_policy::normalisation::{length, normalised};
use atomos_password_policy::policy::{FLOOR, HIGHEST_MINIMUM, LONGEST};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::policy::{Context, Policy};

/// One run: the first byte chooses the minimum, the rest is the password,
/// its first line the account it is for.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let minimum = FLOOR + u16::from(first) % (HIGHEST_MINIMUM - FLOOR + 1);
    let policy = Policy::of(minimum).expect("a minimum in range");
    let text = String::from_utf8_lossy(rest);
    let (account, password) = text.split_once('\n').unwrap_or(("ada", &text));
    let list = Blocklist::shipped().expect("the shipped list reads");
    let normal = normalised(password);
    let normal = normal.expose_secret();
    assert_eq!(normalised(normal).expose_secret(), normal);
    if let Ok(taken) = policy.judge(password, &Context::of(&[account]), &list) {
        let taken = taken.expose_secret();
        assert_eq!(taken, normal);
        assert!((usize::from(minimum)..=LONGEST).contains(&length(taken)));
        assert!(!taken.chars().any(char::is_control));
        assert!(!list.contains(taken) && !Policy::compromised(password, &list));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_password: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
