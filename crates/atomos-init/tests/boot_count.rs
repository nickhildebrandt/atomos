// SPDX-License-Identifier: Apache-2.0

//! A version's boot count as a state machine, by property: every entry's
//! name read as systemd-boot 257 reads it -- held to a transliteration of
//! its C, `boot_entry_parse_tries` and `parse_number16`, as the oracle --
//! every start renamed as it renames, and every state atomos writes and
//! systemd-boot's starts reach ended by `systemd-bless-boot bad` with no
//! try left (roadmap M8.32).

use atomos_init::esp::boot_count::{Count, MOST, TRIES, read};
use proptest::prelude::*;

/// systemd-boot 257's reading of an entry's count, transliterated from its C
/// (`src/boot/boot.c`, `boot_entry_parse_tries`; `src/boot/efi-string.c`,
/// `parse_number16`) character by character: the last `+`, a number with
/// at least one digit that never overflows 64 bits, an optional `-` and a
/// second, each no greater than `INT_MAX`, and then exactly the ending in
/// any case. The stem, tries left and done, or nothing.
fn systemd_boot_reads(file: &str) -> Option<(String, u64, u64)> {
    const SUFFIX: &str = ".conf";
    fn parse_number(chars: &[char], at: &mut usize) -> Option<u64> {
        if !chars.get(*at).is_some_and(char::is_ascii_digit) {
            return None;
        }
        let mut number: u64 = 0;
        while let Some(digit) = chars.get(*at).and_then(|c| c.to_digit(10)) {
            number = number.checked_mul(10)?.checked_add(u64::from(digit))?;
            *at += 1;
        }
        Some(number)
    }
    let chars: Vec<char> = file.chars().collect();
    let plus = chars.iter().rposition(|c| *c == '+')?;
    let mut at = plus + 1;
    let left = parse_number(&chars, &mut at)?;
    if left > u64::from(MOST) {
        return None;
    }
    let mut done = 0;
    if chars.get(at) == Some(&'-') {
        at += 1;
        done = parse_number(&chars, &mut at)?;
        if done > u64::from(MOST) {
            return None;
        }
    }
    let rest: String = chars[at..].iter().collect();
    if !rest.eq_ignore_ascii_case(SUFFIX) {
        return None;
    }
    Some((chars[..plus].iter().collect(), left, done))
}

/// The next name systemd-boot 257 renames a counted file to as it starts
/// one of its entries, as its C writes it: `%ls%u-%u%ls` of the stem and
/// `+`, the tries left less one but no lower than nought, the done count
/// plus one but no greater than `INT_MAX`, and the suffix it looked for,
/// `u".conf"` (`boot_entry_add_type1`), not the file's own ending.
fn systemd_boot_renames(stem: &str, left: u64, done: u64) -> String {
    format!(
        "{stem}+{}-{}.conf",
        left.saturating_sub(1),
        (done + 1).min(u64::from(MOST))
    )
}

/// File names near what a counted entry is called, and every way one can be
/// miswritten: digits, `+`, `-`, the ending in either case, and others.
fn names() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("+".to_owned()),
        Just("-".to_owned()),
        Just(".conf".to_owned()),
        Just(".CONF".to_owned()),
        Just("2147483647".to_owned()),
        Just("2147483648".to_owned()),
        Just("18446744073709551616".to_owned()),
        "[0-9]{1,3}",
        "[a-zA-Z_ .]{1,4}",
    ];
    (
        proptest::collection::vec(piece, 0..8),
        prop_oneof![Just(".conf"), Just(".CONF"), Just(".Conf")],
    )
        .prop_map(|(pieces, ending)| format!("{}{ending}", pieces.concat()))
}

/// Any count a name can carry.
fn counts() -> impl Strategy<Value = Count> {
    (
        prop_oneof![0..8_u32, Just(MOST - 1), Just(MOST), 0..=MOST],
        proptest::option::of(prop_oneof![0..8_u32, Just(MOST), 0..=MOST]),
    )
        .prop_map(|(left, done)| Count::new(left, done).expect("within MOST"))
}

/// Every state atomos writes or systemd-boot's starts reach from one: a
/// new version's three tries, started any number of times, without
/// `systemd-bless-boot bad`, which atomos never runs.
fn reached() -> impl Strategy<Value = Count> {
    (0..12_usize)
        .prop_map(|starts| (0..starts).fold(Count::new_version(), |count, _| count.started()))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BOOT-112. Technique: property, differential.
    /// Oracle: reference (systemd-boot 257's reader, transliterated).
    #[test]
    fn every_name_s_count_is_read_as_systemd_boot_reads_it(name in names()) {
        let named = read(&name).expect("a name that ends in .conf");
        if let Some((stem, left, done)) = systemd_boot_reads(&name) {
            let count = named.count().expect("a count where systemd-boot reads one");
            prop_assert_eq!(named.stem(), stem.as_str());
            prop_assert_eq!(u64::from(count.left()), left);
            prop_assert_eq!(u64::from(count.done()), done);
        } else {
            prop_assert_eq!(named.count(), None);
            prop_assert_eq!(named.stem(), &name[..name.len() - 5]);
        }
        // Written back, it reads as it did: the same stem, count and ending.
        prop_assert_eq!(read(&named.to_string()).expect("a name"), named);
    }

    /// Verifies: REQ-BOOT-113. Technique: property, differential.
    /// Oracle: reference (systemd-boot 257's rename, transliterated).
    #[test]
    fn every_start_renames_a_counted_name_as_systemd_boot_does(name in names()) {
        let named = read(&name).expect("a name that ends in .conf");
        if let Some((stem, left, done)) = systemd_boot_reads(&name) {
            prop_assert_eq!(
                named.started().expect("a counted name").to_string(),
                systemd_boot_renames(&stem, left, done)
            );
        } else {
            prop_assert_eq!(named.started(), None);
        }
    }

    #[test]
    fn every_state_atomos_reaches_counts_down_to_no_try_and_never_below(
        before in reached()
    ) {
        // Each start takes one try where one is left, and counts one done;
        // a version out of tries stays out of them.
        let started = before.started();
        prop_assert_eq!(started.left(), before.left().saturating_sub(1));
        prop_assert_eq!(started.done(), before.done() + 1);
        prop_assert!(started.on_trial());
        prop_assert!(before.left() <= TRIES);
    }

    /// Verifies: REQ-BOOT-113. Technique: property. Oracle: invariant.
    #[test]
    fn a_count_systemd_bless_boot_marks_bad_keeps_no_try_and_its_done_count(
        before in counts()
    ) {
        let failed = before.failed();
        prop_assert!(!failed.has_a_try());
        prop_assert_eq!(failed.done(), before.done());
        prop_assert_eq!(failed.to_string().contains('-'), before.done() > 0);
    }
}
