// SPDX-License-Identifier: Apache-2.0

//! What holds of every app profile and every reason (§7, every parser
//! boundary): what the build writes reads back to what it was written
//! from, the spellings YAML has for one profile read alike, and a reason
//! written into a profile reads back as itself.

use atomos_app_id::AppId;
use atomos_app_profile::{AppProfile, HEADER, Reason, read};
use proptest::prelude::*;
use proptest::sample::select;

/// Any app's ID: two to five elements of the characters an ID holds, none
/// beginning with a digit -- a `-` and a `_` first among them.
fn any_app() -> impl Strategy<Value = AppId> {
    prop::collection::vec("[A-Za-z_-][A-Za-z0-9_-]{0,12}", 2..=5)
        .prop_filter_map("an app's ID", |elements| elements.join(".").parse().ok())
}

/// How a document may write an app's ID: plain, or in single or double
/// quotes -- an ID holds neither quote nor backslash.
fn spelt(app: &AppId, quoting: u8) -> String {
    match quoting {
        0 => app.to_string(),
        1 => format!("'{app}'"),
        _ => format!("\"{app}\""),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PERM-273. Technique: property. Oracle: invariant.
    ///
    /// The profile the build writes for any app begins with the format's
    /// name and reads back, for that app, as the profile it was written
    /// from.
    #[test]
    fn every_profile_the_build_writes_reads_back_as_itself(app in any_app()) {
        let profile = AppProfile::new(app.clone());
        let written = profile.text();
        prop_assert_eq!(written.split('\n').next(), Some(HEADER));
        prop_assert_eq!(read(&written, &app), Ok(profile));
    }

    /// Verifies: REQ-PERM-273. Technique: metamorphic. Oracle: relation.
    ///
    /// The keys in any order, the ID plain or quoted either way, each empty
    /// section written as `{}`, nothing, `null` or `~`, and a comment
    /// between any two lines: the same profile as the build's form.
    #[test]
    fn every_spelling_of_one_profile_reads_alike(
        app in any_app(),
        order in Just([0_usize, 1, 2, 3]).prop_shuffle(),
        quoting in 0_u8..3,
        empty in prop::collection::vec(select(vec!["{}", "", "null", "~"]), 3),
        commented in prop::collection::vec(any::<bool>(), 4),
    ) {
        let lines = [
            format!("app: {}", spelt(&app, quoting)),
            format!("bus: {}", empty[0]),
            format!("confinement: {}", empty[1]),
            format!("network: {}", empty[2]),
        ];
        let mut text = format!("{HEADER}\n");
        for (index, line) in order.iter().enumerate() {
            if commented[index] {
                text.push_str("# a comment\n");
            }
            text.push_str(lines[*line].trim_end());
            text.push('\n');
        }
        prop_assert_eq!(read(&text, &app), Ok(AppProfile::new(app.clone())), "{}", text);
    }

    /// Verifies: REQ-PERM-272. Technique: property. Oracle: invariant.
    ///
    /// Any reason, written as a profile writes it, reads back by atomos's
    /// one YAML reader as the same reason, whatever it says: drawn from
    /// every character, the controls, the byte order mark and the
    /// noncharacters among them, so that what the reader holds only
    /// escaped is met.
    #[test]
    fn every_reason_written_reads_back_as_itself(
        reason in prop::collection::vec(any::<char>(), 0..40)
            .prop_filter_map("a reason", |characters| {
                characters.into_iter().collect::<String>().parse::<Reason>().ok()
            })
    ) {
        prop_assert_eq!(atomos_yaml::read::<Reason>(&reason.written()), Ok(reason));
    }
}
