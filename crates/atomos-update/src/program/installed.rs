// SPDX-License-Identifier: Apache-2.0

//! The table of standing the image carries, installed as the machine's at
//! every start and said onto the journal ([`standing`]): the updater's
//! `standing` command (decision 0379 items 8 and 9).

use atomos_journal::message::update;
use atomos_journal::{Journal, Priority};

use super::Context;
use crate::machine::Machine;
use crate::standing::Keeping;

/// `standing`: the table of standing the image carries installed as the
/// machine's ([`crate::standing::carried`]), kept as `keeping` says -- in
/// its own place on the machine's pool, or on the ESP of a machine without
/// one, whose later table only restricts the image's --, said with what it holds; where it is not, the
/// last good table kept and why said with its age -- never a failure of
/// the unit, as a table of standing that is not installed is said, never
/// enforced (decision 0379 item 8). A table the ESP cannot keep is said
/// too: a later start holds the image's table to the one it still holds;
/// and a later table on the ESP that restricts the image's is said with
/// its moment, as one planted there withholds rows until it is taken away
/// -- each onto `journal`.
pub(super) fn standing(
    machine: &Machine,
    context: &Context,
    keeping: Keeping,
    journal: &mut dyn Journal,
) -> u8 {
    let now = (context.clocks)(false)
        .ok()
        .and_then(|clocks| u64::try_from(clocks.wall).ok());
    let started = crate::standing::carried(machine, keeping, now);
    match started.answered {
        None => {}
        Some(atomos_register::answer::Answered::Installed(table)) => journal.say(
            Priority::Info,
            &update::STANDING_INSTALLED,
            format_args!(
                "the table of standing holds {} keys admitted and unlocked and {} keys locked, \
                 as of {} ms since the epoch, the time the register's last entry was logged",
                table.rows().len(),
                table.locked().len(),
                table.moment().0
            ),
        ),
        Some(atomos_register::answer::Answered::Kept { reason, kept }) => {
            say_kept(&reason, kept.as_ref(), journal);
        }
    }
    if let Some(how) = started.restricted {
        journal.say(
            Priority::Warning,
            &update::STANDING_RESTRICTED,
            format_args!("{}", restriction_said(&how)),
        );
    }
    if let Some(unkept) = started.unkept {
        journal.say(
            Priority::Warning,
            &update::STANDING_UNKEPT,
            format_args!(
                "the table of standing that answers is not kept on the ESP, as {unkept}: a \
                 start after this one answers with the one the ESP holds"
            ),
        );
    }
    0
}

/// What a start says of the later table the ESP keeps that restricted the
/// image's, as `how` gives it: both moments, the rows withheld, the locks
/// left out where the two lock more keys than a table holds, and that a
/// table planted there withholds rows until it is taken away by hand.
pub(super) fn restriction_said(how: &crate::standing::Restriction) -> String {
    let unheld = if how.unheld == 0 {
        String::new()
    } else {
        format!(
            ", {} of its locks left out, as the two together lock more keys than a table holds",
            how.unheld
        )
    };
    format!(
        "the table of standing the ESP keeps, of {} ms since the epoch, is later than the \
         image's, of {} ms, and restricts it: {} of the image's rows withheld, as the ESP's \
         table holds them not, and its locks held{unheld}; a table planted on the ESP withholds \
         rows until it is taken away by hand ({})",
        how.kept.0,
        how.image.0,
        how.withheld,
        crate::esp::STANDING
    )
}

/// That no table of standing was installed, for `reason`: the last good
/// table, `kept`, answers, said with its age where a clock read -- or none
/// does.
fn say_kept(reason: &str, kept: Option<&atomos_register::answer::Kept>, journal: &mut dyn Journal) {
    let answers = kept.map_or_else(
        || "no table answers".to_owned(),
        |kept| match kept.age {
            Some(age) => format!("the last good table answers, {} s old", age / 1_000),
            None => format!(
                "the last good table answers, of {} ms since the epoch: its age is not known, \
                 as no clock read",
                kept.table.moment().0
            ),
        },
    );
    journal.say(
        Priority::Warning,
        &update::STANDING_KEPT,
        format_args!("no table of standing was installed, as {reason}: {answers}"),
    );
}
