// SPDX-License-Identifier: Apache-2.0

//! What a run of the fetcher does: the ECB asked only where the rates held
//! are older than the newest it has published ([`crate::calendar::newest`]),
//! and its document kept only where it reads whole and is of a later day
//! than the one held (decision 0369).
//!
//! The fetcher is started by its timer alone, never by a caller, so that
//! whether and when the ECB is asked follows the calendar and the clock
//! and nothing a person did. A run that finds the newest rates held asks
//! nothing. A run whose fetch fails, or whose answer is no day's rates,
//! keeps the rates held and says why; the timer's next start asks again.
//! A document of the day held or of an earlier one -- the ECB has not
//! published yet, or a cache on the way answered with an older copy -- is
//! not kept: the rates held never go back. Nor is one of a day after the
//! machine's in Frankfurt, which no publisher can have published; and
//! rates held of such a day -- kept while the clock was behind, or held
//! after it was set back -- are not the newest, and the ECB is asked.

use jiff::Timestamp;
use jiff::civil::Date;

use crate::cache::{self, Cache};
use crate::calendar;
use crate::fetch::{self, Fetcher};
use crate::rates::{self, Malformed};

/// What a run did.
#[derive(Debug)]
pub enum Renewed {
    /// The rates held are the newest published: the ECB was not asked.
    Newest(Date),
    /// The ECB's document of a later day was kept.
    Kept {
        /// The day it is of.
        date: Date,
        /// The day of the newest rates published by the machine's clock: a
        /// later one says the ECB has not published it yet.
        newest: Date,
    },
    /// The ECB's document is of the day held or an earlier one: it has not
    /// published a later day yet.
    Unpublished {
        /// The day the ECB's document is of.
        answered: Date,
        /// The day of the newest rates published by the machine's clock.
        newest: Date,
    },
    /// The ECB's document is of a day after the machine's in Frankfurt,
    /// which none can have published: the machine's clock or the document
    /// is wrong.
    Ahead {
        /// The day the ECB's document is of.
        answered: Date,
        /// The day it is in Frankfurt by the machine's clock.
        today: Date,
    },
    /// The ECB could not be asked, or gave no document.
    Unfetched(fetch::Error),
    /// The ECB's document is no day's reference rates.
    Malformed(Malformed),
}

/// One run of the fetcher at `now`: the rates held in `cache` renewed
/// from `fetcher` where they are not the newest. A document held that does
/// not read is said by `say` and set aside, so that none is held: it is
/// said once, as it is found, not again at every run while the ECB cannot
/// be asked, and the next fetch keeps the ECB's in its place.
///
/// # Errors
///
/// [`cache::Error::Unkept`], where the ECB's document could not be kept,
/// and [`cache::Error::Undiscarded`], where one held that does not read
/// could not be set aside.
pub fn renew(
    cache: &Cache,
    fetcher: &Fetcher,
    now: Timestamp,
    say: &mut dyn FnMut(&cache::Error),
) -> Result<Renewed, cache::Error> {
    let newest = calendar::newest(now);
    let today = calendar::today(now);
    let held = match cache.held() {
        Ok(held) => held,
        Err(error) => {
            say(&error);
            cache.discard()?;
            None
        }
    }
    // Rates of a day after today are no rates held.
    .filter(|held| held.date <= today);
    if let Some(held) = &held
        && held.date >= newest
    {
        return Ok(Renewed::Newest(held.date));
    }
    let document = match fetcher.fetch() {
        Ok(document) => document,
        Err(error) => return Ok(Renewed::Unfetched(error)),
    };
    let answered = match rates::read(&document) {
        Ok(answered) => answered.date,
        Err(error) => return Ok(Renewed::Malformed(error)),
    };
    if answered > today {
        return Ok(Renewed::Ahead { answered, today });
    }
    if held.is_some_and(|held| answered <= held.date) {
        return Ok(Renewed::Unpublished { answered, newest });
    }
    cache.keep(&document)?;
    Ok(Renewed::Kept {
        date: answered,
        newest,
    })
}
