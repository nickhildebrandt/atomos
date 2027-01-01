// SPDX-License-Identifier: Apache-2.0

//! GNOME Web's history database, `ephy-history.db`, read: its visits with
//! their pages' addresses and titles (the profile's reading is
//! [`super::open`]'s).

use std::collections::BTreeMap;

use super::{Error, LARGEST};
use crate::history::Transition;
use crate::import::{Visit, sqlite};
use crate::moment::Moment;

/// What GNOME Web's history database holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    /// The visits, in the order recorded.
    pub visits: Vec<Visit>,
    /// The visits of pages the database does not hold, not taken.
    pub orphaned: usize,
}

/// The visits GNOME Web's history database `bytes` holds, in the order
/// recorded, and how many named no page the database holds.
///
/// Each visit is given its page's address and title: the visits' addresses
/// and titles together are taken up to [`LARGEST`] bytes, the most a file
/// read holds, and a database whose visits name more is refused, its pages
/// named again and again.
///
/// # Errors
///
/// Where they are no database this reader reads, or lack a table or a
/// column GNOME Web writes, or name more than is taken.
pub fn read(bytes: &[u8]) -> Result<History, Error> {
    taken(bytes, usize::try_from(LARGEST).unwrap_or(usize::MAX))
}

/// The visits of the database `bytes`, their addresses and titles no more
/// than `most` bytes together.
fn taken(bytes: &[u8], most: usize) -> Result<History, Error> {
    let database = sqlite::read(bytes).map_err(Error::History)?;
    let urls = database.table("urls").map_err(Error::History)?;
    let visits = database.table("visits").map_err(Error::History)?;
    let column = |rows: &sqlite::Rows, table: &'static str, column: &'static str| {
        rows.column(column)
            .ok_or(Error::MissingColumn { table, column })
    };
    let (id, url, title) = (
        column(&urls, "urls", "id")?,
        column(&urls, "urls", "url")?,
        column(&urls, "urls", "title")?,
    );
    let pages: BTreeMap<i64, (String, Option<String>)> = urls
        .rows
        .iter()
        .filter_map(|row| {
            let address = row[url].text()?.to_owned();
            let title = row[title]
                .text()
                .filter(|title| !title.is_empty())
                .map(str::to_owned);
            Some((row[id].integer()?, (address, title)))
        })
        .collect();
    let (page, time, kind) = (
        column(&visits, "visits", "url")?,
        column(&visits, "visits", "visit_time")?,
        column(&visits, "visits", "visit_type")?,
    );
    let mut taken = Vec::with_capacity(visits.rows.len());
    let mut orphaned = 0;
    let mut left = most;
    for row in &visits.rows {
        let found = row[page].integer().and_then(|number| pages.get(&number));
        let (Some((address, title)), Some(at)) = (found, row[time].integer()) else {
            orphaned += 1;
            continue;
        };
        left = left
            .checked_sub(address.len() + title.as_ref().map_or(0, String::len))
            .ok_or(Error::TooMuch)?;
        let transition = match row[kind].integer() {
            Some(2) => Transition::Typed,
            Some(8) => Transition::Bookmark,
            _ => Transition::Link,
        };
        taken.push(Visit {
            address: address.clone(),
            title: title.clone(),
            at: Moment::from_microseconds(at),
            transition,
        });
    }
    Ok(History {
        visits: taken,
        orphaned,
    })
}

#[cfg(test)]
mod tests;
