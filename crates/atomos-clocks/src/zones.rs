// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The places' zones, read from the system's tz database off the main
//! thread: each is a file of `/usr/share/zoneinfo`, and no file is read on
//! the main thread (R12.4). The world clocks kept in the settings and the
//! results of a search have their zones read so, the first before the
//! clocks are shown, the second before the results are.

use atomos_clocks_model::TimeZone;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_places::{Place, UnknownZone};

/// A place and its zone, or why the system holds none.
pub type Located = (&'static Place, Result<TimeZone, UnknownZone>);

/// Reads the zones of `places` off the main thread, and hands them to
/// `then` on it, in the order given; the task's handle, which aborts it.
pub fn read(
    places: Vec<&'static Place>,
    then: impl FnOnce(Vec<Located>) + 'static,
) -> glib::JoinHandle<()> {
    glib::spawn_future_local(async move {
        // Nothing is handed where the reader panicked, which the journal was
        // told.
        located(places).await.map_or_default(then);
    })
}

/// The zones of `places`, read off the main thread, in the order given;
/// none where their reader panicked, which the journal is told.
pub async fn located(places: Vec<&'static Place>) -> Option<Vec<Located>> {
    read_back(
        gio::spawn_blocking(move || {
            places
                .into_iter()
                .map(|place| (place, place.time_zone()))
                .collect::<Vec<Located>>()
        })
        .await,
    )
}

/// The zones read; none where their reader panicked, which the journal is
/// told.
fn read_back(read: Result<Vec<Located>, Box<dyn std::any::Any + Send>>) -> Option<Vec<Located>> {
    read.inspect_err(|_| {
        atomos_journal::say(
            Priority::Error,
            &APP_WORK_PANICKED,
            "the zones of the places were not read: their reader panicked",
        );
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use super::{read, read_back};
    use crate::places;

    #[test]
    fn the_zones_are_read_in_the_order_given() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let places: Vec<_> = ["JP/Tokyo", "@UTC"]
                    .into_iter()
                    .filter_map(places::place)
                    .collect();
                let zones = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                let kept = zones.clone();
                let reading = read(places, move |located| {
                    kept.replace(
                        located
                            .into_iter()
                            .map(|(place, zone)| (place.identifier, zone.is_ok()))
                            .collect(),
                    );
                });
                assert!(context.block_on(reading).is_ok());
                assert_eq!(*zones.borrow(), [("JP/Tokyo", true), ("@UTC", true)]);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_reader_that_panicked_hands_nothing_on() {
        assert!(read_back(Err(Box::new("lost"))).is_none());
        assert_eq!(
            read_back(Ok(Vec::new())).map(|located| located.len()),
            Some(0)
        );
    }
}
