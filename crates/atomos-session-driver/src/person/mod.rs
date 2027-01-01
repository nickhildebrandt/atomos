// SPDX-License-Identifier: Apache-2.0

//! An app opened as a person opens it ([`open_as_a_person`]): Super
//! pressed, the app's name typed into the overview's search, Return
//! pressed -- the keys a person presses, through the one injector -- and
//! the app's window waited for by what the compositor tells of it.
//!
//! Nothing is typed into a session that would not take it as a person's
//! search: a locked session's keys go to its lock screen, so the driver
//! waits for the session unlocked, and once Super is pressed for the
//! overview open with its search focused; where either is not told within
//! the bound, it refuses and says which ([`Refusal`]), every key let go.
//! What the compositor told while the name was typed is read again before
//! Return: a session locked or a search that lost the keyboard meanwhile
//! is refused too, Return never pressed -- a lock screen would take it as
//! a password tried.
//!
//! From the moment Return is pressed it records three moments
//! ([`Spans`]): the overview closed and the window mapped as the driver
//! read them, and the window's first frame presented as the compositor
//! presented it -- each on the monotonic clock. It says no verdict on
//! them: how fast an app opens is a measure's, not the driver's.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_compositor_interface::observation::{Event, MONOTONIC, Overview, Window};
use atomos_syscall::uinput::{Emitter, KEY_ENTER, KEY_LEFT_META};

use crate::input;
use crate::keyboard::{self, Keyboard, Untypable};
use crate::observer::{self, Moment, Observer};

/// An app to open: the name a person types for it, and the id its window
/// is mapped with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App<'app> {
    /// The name typed into the overview's search: `Calculator`.
    pub name: &'app str,
    /// Its application id: `de.ts13.atomos.Calculator`.
    pub id: &'app str,
}

/// The moments from Return pressed on, each after it. The first three are
/// the moments the driver read what the compositor told, in the order it
/// tells them -- the overview, which gives way to the windows, before the
/// window it uncovers, and the window mapped before its first frame -- so
/// that they hold that order whatever the scheduler does; the last is the
/// compositor's own presentation time, no later than the moment it was
/// told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spans {
    /// To the overview told closed.
    pub overview_closed: Duration,
    /// To the app's window told mapped.
    pub mapped: Duration,
    /// To the window's first frame told presented.
    pub told_presented: Duration,
    /// To the window's first frame presented, by the compositor's
    /// presentation time.
    pub presented: Duration,
}

/// An app opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Its window, as it was mapped.
    pub window: Window,
    /// The moments from Return on.
    pub spans: Spans,
}

atomos_error::error! {
    /// Why the driver typed nothing: the session would not have taken a
    /// person's search.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The session stayed locked: its keys go to the lock screen.
        #[error("the session is locked, so nothing is typed: its keys would go to the lock screen")]
        Locked,
        /// The overview was not told open with its search focused.
        #[error(
            "the overview was not told open with its search focused, so nothing is typed: it was {}", overview_said(*.0)
        )]
        NoSearch(Option<Overview>),
    }
}

/// What the overview was, said.
fn overview_said(overview: Option<Overview>) -> &'static str {
    match overview {
        None => "never told",
        Some(Overview { open: false, .. }) => "closed",
        Some(Overview {
            open: true,
            search_focused: false,
        }) => "open, its search not focused",
        Some(Overview {
            open: true,
            search_focused: true,
        }) => "open, its search focused",
    }
}

atomos_error::error! {
    /// Why an app was not opened.
    #[derive(Debug)]
    pub enum Error {
        /// The driver refused to type.
        #[error("the app was not opened")]
        Refused(#[from] Refusal),
        /// The app's name has a character the keyboard has no key for.
        #[error("the app's name cannot be typed")]
        Untypable(#[from] Untypable),
        /// A key was not sent.
        #[error("a key was not typed")]
        Injector(#[from] input::Error),
        /// The observation failed, or did not tell what was waited for.
        #[error("the compositor's observation did not tell the app opened")]
        Observation(#[from] observer::Error),
        /// The compositor presented on another clock than the monotonic one,
        /// which no span is read against.
        #[error("the compositor presented on clock {0}, not on the monotonic one")]
        Clock(i32),
    }
}

/// `app` opened by its name typed into the overview, as a person does, on
/// `keyboard`, and told by `observer`: the session waited for unlocked,
/// Super pressed where the overview is closed and its search waited for
/// focused, the name typed, Return pressed, and the overview closed, the
/// app's window mapped -- a window of `app`'s that was not mapped before
/// -- and its first frame presented waited for; each wait `within` at
/// most.
///
/// # Errors
///
/// [`Error::Refused`] where the session stayed locked or the overview's
/// search was not focused -- nothing of the name typed --,
/// [`Error::Untypable`] before any key, [`Error::Injector`],
/// [`Error::Observation`] -- [`observer::Error::Untold`] naming what was
/// not told --, and [`Error::Clock`]. Every key is let go on every way
/// out.
pub fn open_as_a_person<E: Emitter>(
    keyboard: &mut Keyboard<E>,
    observer: &mut Observer,
    app: App<'_>,
    within: Duration,
) -> Result<Opened, Error> {
    let opened = typed_and_opened(keyboard, observer, app, within);
    let let_go = keyboard.let_go();
    let opened = opened?;
    let_go?;
    Ok(opened)
}

/// [`open_as_a_person`] but for the keys let go.
fn typed_and_opened<E: Emitter>(
    keyboard: &mut Keyboard<E>,
    observer: &mut Observer,
    app: App<'_>,
    within: Duration,
) -> Result<Opened, Error> {
    let strokes = keyboard::strokes(app.name)?;
    let unlocked = observer.until("the session unlocked", within, |seen| {
        (seen.locked == Some(false)).then_some(())
    });
    if stayed(&unlocked) && observer.seen().locked == Some(true) {
        return Err(Refusal::Locked.into());
    }
    unlocked?;
    let overview = observer.until("the overview's state", within, |seen| seen.overview)?;
    if !overview.open {
        keyboard.tap(KEY_LEFT_META)?;
    }
    let searching = observer.until("the overview's search focused", within, |seen| {
        seen.overview
            .filter(|overview| overview.open && overview.search_focused)
    });
    if stayed(&searching) {
        return Err(Refusal::NoSearch(observer.seen().overview).into());
    }
    searching?;
    for stroke in strokes {
        keyboard.stroke(stroke)?;
    }
    // The session may have locked, or the search lost the keyboard, while
    // the name was typed: Return would submit it to the lock screen as a
    // password. What was told meanwhile is read before it, none waited for.
    observer.caught_up()?;
    if observer.seen().locked == Some(true) {
        return Err(Refusal::Locked.into());
    }
    let overview = observer.seen().overview;
    if overview.is_none_or(|overview| !(overview.open && overview.search_focused)) {
        return Err(Refusal::NoSearch(overview).into());
    }
    let before: Vec<u32> = observer
        .seen()
        .windows_of(app.id)
        .map(|window| window.number)
        .collect();
    keyboard.press(KEY_ENTER)?;
    let pressed = observer::now()?;
    keyboard.release(KEY_ENTER)?;
    opened(observer, app, &before, pressed, within)
}

/// Whether a wait ended as the session stayed: the bound passed, or the
/// compositor ended the observation, before what was waited for was told.
const fn stayed<T>(waited: &Result<T, observer::Error>) -> bool {
    matches!(
        waited,
        Err(observer::Error::Untold { .. } | observer::Error::Ended)
    )
}

/// What the driver waits for after Return.
#[derive(Debug, Default)]
struct Awaited {
    closed: Option<Moment>,
    mapped: Option<(Window, Moment)>,
    /// When each first frame was told, by its window's number.
    presented: BTreeMap<u32, Moment>,
}

impl Awaited {
    /// What of it is not told yet, said.
    fn untold(&self, app: App<'_>) -> String {
        let mut untold = Vec::new();
        if self.closed.is_none() {
            untold.push("the overview closed");
        }
        if self.mapped.is_none() {
            untold.push("its window mapped");
        }
        untold.push("its first frame presented");
        format!("{}: {}", app.id, untold.join(", "))
    }
}

/// The overview closed, `app`'s new window -- none of `before` -- mapped
/// and its first frame presented, from `pressed` on.
fn opened(
    observer: &mut Observer,
    app: App<'_>,
    before: &[u32],
    pressed: Moment,
    within: Duration,
) -> Result<Opened, Error> {
    let deadline = Instant::now() + within;
    let mut awaited = Awaited::default();
    loop {
        if let (Some(closed), Some((window, mapped))) = (awaited.closed, &awaited.mapped)
            && let Some(told_presented) = awaited.presented.get(&window.number)
            && let Some(presentation) = observer.seen().presented.get(&window.number)
        {
            if presentation.clock != MONOTONIC {
                return Err(Error::Clock(presentation.clock));
            }
            let presented = Duration::new(presentation.seconds, presentation.nanoseconds);
            return Ok(Opened {
                window: window.clone(),
                spans: Spans {
                    overview_closed: closed.saturating_sub(pressed),
                    mapped: mapped.saturating_sub(pressed),
                    told_presented: told_presented.saturating_sub(pressed),
                    presented: presented.saturating_sub(pressed),
                },
            });
        }
        // Once the deadline passed, what is told already is read, and the
        // wait ends at the first read that finds nothing waiting.
        let left = deadline.saturating_duration_since(Instant::now());
        let told = observer
            .next(&awaited.untold(app), left)
            .map_err(|error| match error {
                observer::Error::Untold { what, .. } => observer::Error::Untold { what, within },
                error => error,
            })?;
        match told.event {
            Event::Overview(Overview { open: false, .. }) if awaited.closed.is_none() => {
                awaited.closed = Some(told.at);
            }
            // A window whose client names its app only once it is mapped
            // is told placed anew with it.
            Event::Mapped(window) | Event::Placed(window)
                if awaited.mapped.is_none()
                    && window.app.as_deref() == Some(app.id)
                    && !before.contains(&window.number) =>
            {
                awaited.mapped = Some((window, told.at));
            }
            Event::Presented(presentation) => {
                awaited.presented.insert(presentation.number, told.at);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
