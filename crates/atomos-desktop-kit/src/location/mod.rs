// SPDX-License-Identifier: Apache-2.0

//! What an app of locations -- the Archive Manager now, Files later -- shows
//! of where the person is, and of how its content is shown (the desktop's
//! rulebook, R23.4):
//!
//! - [`PathBar`]: the location's crumbs, which become the location as text
//!   (`Ctrl+L`, the app's action calling [`PathBar::edit_location`]) and a
//!   search of the location and below it (`Ctrl+F` or typing, the app's
//!   action calling [`PathBar::search`]), as GNOME Files's header has them;
//!   Escape returns the crumbs;
//! - [`ViewOptions`]: the button beside the content whose menu holds the
//!   app's view options -- sort, hidden files, a flat or folder view -- as
//!   GNOME Files's "View Options" does.
//!
//! Neither sets a key: the app's key table owns them (R7.3), and its
//! actions call the methods.

mod path_bar;
mod view_options;

pub use path_bar::{Mode, PathBar};
pub use view_options::ViewOptions;
