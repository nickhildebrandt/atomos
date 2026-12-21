// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! System Monitor wrote it (`src/*.cpp`, `data/shortcuts-dialog.ui`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages, the model's and the kit's
//! are looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the model's
//! in its own listing ([`atomos_system_monitor_model::text::messages`]).

use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_system_monitor_model::text::Text;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-system-monitor";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcuts dialog";

/// The program's name.
pub const SYSTEM_MONITOR: Message = Message::new("System Monitor");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("View current processes and monitor system state");
/// The primary menu's item that shows the about dialog (upstream's
/// `data/menus.ui`).
pub const ABOUT: Message = Message::new("_About System Monitor");
/// The option `--version` (new in the port: upstream has none).
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The CPU graph's line of one processor, `%d` its number from one
/// (upstream's `src/interface.cpp`).
pub const CPU_NUMBERED: Message = Message::new("CPU%d");
/// The CPU graph's line of a machine of one processor.
pub const CPU: Message = Message::new("CPU");
/// A rate, `%s` a size (upstream's `src/util.cpp`).
pub const RATE: Message = Message::new("%s/s");
/// The memory's cache, `%s` its size (upstream's `src/load-graph.cpp`).
pub const CACHE: Message = Message::new("Cache %s");
/// A memory or swap without any, as a machine without swap has none
/// (upstream's `src/load-graph.cpp`).
pub const NOT_AVAILABLE: Message = Message::new("not available");
/// The amount used of a memory, `%1$s` the size used, `%2$s` its
/// percentage, `%3$s` the whole (new in the port: upstream's `%s (%.1f%%)
/// of %s` has a placeholder the desktop's filler does not fill, as every
/// number reaches it written in the locale's own digits).
pub const USED_OF: Message = Message::new("%1$s (%2$s%%) of %3$s");

/// The alert's one button.
pub const CLOSE: Message = Message::new("_Close");
/// The confirmation's button that sends nothing (upstream's
/// `src/procdialogs.cpp`).
pub const CANCEL: Message = Message::new("_Cancel");
/// The toast where the system could not be read (new in the port:
/// upstream's libgtop said nothing).
pub const UNREADABLE: Message = Message::new("The system's state could not be read");
/// The toast where more processes run than the list holds (new in the
/// port: upstream listed every one, however many).
pub const OMITTED: Message =
    Message::new("Not every process is listed: more run than the list holds");

/// The graph of the processors, as a screen reader names it (new in the
/// port: upstream's graphs had no accessible name, issue #12).
pub const CPU_HISTORY: Message = Message::new("CPU History");
/// The graph of memory and swap.
pub const MEMORY_HISTORY: Message = Message::new("Memory and Swap History");
/// The graph of the network.
pub const NETWORK_HISTORY: Message = Message::new("Network History");
/// The graph of the disks.
pub const DISK_HISTORY: Message = Message::new("Disk History");

/// The shortcuts dialog's section of the processes.
pub const SECTION_PROCESSES: Message = Message::in_context(SHORTCUTS, "Processes");
/// Its section of the views.
pub const SECTION_VIEWS: Message = Message::in_context(SHORTCUTS, "Views");
/// Its section of the app.
pub const SECTION_APP: Message = Message::in_context(SHORTCUTS, "App");
/// `win.search`.
pub const SHORTCUT_SEARCH: Message = Message::in_context(SHORTCUTS, "Search");
/// `win.refresh`.
pub const SHORTCUT_REFRESH: Message = Message::in_context(SHORTCUTS, "Refresh");
/// `win.send-signal::stop`.
pub const SHORTCUT_STOP: Message = Message::in_context(SHORTCUTS, "Send Stop (Pause) Signal");
/// `win.send-signal::continue`.
pub const SHORTCUT_CONTINUE: Message =
    Message::in_context(SHORTCUTS, "Send Continue (Resume) Signal");
/// `win.send-signal::terminate`.
pub const SHORTCUT_TERMINATE: Message =
    Message::in_context(SHORTCUTS, "Send Terminate (End Process) Signal");
/// `win.send-signal::kill`.
pub const SHORTCUT_KILL: Message = Message::in_context(SHORTCUTS, "Send Kill (Force Stop) Signal");
/// `win.show-page::resources`.
pub const SHORTCUT_RESOURCES: Message = Message::in_context(SHORTCUTS, "Switch to Resources");
/// `win.show-page::processes`.
pub const SHORTCUT_PROCESSES: Message = Message::in_context(SHORTCUTS, "Switch to Processes");
/// `win.show-page::disks`.
pub const SHORTCUT_FILE_SYSTEMS: Message = Message::in_context(SHORTCUTS, "Switch to File Systems");
/// F10, the main menu.
pub const SHORTCUT_MENU: Message = Message::in_context(SHORTCUTS, "Open Menu");
/// `app.shortcuts`.
pub const SHORTCUT_SHORTCUTS: Message = Message::in_context(SHORTCUTS, "Keyboard Shortcuts");
/// `app.help`.
pub const SHORTCUT_HELP: Message = Message::in_context(SHORTCUTS, "Help");
/// `window.close`.
pub const SHORTCUT_CLOSE_WINDOW: Message = Message::in_context(SHORTCUTS, "Close Window");
/// `app.quit`.
pub const SHORTCUT_QUIT: Message = Message::in_context(SHORTCUTS, "Quit");

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        SYSTEM_MONITOR,
        SUMMARY,
        ABOUT,
        OPTION_VERSION,
        CPU_NUMBERED,
        CPU,
        RATE,
        CACHE,
        NOT_AVAILABLE,
        USED_OF,
        CLOSE,
        CANCEL,
        UNREADABLE,
        OMITTED,
        CPU_HISTORY,
        MEMORY_HISTORY,
        NETWORK_HISTORY,
        DISK_HISTORY,
        SECTION_PROCESSES,
        SHORTCUT_SEARCH,
        SHORTCUT_REFRESH,
        SHORTCUT_STOP,
        SHORTCUT_CONTINUE,
        SHORTCUT_TERMINATE,
        SHORTCUT_KILL,
        SECTION_VIEWS,
        SHORTCUT_RESOURCES,
        SHORTCUT_PROCESSES,
        SHORTCUT_FILE_SYSTEMS,
        SECTION_APP,
        SHORTCUT_MENU,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_HELP,
        SHORTCUT_CLOSE_WINDOW,
        SHORTCUT_QUIT,
    ]
}

/// What a cell shows for a value of nought or one not known, upstream's
/// em dash (`src/util.cpp`).
pub const NONE: &str = "\u{2014}";

/// `bytes` as GLib writes a size, in SI units as upstream writes a
/// process's memory; [`NONE`] for nought.
#[must_use]
pub fn size(bytes: u64) -> String {
    if bytes == 0 {
        return NONE.to_owned();
    }
    glib::format_size(bytes).to_string()
}

/// `bytes` a second, as upstream's `format_rate` writes a rate; [`NONE`]
/// for none, or for one not known.
#[must_use]
pub fn rate(bytes: Option<f64>) -> String {
    match bytes {
        Some(bytes) if bytes >= 1.0 => filled(RATE, &[&size(whole(bytes))]),
        _ => NONE.to_owned(),
    }
}

/// `percent` as upstream's `percentage_cell_data_func` writes it, `%.1f
/// %%`, in the locale's radix; [`NONE`] below a tenth.
#[must_use]
pub fn percentage(percent: f64) -> String {
    if percent < 0.1 {
        return NONE.to_owned();
    }
    format!("{} %", atomos_desktop_kit::numbers::one_decimal(percent))
}

/// Why a call failed with the error number `errno`, in the person's
/// language: the C library's `strerror(3)`, which GTK's start has set to
/// the locale, as upstream's helper writes it with `g_strerror`. The
/// standard library writes the C library's text and adds the number in
/// brackets, which is taken off.
#[must_use]
pub fn reason(errno: i32) -> String {
    let written = std::io::Error::from_raw_os_error(errno).to_string();
    written
        .strip_suffix(&format!(" (os error {errno})"))
        .map_or_else(|| written.clone(), str::to_owned)
}

/// `value` rounded to a whole number of bytes, nought for anything below
/// one or not a number.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a rate is rounded to whole bytes; a negative or NaN rate is nought, a huge one saturates"
)]
fn whole(value: f64) -> u64 {
    value.round() as u64
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&Text::of(message))
}

/// `message`, translated and filled with `arguments`.
#[must_use]
pub fn filled(message: Message, arguments: &[&str]) -> String {
    text(&Text::with(message, arguments))
}

/// `text`, translated and filled: its message looked up in the program's
/// domain -- in its context, and in the form its count chooses -- and its
/// placeholders filled by the desktop's one filler.
#[must_use]
pub fn text(text: &Text) -> String {
    let template = match text.count {
        Some(count) => translation::counted(DOMAIN, &text.message, count),
        None => translation::message(DOMAIN, &text.message),
    };
    atomos_gettext::filled(&template, &text.arguments)
}

/// What a translator is told of `message`: what its placeholders stand
/// for, or upstream's own note; the model's notes beside the program's.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        CPU_NUMBERED => Some("Translators: %d is the number of a processor, counted from one."),
        RATE => Some("xgettext: rate, 10MiB/s or 10Mbit/s"),
        CACHE => Some("Translators: %s is the size of the memory's cache."),
        USED_OF => Some(
            "Translators: %1$s is the size of the memory used, %2$s its percentage of the whole, %3$s the whole.",
        ),
        _ => atomos_system_monitor_model::text::note(message),
    }
}

#[cfg(test)]
mod tests {
    use super::{NONE, size};

    #[test]
    fn nought_bytes_show_the_dash() {
        assert_eq!(size(0), NONE);
        assert_eq!(size(1000), "1.0\u{a0}kB");
    }
}
