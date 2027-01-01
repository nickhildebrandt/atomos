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

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_quantity_notation::{
    BitRate, ByteRate, Memory, NOT_KNOWN, Notation, Precision, Share, Stored,
};
use atomos_system_monitor_model::resources::Usage;
use atomos_system_monitor_model::signal::{self, Action};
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
pub const ABOUT: Label = Label::new("_About System Monitor");
/// The option `--show-processes-tab` (upstream's `src/application.cpp`).
pub const OPTION_PROCESSES: Message = Message::new("Show the Processes tab");
/// The option `--show-resources-tab`.
pub const OPTION_RESOURCES: Message = Message::new("Show the Resources tab");
/// The option `--show-file-systems-tab`.
pub const OPTION_FILE_SYSTEMS: Message = Message::new("Show the File Systems tab");
/// The view options' submenu of the columns a table shows (upstream's
/// preferences' group of them, `data/preferences.ui`).
pub const INFORMATION_FIELDS: Label = Label::new("Information Fields");
/// A process's dialog's subtitle, `%s` its name and `%u` its ID
/// (upstream's `src/memmaps.cpp` and `src/openfiles.cpp`).
pub const PROCESS_AND_ID: Message = Message::new("%s (PID %u)");
/// A process's dialog's banner once the process has ended (new in the
/// port: upstream's dialogs kept the last values without a word).
pub const ENDED: Message = Message::new("The process has ended");
/// A process's dialog's banner where the kernel refuses its files, `%s`
/// why in words (new in the port: upstream's libgtop gave an empty list).
pub const PROCESS_UNREADABLE: Message = Message::new("The process cannot be read: %s");
/// The memory maps dialog's title (upstream's `data/memmaps.ui`).
pub const MEMORY_MAPS: Message = Message::new("Memory Maps");
/// The memory maps dialog's column of a map's file.
pub const FILENAME: Message = Message::new("Filename");
/// The memory maps dialog's column of where a map starts.
pub const VM_START: Message = Message::new("VM Start");
/// The memory maps dialog's column of where a map ends.
pub const VM_END: Message = Message::new("VM End");
/// The memory maps dialog's column of a map's size.
pub const VM_SIZE: Message = Message::new("VM Size");
/// The memory maps dialog's column of a map's permissions.
pub const FLAGS: Message = Message::new("Flags");
/// The memory maps dialog's column of a map's offset in its file.
pub const VM_OFFSET: Message = Message::new("VM Offset");
/// The memory maps dialog's column of a map's private, unmodified memory.
pub const PRIVATE_CLEAN: Message = Message::new("Private Clean");
/// The memory maps dialog's column of a map's private, modified memory.
pub const PRIVATE_DIRTY: Message = Message::new("Private Dirty");
/// The memory maps dialog's column of a map's shared, unmodified memory.
pub const SHARED_CLEAN: Message = Message::new("Shared Clean");
/// The memory maps dialog's column of a map's shared, modified memory.
pub const SHARED_DIRTY: Message = Message::new("Shared Dirty");
/// The memory maps dialog's column of a map's file's device.
pub const DEVICE: Message = Message::new("Device");
/// The memory maps dialog's column of a map's file's inode.
pub const INODE: Message = Message::new("Inode");
/// The open files dialog's title (upstream's `data/openfiles.ui`).
pub const OPEN_FILES: Message = Message::new("Open Files");
/// The open files dialog's column of a file's descriptor, in upstream's
/// context.
pub const DESCRIPTOR: Message = Message::in_context(
    "FD here means File Descriptor. Use a short translation if possible, and at most 2-3 characters",
    "FD",
);
/// The open files dialog's column of what a file is.
pub const KIND: Message = Message::new("Type");
/// The open files dialog's column of the file itself.
pub const OBJECT: Message = Message::new("Object");

/// The CPU graph's line of one processor, `%d` its number from one
/// (upstream's `src/interface.cpp`).
pub const CPU_NUMBERED: Message = Message::new("CPU%d");
/// The CPU graph's line of a machine of one processor.
pub const CPU: Message = Message::new("CPU");
/// The memory's cache, `%s` its size (upstream's `src/load-graph.cpp`).
pub const CACHE: Message = Message::new("Cache %s");
/// A memory or swap without any, as a machine without swap has none
/// (upstream's `src/load-graph.cpp`).
pub const NOT_AVAILABLE: Message = Message::new("not available");
/// The amount used of a memory, `%1$s` the size used, `%2$s` its share of
/// the whole, `%3$s` the whole (new in the port: upstream's `%s (%.1f%%) of
/// %s` has a placeholder the desktop's filler does not fill, as every
/// number reaches it written in the locale's own digits; the share is the
/// one writer's, in the language's percent pattern, §5d rule 55).
pub const USED_OF: Message = Message::new("%1$s (%2$s) of %3$s");

/// The title of a series' colour dialog, and its button's accessible
/// name, `%s` the series' title (upstream's `src/interface.cpp`).
pub const PICK_A_COLOUR: Message = Message::new("Pick a Color for \u{201c}%s\u{201d}");

/// The alert's one button.
pub const CLOSE: Label = Label::new("_Close");
/// The confirmation's button that sends nothing (upstream's
/// `src/procdialogs.cpp`).
pub const CANCEL: Label = Label::new("_Cancel");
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
/// `win.search`.
pub const SHORTCUT_SEARCH: Label = Label::in_context(SHORTCUTS, "Search");
/// `win.refresh`.
pub const SHORTCUT_REFRESH: Label = Label::in_context(SHORTCUTS, "Refresh");
/// `win.send-signal::stop`.
pub const SHORTCUT_STOP: Label = Label::in_context(SHORTCUTS, "Send Stop (Pause) Signal");
/// `win.send-signal::continue`.
pub const SHORTCUT_CONTINUE: Label = Label::in_context(SHORTCUTS, "Send Continue (Resume) Signal");
/// `win.send-signal::terminate`.
pub const SHORTCUT_TERMINATE: Label =
    Label::in_context(SHORTCUTS, "Send Terminate (End Process) Signal");
/// `win.send-signal::kill`.
pub const SHORTCUT_KILL: Label = Label::in_context(SHORTCUTS, "Send Kill (Force Stop) Signal");
/// `win.show-page::resources`.
pub const SHORTCUT_RESOURCES: Label = Label::in_context(SHORTCUTS, "Switch to Resources");
/// `win.show-page::processes`.
pub const SHORTCUT_PROCESSES: Label = Label::in_context(SHORTCUTS, "Switch to Processes");
/// `win.show-page::disks`.
pub const SHORTCUT_FILE_SYSTEMS: Label = Label::in_context(SHORTCUTS, "Switch to File Systems");
/// `win.show-dependencies`.
pub const SHORTCUT_DEPENDENCIES: Label = Label::in_context(SHORTCUTS, "Dependencies");
/// `win.process-properties`.
pub const SHORTCUT_PROPERTIES: Label = Label::in_context(SHORTCUTS, "Properties");
/// `win.memory-maps`.
pub const SHORTCUT_MEMORY_MAPS: Label = Label::in_context(SHORTCUTS, "Memory Maps");
/// `win.open-files`.
pub const SHORTCUT_OPEN_FILES: Label = Label::in_context(SHORTCUTS, "Open Files");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 4] = [ABOUT, CLOSE, CANCEL, INFORMATION_FIELDS];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        SYSTEM_MONITOR,
        SUMMARY,
        ABOUT.message(),
        OPTION_PROCESSES,
        OPTION_RESOURCES,
        OPTION_FILE_SYSTEMS,
        INFORMATION_FIELDS.message(),
        PROCESS_AND_ID,
        ENDED,
        PROCESS_UNREADABLE,
        MEMORY_MAPS,
        FILENAME,
        VM_START,
        VM_END,
        VM_SIZE,
        FLAGS,
        VM_OFFSET,
        PRIVATE_CLEAN,
        PRIVATE_DIRTY,
        SHARED_CLEAN,
        SHARED_DIRTY,
        DEVICE,
        INODE,
        OPEN_FILES,
        DESCRIPTOR,
        KIND,
        OBJECT,
        CPU_NUMBERED,
        CPU,
        CACHE,
        NOT_AVAILABLE,
        USED_OF,
        PICK_A_COLOUR,
        CLOSE.message(),
        CANCEL.message(),
        UNREADABLE,
        OMITTED,
        CPU_HISTORY,
        MEMORY_HISTORY,
        NETWORK_HISTORY,
        DISK_HISTORY,
        SECTION_PROCESSES,
        SHORTCUT_SEARCH.message(),
        SHORTCUT_REFRESH.message(),
        SHORTCUT_DEPENDENCIES.message(),
        SHORTCUT_PROPERTIES.message(),
        SHORTCUT_MEMORY_MAPS.message(),
        SHORTCUT_OPEN_FILES.message(),
        SHORTCUT_STOP.message(),
        SHORTCUT_CONTINUE.message(),
        SHORTCUT_TERMINATE.message(),
        SHORTCUT_KILL.message(),
        SECTION_VIEWS,
        SHORTCUT_RESOURCES.message(),
        SHORTCUT_PROCESSES.message(),
        SHORTCUT_FILE_SYSTEMS.message(),
    ]
}

/// `bytes` of memory -- a process's, the machine's, a map's -- by
/// [`Memory`], in binary units (KiB, MiB, GiB), the one rule without a
/// switch (§5d rule 55; Nick, 2026-12-27 15:26). A measured nought is
/// "0 B".
#[must_use]
pub fn memory(bytes: u64, notation: &Notation<'_>) -> String {
    Memory(bytes).written(notation)
}

/// `bytes` a second through a network, by [`BitRate`] in bits per second;
/// [`NOT_KNOWN`] for a rate not yet measured. A measured nought is nought.
#[must_use]
pub fn network_rate(bytes: Option<f64>, notation: &Notation<'_>) -> String {
    measured(bytes).map_or_else(
        || NOT_KNOWN.to_owned(),
        |bytes| BitRate(whole(bytes * 8.0)).written(notation),
    )
}

/// `bytes` a network moved, an amount sent, by [`Stored`] in decimal
/// bytes. Nought is nought.
#[must_use]
pub fn network_total(bytes: u64, notation: &Notation<'_>) -> String {
    Stored(bytes).written(notation)
}

/// `bytes` a second read or written by a disk or a process, by
/// [`ByteRate`]; [`NOT_KNOWN`] for a rate not known. A measured nought is
/// "0 B/s".
#[must_use]
pub fn disk_rate(bytes: Option<f64>, notation: &Notation<'_>) -> String {
    measured(bytes).map_or_else(
        || NOT_KNOWN.to_owned(),
        |bytes| ByteRate(whole(bytes)).written(notation),
    )
}

/// `percent` of a processor, measured to a tenth, by [`Share`] in the
/// language's percent pattern: "12.5%", German "12,5 %".
#[must_use]
pub fn share(percent: f64, notation: &Notation<'_>) -> String {
    Share::tenths(percent).written(notation)
}

/// A processor's `load`, its share of the time busy from nought to one,
/// as its legend writes it by [`share`]; [`NOT_KNOWN`] before a first
/// reading.
#[must_use]
pub fn processor_share(load: Option<f64>, notation: &Notation<'_>) -> String {
    load.map_or_else(
        || NOT_KNOWN.to_owned(),
        |load| share(load * 100.0, notation),
    )
}

/// A memory's use as the legend says it, [`USED_OF`]: the amount used and
/// the whole by [`memory`], each to the nearest (no free amount is shown
/// that the two would have to add up with), and
/// the share in the language's percent pattern; [`NOT_AVAILABLE`] for none,
/// as a machine without swap has.
#[must_use]
pub fn used_of(usage: Option<Usage>, notation: &Notation<'_>) -> String {
    match usage {
        Some(usage) if usage.total > 0 => {
            // A reading of the used amount above the whole (the swap read
            // between two of the kernel's counts) is the whole used.
            let held = usage.used.min(usage.total);
            let amount = |bytes| memory(bytes, notation);
            let share = Share::of(held, usage.total, Precision::Tenths).written(notation);
            filled(USED_OF, &[&amount(held), &share, &amount(usage.total)])
        }
        _ => translated(NOT_AVAILABLE),
    }
}

/// A process's processor time, `centiseconds`, as the desktop's one span
/// in words writes it (roadmap M22.352): its tenths after the locale's
/// radix below a minute, then its two largest units -- `0.4 s`,
/// `3 min 7 s`, `1 h 1 min`, `9 d 3 h` --, where upstream wrote
/// `1:01:01`, `3:07.25` and `1w2d` with a fixed full stop.
#[must_use]
pub fn cpu_time(centiseconds: u64) -> String {
    atomos_time_notation::duration::span(
        std::time::Duration::from_millis(centiseconds.saturating_mul(10)),
        atomos_time_notation::duration::Precision::Tenths,
        &atomos_desktop_kit::calendar::Notation,
        atomos_desktop_kit::numbers::radix(),
    )
}

/// `bytes`, where it is a number a rate can be: none where it is not known
/// or no finite number.
fn measured(bytes: Option<f64>) -> Option<f64> {
    bytes.filter(|bytes| bytes.is_finite())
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

/// `value` rounded to a whole number, nought for anything below one half
/// or not a number.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a rate is rounded to whole bytes or bits; a negative or NaN rate is nought, a huge one saturates"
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
        PROCESS_AND_ID => Some("Translators: process name and id"),
        PROCESS_UNREADABLE => {
            Some("Translators: %s is why the process cannot be read, as the system says it.")
        }
        VM_START => Some("virtual memory start"),
        VM_END => Some("virtual memory end"),
        VM_SIZE => Some("virtual memory size"),
        VM_OFFSET => Some("virtual memory offset"),
        PRIVATE_CLEAN => Some("memory that has not been modified since it has been allocated"),
        PRIVATE_DIRTY => Some("memory that has been modified since it has been allocated"),
        SHARED_CLEAN => {
            Some("shared memory that has not been modified since it has been allocated")
        }
        SHARED_DIRTY => Some("shared memory that has been modified since it has been allocated"),
        PICK_A_COLOUR => {
            Some("Translators: color picker title, %s is CPU, Memory, Swap, Receiving, Sending")
        }
        CACHE => Some("Translators: %s is the size of the memory's cache."),
        USED_OF => Some(
            "Translators: %1$s is the size of the memory used, %2$s its share of the whole with its percent sign, such as 37.5%, %3$s the whole.",
        ),
        _ => atomos_system_monitor_model::text::note(message),
    }
}

/// The button that ends a process once it is confirmed: the model's words
/// ([`atomos_system_monitor_model::signal::END_BUTTON`]) as a label.
pub const END_BUTTON: Label = Label::of(signal::END_BUTTON);
/// The button that forces a process to stop once it is confirmed.
pub const FORCE_STOP_BUTTON: Label = Label::of(signal::FORCE_STOP_BUTTON);
/// The button that pauses a process once it is confirmed.
pub const PAUSE_BUTTON: Label = Label::of(signal::PAUSE_BUTTON);

/// The button that sends `action`'s signal where it is confirmed: none for
/// Resume, which is sent at once.
#[must_use]
pub const fn sending(action: Action) -> Option<Label> {
    match action {
        Action::End => Some(END_BUTTON),
        Action::ForceStop => Some(FORCE_STOP_BUTTON),
        Action::Pause => Some(PAUSE_BUTTON),
        Action::Resume => None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::label::Label;
    use atomos_quantity_notation::{NOT_KNOWN, Notation};
    use atomos_system_monitor_model::resources::Usage;
    use atomos_system_monitor_model::signal::Action;

    use super::{
        disk_rate, memory, network_rate, network_total, processor_share, sending, share, used_of,
    };

    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    /// The button a confirmation sends a signal by is the one the model
    /// words it with, for every action; Resume asks nothing.
    #[test]
    fn the_button_that_sends_a_signal_is_the_model_s() {
        for action in [
            Action::End,
            Action::ForceStop,
            Action::Pause,
            Action::Resume,
        ] {
            assert_eq!(
                sending(action).map(Label::message),
                action
                    .confirmation(&[])
                    .map(|confirmation| confirmation.button),
                "{action:?}"
            );
        }
    }

    #[test]
    fn memory_is_binary_and_a_measured_nought_is_nought() {
        assert_eq!(memory(2048, &ENGLISH), "2\u{a0}KiB");
        assert_eq!(memory(1000, &ENGLISH), "1000\u{a0}B");
        assert_eq!(memory(0, &ENGLISH), "0\u{a0}B");
        assert_eq!(memory(1536 << 20, &ENGLISH), "1.5\u{a0}GiB");
    }

    #[test]
    fn a_network_s_rate_is_in_bits_and_its_total_in_bytes() {
        assert_eq!(network_rate(Some(2_500_000.0), &ENGLISH), "20\u{a0}Mbit/s");
        assert_eq!(network_rate(Some(0.0), &ENGLISH), "0\u{a0}bit/s");
        assert_eq!(network_rate(None, &ENGLISH), NOT_KNOWN);
        assert_eq!(network_rate(Some(f64::NAN), &ENGLISH), NOT_KNOWN);
        assert_eq!(network_total(82_000_000, &ENGLISH), "82\u{a0}MB");
        assert_eq!(network_total(0, &ENGLISH), "0\u{a0}B");
        assert_eq!(processor_share(Some(0.125), &ENGLISH), "12.5%");
        assert_eq!(processor_share(None, &ENGLISH), NOT_KNOWN);
    }

    #[test]
    fn a_disk_s_rate_is_in_bytes_and_a_measured_nought_is_nought() {
        assert_eq!(disk_rate(Some(1_500_000.0), &ENGLISH), "1.5\u{a0}MB/s");
        assert_eq!(disk_rate(Some(0.0), &ENGLISH), "0\u{a0}B/s");
        assert_eq!(disk_rate(None, &ENGLISH), NOT_KNOWN);
    }

    #[test]
    fn a_processor_s_share_is_written_to_a_tenth_and_nought_as_nought() {
        assert_eq!(share(35.0, &ENGLISH), "35.0%");
        assert_eq!(share(0.0, &ENGLISH), "0.0%");
    }

    #[test]
    fn the_amount_used_and_the_whole_are_written_together() {
        let usage = Usage {
            used: 6 << 30,
            total: 16 << 30,
        };
        assert_eq!(
            used_of(Some(usage), &ENGLISH),
            "6\u{a0}GiB (37.5%) of 16\u{a0}GiB"
        );
        assert_eq!(
            used_of(
                Some(Usage {
                    used: 5 << 30,
                    total: 4 << 30,
                }),
                &ENGLISH
            ),
            "4\u{a0}GiB (100.0%) of 4\u{a0}GiB"
        );
        assert_eq!(
            used_of(Some(Usage { used: 0, total: 0 }), &ENGLISH),
            "not available"
        );
        assert_eq!(used_of(None, &ENGLISH), "not available");
    }
}
