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
use atomos_hardware::usage::breakdown::{Breakdown, Part};
use atomos_quantity_notation::{
    BitRate, ByteRate, Memory, NOT_KNOWN, Notation, Parts, Precision, Share, Stored,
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
/// The memory's cache the system gives back when programs need it, `%s`
/// its size (upstream's `src/load-graph.cpp`, where it was the buffers and
/// the page cache whole).
pub const CACHE: Message = Message::new("Cache %s");
/// The memory installed and what the system can use of it, `%1$s` the
/// one and `%2$s` the other (new in the port, as KDE's Info Center says
/// them: the figure on the box, and the one the kernel manages).
pub const INSTALLED_USABLE: Message = Message::new("%1$s installed, %2$s usable");
/// What the system can use of the memory, `%s` its size, where the memory
/// installed is not known (new in the port).
pub const USABLE: Message = Message::new("%s usable");
/// The memory kept at the start, `%s` its size (new in the port).
pub const RESERVED: Message =
    Message::new("%s reserved at start by the firmware, the graphics and the kernel");
/// The memory in use, `%1$s` its size and `%2$s` its share of the usable
/// (new in the port).
pub const IN_USE: Message = Message::new("In use %1$s (%2$s)");
/// The programs' part of the memory in use, `%s` its size (new in the
/// port).
pub const PROGRAMS: Message = Message::new("Programs %s");
/// The graphics drivers' part, `%s` its size (new in the port).
pub const GRAPHICS: Message = Message::new("Graphics %s");
/// The kernel's own part, `%s` its size (new in the port).
pub const SYSTEM: Message = Message::new("System %s");
/// The part the kernel keeps free, `%s` its size (new in the port).
pub const KEPT_FREE: Message = Message::new("Kept free by the system %s");
/// The part no counter of the kernel names, `%s` its size (new in the
/// port).
pub const UNNAMED: Message = Message::new("Not named by the system %s");
/// The memory free, `%s` its size (new in the port).
pub const FREE: Message = Message::new("Free %s");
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
    let mut all = vec![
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
        INSTALLED_USABLE,
        USABLE,
        RESERVED,
        IN_USE,
        PROGRAMS,
        GRAPHICS,
        SYSTEM,
        KEPT_FREE,
        UNNAMED,
        FREE,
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
    ];
    // The Started column's formats.
    all.extend(crate::dates::all());
    all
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

/// What sets each part of the memory in use in from the lines level with
/// In use, so that it reads as a part of it -- never as memory free beside
/// the cache and the free: four no-break spaces, about an em, a space that
/// no line's start drops and every face has, at the line's start in a
/// language written from the right as in one written from the left.
const PART_INDENT: &str = "\u{a0}\u{a0}\u{a0}\u{a0}";

/// The machine's memory as the legend says it, a line each: installed and
/// usable -- or usable alone where the memory installed is not known --,
/// what is reserved at the start, in use with its share of the usable, each
/// part of it the machine says but one written as nought, the cache given
/// back and the free: a line each, so that no part wraps level with the
/// cache and the free in any language or width. Each line's parts are
/// written together with its whole ([`Parts`]), so that they add up on the
/// screen as they do in the machine: reserved and usable to the installed,
/// in use, cache and free to the usable, the parts in use to the memory in
/// use, each set in under it (`PART_INDENT`); a part written as nought is
/// left out, as it adds nothing.
#[must_use]
pub fn memory_said(breakdown: &Breakdown, notation: &Notation<'_>) -> String {
    let mut lines = Vec::new();
    // Each level is its whole's part split, written as the level above
    // writes it, so that the parts of each add up to it on the screen.
    let (whole, usable) = if let Some(reserved) = breakdown.reserved() {
        let whole = Parts::memory(&[reserved, breakdown.usable]);
        let written = whole.written(notation);
        lines.push(filled(
            INSTALLED_USABLE,
            &[&written.whole, &written.parts[1]],
        ));
        lines.push(filled(RESERVED, &[&written.parts[0]]));
        (whole, 1)
    } else {
        let whole = Parts::memory(&[breakdown.usable]);
        lines.push(filled(USABLE, &[&whole.written(notation).whole]));
        (whole, 0)
    };
    let held = whole.split(
        usable,
        &[breakdown.in_use(), breakdown.cache, breakdown.free],
    );
    let written = held.written(notation);
    let share =
        Share::of(breakdown.in_use(), breakdown.usable, Precision::Tenths).written(notation);
    lines.push(filled(IN_USE, &[&written.parts[0], &share]));
    let in_use: Vec<(Message, u64)> = breakdown
        .parts()
        .into_iter()
        .filter_map(|(part, bytes)| Some((in_use_message(part)?, bytes)))
        .collect();
    let amounts: Vec<u64> = in_use.iter().map(|(_, bytes)| *bytes).collect();
    let split = held.split(0, &amounts);
    let each = split.written(notation);
    // A part written as nought is left out: it adds nothing to the sum of
    // the parts, and the lines say what holds the memory.
    for ((message, _), (said, nought)) in in_use.iter().zip(each.parts.iter().zip(split.noughts()))
    {
        if !nought {
            lines.push(format!("{PART_INDENT}{}", filled(*message, &[said])));
        }
    }
    lines.push(filled(CACHE, &[&written.parts[1]]));
    lines.push(filled(FREE, &[&written.parts[2]]));
    lines.join("\n")
}

/// The message that says `part` of the memory in use, none for a part that
/// is not in use -- the reserved, the cache and the free, which the legend
/// says on lines of their own.
const fn in_use_message(part: Part) -> Option<Message> {
    match part {
        Part::Programs => Some(PROGRAMS),
        Part::Graphics => Some(GRAPHICS),
        Part::System => Some(SYSTEM),
        Part::KeptFree => Some(KEPT_FREE),
        Part::Unnamed => Some(UNNAMED),
        Part::Reserved | Part::Cache | Part::Free => None,
    }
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
        CACHE => Some(
            "Translators: %s is the size of the memory's cache, which the system gives back when programs need it.",
        ),
        INSTALLED_USABLE => Some(
            "Translators: %1$s is the size of the memory installed, the figure on the box, such as 32 GiB; %2$s the size the system can use of it, such as 31.0 GiB.",
        ),
        USABLE => Some(
            "Translators: %s is the size of the memory the system can use, said where the memory installed is not known.",
        ),
        RESERVED => Some(
            "Translators: %s is the size of the memory the firmware, the integrated graphics and the kernel keep for themselves when the machine starts.",
        ),
        IN_USE => Some(
            "Translators: %1$s is the size of the memory in use, %2$s its share of the memory the system can use with its percent sign, such as 5.9%.",
        ),
        PROGRAMS => Some("Translators: %s is the size of the memory the programs hold."),
        GRAPHICS => {
            Some("Translators: %s is the size of the memory a graphics card's driver holds.")
        }
        SYSTEM => Some(
            "Translators: %s is the size of the memory the operating system's kernel holds for itself.",
        ),
        KEPT_FREE => Some(
            "Translators: %s is the size of the memory the kernel keeps free as a reserve, which it does not count as available.",
        ),
        UNNAMED => Some(
            "Translators: %s is the size of the memory in use that no counter of the kernel names.",
        ),
        FREE => Some("Translators: %s is the size of the memory free."),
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
    use atomos_hardware::usage::breakdown::Breakdown;
    use atomos_quantity_notation::{NOT_KNOWN, Notation};
    use atomos_system_monitor_model::resources::Usage;
    use atomos_system_monitor_model::signal::Action;

    use super::{
        GRAPHICS, KEPT_FREE, PROGRAMS, SYSTEM, UNNAMED, disk_rate, in_use_message, memory,
        memory_said, network_rate, network_total, processor_share, sending, share, used_of,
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

    /// The test laptop's memory in its parts (32 GiB installed,
    /// `MemTotal` 32,494,712 kB; atomos-hardware's `usage` fixture of it).
    fn laptop() -> Breakdown {
        let kib = |kib: u64| kib << 10;
        Breakdown {
            installed: Some(32 << 30),
            usable: kib(32_494_712),
            programs: Some(kib(927_735)),
            graphics: None,
            system: kib(341_797),
            kept_free: kib(390_625),
            unnamed: kib(243_843),
            cache: kib(441_351),
            free: kib(30_149_361),
        }
    }

    /// Verifies: M22.828 -- the figure on the box, what the system can use
    /// and why the two differ; what is in use and of what; the cache and
    /// the free; each line's parts adding up to its whole on the screen.
    /// Technique: scenario. Oracle: the parts rounded by hand, largest
    /// remainder, in GiB to a tenth.
    #[test]
    fn the_memory_is_said_installed_usable_and_in_its_parts() {
        assert_eq!(
            memory_said(&laptop(), &ENGLISH),
            "32\u{a0}GiB installed, 31.0\u{a0}GiB usable\n\
             1.0\u{a0}GiB reserved at start by the firmware, the graphics and the kernel\n\
             In use 1.8\u{a0}GiB (5.9%)\n\
             \u{a0}\u{a0}\u{a0}\u{a0}Programs 0.9\u{a0}GiB\n\
             \u{a0}\u{a0}\u{a0}\u{a0}System 0.3\u{a0}GiB\n\
             \u{a0}\u{a0}\u{a0}\u{a0}Kept free by the system 0.4\u{a0}GiB\n\
             \u{a0}\u{a0}\u{a0}\u{a0}Not named by the system 0.2\u{a0}GiB\n\
             Cache 0.4\u{a0}GiB\n\
             Free 28.8\u{a0}GiB"
        );
        // A line each, so that no line holds two parts to wrap.
        assert_eq!(memory_said(&laptop(), &ENGLISH).lines().count(), 9);
        // A virtual machine whose firmware says no module, a card whose
        // driver says its memory, no groups read.
        let machine = Breakdown {
            installed: None,
            programs: None,
            graphics: Some(64 << 20),
            unnamed: (243_843 << 10) + (927_735 << 10) - (64 << 20),
            ..laptop()
        };
        let said = memory_said(&machine, &ENGLISH);
        assert!(
            said.starts_with("31.0\u{a0}GiB usable\nIn use 1.8\u{a0}GiB"),
            "{said}"
        );
        assert!(
            said.contains("\n\u{a0}\u{a0}\u{a0}\u{a0}Graphics 0.1\u{a0}GiB\n"),
            "{said}"
        );
        assert!(!said.contains("Programs"), "{said}");
        // In use is given the usable's spare tenth, 1.9 GiB of 1.84, and
        // its parts add up to that, not to the 1.8 GiB it rounds to alone.
        let hundredths = |hundredths: u64| hundredths * (1 << 30) / 100;
        let rounded_up = Breakdown {
            installed: None,
            usable: hundredths(3100),
            programs: Some(hundredths(92)),
            graphics: None,
            system: hundredths(92),
            kept_free: 0,
            unnamed: 0,
            cache: hundredths(43),
            free: hundredths(2873),
        };
        assert_eq!(
            memory_said(&rounded_up, &ENGLISH),
            "31\u{a0}GiB usable\n\
             In use 1.9\u{a0}GiB (5.9%)\n\
             \u{a0}\u{a0}\u{a0}\u{a0}Programs 1.0\u{a0}GiB\n\
             \u{a0}\u{a0}\u{a0}\u{a0}System 0.9\u{a0}GiB\n\
             Cache 0.4\u{a0}GiB\n\
             Free 28.7\u{a0}GiB"
        );
        // Nothing in use to a tenth: every part is nought, and no line of
        // them is written.
        let idle = Breakdown {
            programs: Some(0),
            system: 0,
            unnamed: 1,
            free: hundredths(3057),
            ..rounded_up
        };
        assert_eq!(idle.in_use(), 1);
        assert_eq!(
            memory_said(&idle, &ENGLISH),
            "31\u{a0}GiB usable\n\
             In use 0.0\u{a0}GiB (0.0%)\n\
             Cache 0.4\u{a0}GiB\n\
             Free 30.6\u{a0}GiB"
        );
    }

    /// Verifies: M22.828 (the review's finding 4). Technique: exhaustive
    /// over the parts. Oracle: the breakdown's own word on which parts are
    /// in use. Each part in use has its own message, and no part that is
    /// not in use is said as one.
    #[test]
    fn each_part_in_use_and_only_it_has_its_message() {
        let every = Breakdown {
            graphics: Some(1),
            ..laptop()
        };
        let parts = every.parts();
        assert_eq!(parts.len(), 8, "{parts:?}");
        let mut said = Vec::new();
        for (part, _) in parts {
            let message = in_use_message(part);
            assert_eq!(message.is_some(), part.in_use(), "{part:?}");
            said.extend(message);
        }
        assert_eq!(said, [PROGRAMS, GRAPHICS, SYSTEM, KEPT_FREE, UNNAMED]);
    }
}
