// SPDX-License-Identifier: Apache-2.0

//! libwayland's log of a client's messages, as `WAYLAND_DEBUG=client` has
//! the client write it on its standard error, read a line at a time: each
//! line's message ([`Message`]), and what the messages say of the client's
//! windows -- when its first window's first frame was shown ([`Frames`]).
//! A window's start is to be timed by it; no start of the daemon reads it
//! until `read-cost`'s `window:` comes back with 05-fixtureunits2 (roadmap
//! M3.387, "Left"). What is read is whatever the program under measurement
//! writes on its standard error, its own lines among libwayland's, and the
//! reading ends in a message or in none. Fuzzed as `follow_wayland_log`
//! (§7).
//!
//! The format is libwayland's `wl_closure_print` (src/connection.c), in its
//! 1.22 and 1.23 forms; the meaning of the messages is the Wayland
//! protocol's and xdg-shell's.

use std::collections::{BTreeMap, BTreeSet};

/// What libwayland's log of a client's messages (`WAYLAND_DEBUG=client`)
/// says of its windows, read a line at a time: which surfaces are
/// toplevels' -- `xdg_wm_base.get_xdg_surface` gives a surface its
/// `xdg_surface`, and `xdg_surface.get_toplevel` makes it a window's --
/// which frame callbacks each surface asked for and whether a buffer is
/// attached, since its last commit; and the callbacks of a toplevel's
/// commit with a buffer, whose `done` says that frame was shown. A
/// destroyed object is forgotten, so that its id, given again, is the new
/// object's.
#[derive(Debug, Default)]
pub struct Frames {
    /// Each `xdg_surface` by its id, with its `wl_surface`'s.
    roles: BTreeMap<u32, u32>,
    /// The `wl_surface`s that are toplevels'.
    toplevels: BTreeSet<u32>,
    /// The frame callbacks each `wl_surface` asked for since its last commit.
    asked: BTreeMap<u32, Vec<u32>>,
    /// The `wl_surface`s with a buffer attached since their last commit.
    attached: BTreeSet<u32>,
    /// The callbacks of toplevels' commits with a buffer.
    awaited: BTreeSet<u32>,
}

impl Frames {
    /// A line of the log taken in: whether it says a toplevel's frame with
    /// a buffer was shown.
    pub fn seen(&mut self, line: &str) -> bool {
        let Some(message) = Message::logged(line) else {
            return false;
        };
        let objects = message.objects();
        match (message.request, message.interface, message.name) {
            (true, "xdg_wm_base", "get_xdg_surface") => {
                if let [role, surface] = objects[..] {
                    self.roles.insert(role, surface);
                }
            }
            (true, "xdg_surface", "get_toplevel") => {
                if let Some(surface) = self.roles.get(&message.id) {
                    self.toplevels.insert(*surface);
                }
            }
            (true, "wl_surface", "frame") => {
                self.asked.entry(message.id).or_default().extend(objects);
            }
            (true, "wl_surface", "attach") => {
                if objects.is_empty() {
                    self.attached.remove(&message.id);
                } else {
                    self.attached.insert(message.id);
                }
            }
            (true, "wl_surface", "destroy") => {
                self.toplevels.remove(&message.id);
                self.asked.remove(&message.id);
                self.attached.remove(&message.id);
            }
            (true, "xdg_surface", "destroy") => {
                self.roles.remove(&message.id);
            }
            (true, "wl_surface", "commit") => {
                let callbacks = self.asked.remove(&message.id).unwrap_or_default();
                if self.attached.remove(&message.id) && self.toplevels.contains(&message.id) {
                    self.awaited.extend(callbacks);
                }
            }
            (false, "wl_callback", "done") => return self.awaited.contains(&message.id),
            _ => {}
        }
        false
    }
}

/// One message of libwayland's log: `[<milliseconds>] [{<queue>}] [-> ]<interface>#<id>.<name>(<arguments>)`,
/// `->` before a request the client sent; an event the client let go of
/// unread, `discarded`, is none. libwayland 1.23 names an object
/// `<interface>#<id>`, earlier ones `<interface>@<id>`.
#[derive(Debug, PartialEq, Eq)]
pub struct Message<'line> {
    /// Whether the client sent it: a request, not an event.
    pub request: bool,
    /// The interface of the object it is sent to or from.
    pub interface: &'line str,
    /// That object's id.
    pub id: u32,
    /// The request's or event's name.
    pub name: &'line str,
    /// Its arguments as the log prints them, between the parentheses.
    pub arguments: &'line str,
}

impl<'line> Message<'line> {
    /// The message a line of the log holds, or none for a line that holds
    /// none: another program's line, or an event let go of unread.
    #[must_use]
    pub fn logged(line: &'line str) -> Option<Self> {
        let rest = line
            .trim_start()
            .strip_prefix('[')?
            .split_once(']')?
            .1
            .trim_start();
        let rest = match rest.strip_prefix('{') {
            Some(queued) => queued.split_once('}')?.1.trim_start(),
            None => rest,
        };
        let (request, rest) = match rest.strip_prefix("->") {
            Some(sent) => (true, sent.trim_start()),
            None => (false, rest),
        };
        let (object, rest) = rest.split_once('.')?;
        let (interface, id) = object.split_once(['#', '@'])?;
        let (name, arguments) = rest.split_once('(')?;
        let arguments = arguments.strip_suffix(')')?;
        (named(interface) && named(name)).then_some(Self {
            request,
            interface,
            id: id.parse().ok()?,
            name,
            arguments,
        })
    }

    /// The objects its arguments name, in their order: each
    /// `<interface>#<id>`, a new one's after `new id`, and none for `nil`.
    #[must_use]
    pub fn objects(&self) -> Vec<u32> {
        self.arguments
            .split(',')
            .filter_map(|argument| {
                let (_, id) = argument.trim().rsplit_once(['#', '@'])?;
                id.parse().ok()
            })
            .collect()
    }
}

/// Whether `word` is a name of the protocol: an interface's, a request's or
/// an event's -- letters, digits and `_`, at least one.
#[must_use]
pub fn named(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Frames, Message, named};

    // Requirement: libwayland's log of a client's messages read as it
    // writes it. Technique: partition (a request of libwayland 1.23, with
    // its queue's name and `#`; an event of earlier ones, with `@`; an event
    // let go of unread; lines that are no message). Oracle: libwayland's
    // `wl_closure_print` (src/connection.c), its 1.22 and 1.23 forms.
    #[test]
    fn a_line_of_libwayland_s_log_is_read_as_its_message_and_objects() {
        let attach = Message::logged(
            "[1234567.890] {Default Queue}  -> wl_surface#8.attach(wl_buffer#40, 0, 0)",
        )
        .expect("a request");
        assert_eq!(
            attach,
            Message {
                request: true,
                interface: "wl_surface",
                id: 8,
                name: "attach",
                arguments: "wl_buffer#40, 0, 0",
            }
        );
        assert_eq!(attach.objects(), vec![40]);
        let done = Message::logged("[3633446.989] wl_callback@25.done(129)").expect("an event");
        assert_eq!(
            (done.request, done.interface, done.id, done.name),
            (false, "wl_callback", 25, "done")
        );
        assert_eq!(done.objects(), Vec::<u32>::new());
        let role = Message::logged(
            "[1.000]  -> xdg_wm_base@5.get_xdg_surface(new id xdg_surface@9, wl_surface@8)",
        )
        .expect("a request");
        assert_eq!(role.objects(), vec![9, 8]);
        let nil = Message::logged("[1.000]  -> wl_surface#8.attach(nil, 0, 0)").expect("a request");
        assert_eq!(nil.objects(), Vec::<u32>::new());
        for line in [
            "[1.000] {Default Queue} discarded wl_callback#25.done(129)",
            "(atomos-files:412): Gtk-WARNING **: 10:00:00.000: something",
            "[1.000]  -> wl_surface#x.commit()",
            "[1.000]  -> wl_surface#8.commit(",
            "[1.000 no end",
            "[1.000] {unclosed queue",
            "[1.000] no-message-here",
            "[1.000] wl_surface#8commit()",
            "[1.000] wl_surface8.commit()",
            "",
        ] {
            assert_eq!(Message::logged(line), None, "{line:?}");
        }
    }

    // Requirement: a name of the protocol is letters, digits and `_`, at
    // least one. Technique: partition (a name; empty; one other byte, at
    // the start, inside and at the end). Oracle: the Wayland protocol's
    // XML names, as wayland-scanner takes them.
    #[test]
    fn a_name_is_letters_digits_and_underscores() {
        assert!(named("wl_surface") && named("x") && named("v1"));
        for word in ["", "wl-surface", " commit", "commit ", "\u{e9}tat"] {
            assert!(!named(word), "{word:?}");
        }
    }

    /// A client's log in libwayland 1.23's form, in the order a first
    /// window's messages take: the toplevel's surface 8, a cursor's surface
    /// 20 with a buffer and a frame callback of its own, the toplevel's
    /// first commit with neither, then its frame callback 31 asked, its
    /// buffer attached and committed, and what it says after.
    const FIRST_WINDOW: &str = "\
        [1.000] {Default Queue}  -> wl_compositor#4.create_surface(new id wl_surface#8)\n\
        [1.000] {Default Queue}  -> xdg_wm_base#5.get_xdg_surface(new id xdg_surface#9, wl_surface#8)\n\
        [1.000] {Default Queue}  -> xdg_surface#9.get_toplevel(new id xdg_toplevel#10)\n\
        [1.000] {Default Queue}  -> wl_surface#8.commit()\n\
        [1.000] {Default Queue}  -> wl_surface#20.frame(new id wl_callback#21)\n\
        [1.000] {Default Queue}  -> wl_surface#20.attach(wl_buffer#22, 0, 0)\n\
        [1.000] {Default Queue}  -> wl_surface#20.commit()\n\
        [1.001] {Default Queue} wl_callback#21.done(7)\n\
        [1.002] {Default Queue}  -> wl_surface#8.frame(new id wl_callback#30)\n\
        [1.002] {Default Queue}  -> wl_surface#8.commit()\n\
        [1.003] {Default Queue} wl_callback#30.done(8)\n\
        [1.004] {Default Queue}  -> wl_surface#8.attach(wl_buffer#33, 0, 0)\n\
        [1.004] {Default Queue}  -> wl_surface#8.attach(nil, 0, 0)\n\
        [1.004] {Default Queue}  -> wl_surface#8.commit()\n\
        [1.005] {Default Queue}  -> wl_surface#8.frame(new id wl_callback#31)\n\
        [1.005] {Default Queue}  -> wl_surface#8.attach(wl_buffer#32, 0, 0)\n\
        [1.005] {Default Queue}  -> wl_surface#8.commit()\n\
        [1.006] {Default Queue} wl_callback#30.done(9)\n\
        [1.020] {Default Queue} wl_callback#31.done(10)\n\
        [1.021] {Default Queue}  -> wl_surface#8.frame(new id wl_callback#34)\n";

    // Requirement: a window's start is timed to the frame that first
    // shows it. Technique: state transition over a client's log (a
    // cursor's frame, a commit without a buffer, a buffer taken back, then
    // the toplevel's frame with a buffer). Oracle: the Wayland protocol
    // (wl_surface.frame and .attach are pending state applied by .commit;
    // xdg-shell's get_toplevel gives a surface its window's role): only
    // callback 31's done says the window was shown.
    #[test]
    fn only_the_frame_of_a_toplevel_s_commit_with_a_buffer_says_the_window_is_shown() {
        let mut frames = Frames::default();
        let shown: Vec<&str> = FIRST_WINDOW
            .lines()
            .filter(|line| frames.seen(line))
            .collect();
        assert_eq!(
            shown,
            vec!["[1.020] {Default Queue} wl_callback#31.done(10)"]
        );
        // A window destroyed, and its surface's id given to a surface of
        // no role: that surface's frame is no window's.
        let mut frames = Frames::default();
        for line in [
            "[1.0]  -> xdg_wm_base#5.get_xdg_surface(new id xdg_surface#9, wl_surface#8)",
            "[1.0]  -> xdg_surface#9.get_toplevel(new id xdg_toplevel#10)",
            "[1.0]  -> wl_surface#8.frame(new id wl_callback#11)",
            "[1.0]  -> xdg_surface#9.destroy()",
            "[1.0]  -> wl_surface#8.destroy()",
            "[1.0]  -> wl_compositor#4.create_surface(new id wl_surface#8)",
            "[1.0]  -> wl_surface#8.attach(wl_buffer#12, 0, 0)",
            "[1.0]  -> wl_surface#8.commit()",
        ] {
            assert!(!frames.seen(line), "{line}");
        }
        assert!(!frames.seen("[1.1] wl_callback#11.done(3)"));
        assert!(frames.roles.is_empty() && frames.toplevels.is_empty());
        // An xdg_surface the log did not see made is no window.
        let mut frames = Frames::default();
        assert!(!frames.seen("[1.0]  -> xdg_surface#9.get_toplevel(new id xdg_toplevel#10)"));
        assert!(!frames.seen("[1.0]  -> xdg_wm_base#5.get_xdg_surface(new id xdg_surface#9)"));
        assert!(frames.toplevels.is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement: every message libwayland logs is read back as the
        // message it is, whatever its interface, object, name, queue and
        // arguments, in the forms of 1.22 and 1.23. Technique: property
        // over generated lines. Oracle: the line made from the message by
        // `wl_closure_print`'s format reads back as that message.
        #[test]
        fn every_logged_message_is_read_back_as_itself(
            stamp in 0_u32..10_000_000,
            queue in proptest::option::of("[A-Za-z][A-Za-z ]{0,15}"),
            request in any::<bool>(),
            interface in "[a-z][a-z0-9_]{0,23}",
            separator in proptest::sample::select(vec!['#', '@']),
            id in any::<u32>(),
            name in "[a-z][a-z0-9_]{0,23}",
            arguments in "[^\n]{0,40}",
        ) {
            let line = format!(
                "[{:7}.{:03}] {}{}{interface}{separator}{id}.{name}({arguments})",
                stamp / 1000,
                stamp % 1000,
                queue.as_deref().map_or_else(String::new, |queue| format!("{{{queue}}} ")),
                if request { " -> " } else { "" },
            );
            prop_assert_eq!(
                Message::logged(&line),
                Some(Message { request, interface: &interface, id, name: &name, arguments: &arguments }),
                "{}", line
            );
        }
    }
}
