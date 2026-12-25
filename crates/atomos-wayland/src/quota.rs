// SPDX-License-Identifier: Apache-2.0

//! What one client may make the compositor hold, each a named constant with
//! the test that holds it (desktop-quality ST-7, rules R22.33). Smithay bounds
//! none of these: a client could grow the compositor's memory without limit
//! with damage rectangles, region rectangles or frame callbacks, or overflow
//! its stack with a chain of subsurfaces, whose tree Smithay walks
//! recursively.
//!
//! Each bound is far above what a well-behaved client sends -- GTK sends a
//! handful of damage rectangles a frame and one region of a few -- and what
//! happens at a bound is said where it is applied: damage collapses into the
//! whole surface, which only redraws more, while a region, a list of
//! callbacks or a tree past its bound ends the client with
//! `wl_display.no_memory` or the protocol's own error, and never the
//! compositor.
//!
//! Two bounds of the wire are held from outside the protocol's backend,
//! `wayland-backend`, by [`crate::clients`]: the objects a client holds
//! ([`OBJECTS`]) and the processor time its dispatches may use, one and
//! all within a window ([`DISPATCH_TIME`], [`DISPATCH_WINDOW`]). The
//! backend itself bounds what it buffers for a client: 4 KiB of events
//! beyond the socket's own buffer, as libwayland does, past which the
//! client is disconnected. The file descriptors a
//! client sends and no message consumes are not bounded (the porting
//! record's D-1); that waits for the backend to become atomos's own
//! (roadmap M22.5).

/// Damage rectangles one surface may gather before a commit; past it, the
/// damage is the whole surface.
pub const DAMAGE_RECTANGLES: usize = 256;

/// Rectangles one `wl_region` may hold.
pub const REGION_RECTANGLES: usize = 1024;

/// Frame callbacks one surface may hold not yet applied: asked for before
/// a commit, together with those its synchronised commits hold waiting in
/// the cache for the parent's. Once applied they are the compositor's, which
/// answers or bounds them itself.
pub const FRAME_CALLBACKS: usize = 64;

/// Release callbacks one surface may ask for in one content update
/// (`wl_surface.get_release`): each is answered when that commit's buffer
/// is done with, at the latest when a later commit supersedes it.
pub const RELEASE_CALLBACKS: usize = 64;
/// Presentation feedback objects one surface may hold not yet applied:
/// asked for before a commit, together with those its synchronised commits
/// hold waiting in the cache, as [`FRAME_CALLBACKS`] counts. A video player
/// asks one a frame.
pub const PRESENTATION_FEEDBACK: usize = 64;

/// How deep subsurfaces may nest under their root surface.
pub const SUBSURFACE_DEPTH: usize = 32;

/// How many subsurfaces one surface may have.
pub const SUBSURFACE_CHILDREN: usize = 256;

/// How many surfaces one tree of subsurfaces may hold, its root among them:
/// depth and breadth alone would let a tree grow to 256^32 surfaces, each
/// walked whenever the tree is joined to another and whenever it is drawn.
/// A video player or a browser uses a handful.
pub const SUBSURFACE_TREE: usize = 1024;

/// Configures a toplevel or popup may have unanswered; past it, the oldest
/// is forgotten, and a client acknowledging it is told the serial is wrong.
pub const PENDING_CONFIGURES: usize = 64;

/// Bytes of a window's title that are kept; a longer one is cut at the last
/// character that fits. A title bar or a window list shows a small part of
/// this. The bound lies well under the 4096 bytes of the wire's longest
/// message, so it is this crate's own and holds whatever the backend
/// carries; at 4096 the wire's bound came first and this one was never
/// reached.
pub const TITLE_BYTES: usize = 1024;

/// Bytes of an application id; a longer one is not an id of any desktop
/// entry, and is not kept.
pub const APP_ID_BYTES: usize = 255;

/// Bytes of a window's tag (xdg-toplevel-tag-v1): as many as an
/// application id's, so that the two together name a window in as many
/// bytes as the compositor keeps of a name ([`crate::toplevel_tag`]); a
/// longer one is not kept.
pub const TAG_BYTES: usize = 255;

/// Bytes of a session's id and of a window's name in it
/// (xdg-session-management-v1): the compositor's own ids are 32, and a
/// longer one than this names nothing it keeps
/// ([`crate::session_management`]).
pub const SESSION_NAME_BYTES: usize = 255;

/// Mime types one source of a selection or a drag may offer -- a
/// `wl_data_source`, a `zwp_primary_selection_source_v1` -- past it, the
/// client is ended with `wl_display.no_memory`. GTK offers a handful for a
/// text.
pub const MIME_TYPES: usize = 64;

/// Bytes of a mime type: a type and its subtype of 127 characters each and
/// the slash between them (RFC 6838, section 4.2); a longer one names no
/// type, and the client offering it is ended with
/// `wl_display.invalid_method`, a malformed request.
pub const MIME_TYPE_BYTES: usize = 255;

/// Seats, keyboards and pointers one client may bind or make, together:
/// each is told of every key and motion its client is, so the bound is one
/// of the work a single event makes. GTK makes one of each.
pub const SEAT_OBJECTS: usize = 64;

/// Bytes of a keymap the compositor hands its clients, its NUL among them.
/// Every client maps it whole; a full keymap of XKB's is about 60 KiB.
pub const KEYMAP_BYTES: usize = 1024 * 1024;

/// Text inputs one client may make: each is told of every move of the
/// focus. GTK makes one a seat.
pub const TEXT_INPUTS: usize = 16;

/// Data devices one client may make of a seat, of the clipboard's and of
/// the primary selection's each: each is told of every selection its
/// client is offered, and the clipboard's of every drag over its surfaces.
/// GTK makes one of each a seat.
pub const DATA_DEVICES: usize = 16;

/// Bytes of the text around a field's cursor that are kept: the protocol's
/// own bound (`zwp_text_input_v3.set_surrounding_text`). Longer text is not
/// kept, and the input method is told none.
pub const SURROUNDING_TEXT_BYTES: usize = 4000;

/// Bytes of text an input method may send in one commit, its preedit and
/// its committed text each: a sentence's worth many times over, and under
/// the wire's 4096 bytes a message holds.
pub const INPUT_METHOD_TEXT_BYTES: usize = 4000;

/// Popup surfaces one input method may make: a candidate list and a few
/// more.
pub const INPUT_POPUPS: usize = 8;

/// Virtual keyboards one client may make: an input method makes one a
/// seat.
pub const VIRTUAL_KEYBOARDS: usize = 4;

/// Objects one client may hold -- every object of its connection the
/// backend keeps, those it made and those the compositor made for it;
/// past it, the client is ended with `wl_display.no_memory`
/// ([`crate::clients`]). The backend bounds none, and its map of a client's
/// objects grows to the highest id the client used: a client making
/// regions in a loop grew the compositor without end (D-2). GTK 4 holds a
/// few hundred; a browser a few thousand.
pub const OBJECTS: usize = 65_536;

/// The processor time one dispatch of a client's requests may use before
/// its socket is shut for reading and the client ends, and that all its
/// dispatches together may use within [`DISPATCH_WINDOW`]
/// ([`crate::clients`]): the backend reads a client until its socket is
/// empty, so a client that never stops writing would hold the compositor's
/// one thread for ever, and one that writes in bursts would hold it at each.
///
/// Derived from what a person sees: 250 ms is fifteen frames at 60 Hz, a
/// stall a person notices -- a response within about 100 ms reads as
/// immediate, one past a second loses their attention -- and the longest
/// freeze one client may cause, once in a window. And from what a client
/// needs: a full socket buffer of requests, about 7,500, was handled in
/// 1.6 ms of a release build and 15 ms of a debug build (the porting
/// record's F-14), so the bound is above a hundred times what a client not
/// at fault uses in a dispatch; the pixels of its buffers are read at the
/// frame, not in its dispatches. It counts the processor's time, not the
/// time that passes, so a compositor the machine's load kept waiting uses
/// none of it; and of the processor's time, only the client's own: what
/// the machine took of the thread's clock -- memory stalls as far as the
/// thread spent them in the kernel, and the hypervisor's time where
/// `/proc/stat` can be read -- is measured once a client nears the budget
/// and left out ([`JUDGED_TIME`]), so that a thrashing machine ends no
/// client that is not at fault, nor an overcommitted one where the steal
/// is measured (`crate::clients::machine`). A client that is holds the
/// others' frames for this much of the processor's time, longer in wall
/// time on a loaded machine.
pub const DISPATCH_TIME: std::time::Duration = std::time::Duration::from_millis(250);

/// The last part of [`DISPATCH_TIME`] that a client must have used as its
/// own, the machine's share measured and left out, before it is ended
/// ([`crate::clients`]). The thread's clock alone is read for every
/// dispatch, at a few hundred nanoseconds; what the machine took is read
/// from the thread's `stat`, the control group's stalls and `/proc/stat`,
/// some microseconds a processor, so only from the budget less this on:
/// for a dispatch past three quarters of the budget, and for the
/// dispatches of a client whose window is past a quarter of it. On a
/// machine that takes nothing the client is ended where it was before; on
/// one that took a dispatch's time it is ended only once this much more
/// was its own -- a dispatch of two small requests never comes near, a
/// flood reaches it at once. Derived: a quarter of the budget, 62.5 ms, is
/// twice what the ticks of 10 ms the kernel counts steal and a thread's
/// time in the kernel in can hide between two readings -- a tick of each
/// of two processors the thread was seen on, and one of its time in the
/// kernel, 30 ms --, so that their granularity cannot make the machine's
/// time a client's.
pub const JUDGED_TIME: std::time::Duration = std::time::Duration::from_micros(62_500);

/// The window over which a client's dispatches together may use
/// [`DISPATCH_TIME`] of the processor ([`crate::clients`]). Derived: with
/// the budget once in two seconds, a client in bursts takes at most an
/// eighth of the compositor's thread on average and never more than
/// fifteen frames in a row, so the desktop keeps at least 105 of every 120
/// frames at 60 Hz. A longer window would let a client that is not at
/// fault -- one that resizes, say, in several large dispatches -- add up
/// to the budget; a shorter one lets bursts spaced past it go on. A
/// connection made anew starts a window of its own (the porting record's
/// F-14).
pub const DISPATCH_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// Activation tokens one client may hold not yet used
/// (`xdg_activation_token_v1`); past it, its oldest is forgotten. A
/// launcher asks for one a launch.
pub const ACTIVATION_TOKENS_PER_CLIENT: usize = 32;

/// Activation tokens the compositor holds not yet used, of every client
/// and its own; past it, the oldest is forgotten.
pub const ACTIVATION_TOKENS: usize = 256;

/// Bytes of a layer surface's namespace that are kept; a longer one is cut
/// at the last character that fits. A namespace names what a surface is
/// for -- "panel", "wallpaper" -- and nothing grants by it.
pub const LAYER_NAMESPACE_BYTES: usize = 255;

/// Security contexts accepting at once, over all clients: one is made per
/// sandboxed app's instance, and each holds two of the compositor's
/// descriptors -- the listening socket and the close end -- so that 128 hold
/// a quarter of the 1024 a process may open by default (`RLIMIT_NOFILE`'s
/// soft limit), the rest left to the clients' connections and the screen.
pub const SECURITY_CONTEXTS: usize = 128;

/// Security contexts accepting at once that one client made: the launcher
/// makes one per app instance it starts, and 64 instances running at once
/// is beyond any desktop's.
pub const SECURITY_CONTEXTS_PER_CLIENT: usize = 64;

/// Bytes of a security context's sandbox engine, application id or
/// instance id: a reverse-DNS name or an id is far shorter; a longer one is
/// the protocol's `invalid_metadata`.
pub const SANDBOX_METADATA_BYTES: usize = 255;

/// DMA-BUF planes one client may have the compositor hold, added to a
/// `zwp_linux_buffer_params_v1` or in a buffer made of them; past it, the
/// client is ended with `wl_display.no_memory`. Each is a descriptor the
/// compositor keeps open. GTK holds a few buffers a window, of one to four
/// planes each. The compositor's unit may hold the planes of 256 clients
/// at this quota open (`atomos_modules::desktop`'s `COMPOSITOR_FILES`).
pub const DMABUF_PLANES: usize = 256;

/// The text `text` cut to at most `bytes`, at a character's boundary.
pub(crate) fn cut(mut text: String, bytes: usize) -> String {
    if text.len() > bytes {
        let mut end = bytes;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{DISPATCH_TIME, JUDGED_TIME, cut};

    #[test]
    fn a_client_is_judged_on_the_last_quarter_of_its_budget() {
        assert_eq!(JUDGED_TIME * 4, DISPATCH_TIME);
    }

    #[test]
    fn a_text_is_cut_at_a_character_boundary() {
        assert_eq!(cut("short".to_owned(), 10), "short");
        assert_eq!(cut("abcdef".to_owned(), 3), "abc");
        // "e" with an acute accent is two bytes: a cut inside it keeps neither.
        assert_eq!(cut("caf\u{e9}".to_owned(), 4), "caf");
        assert_eq!(cut("\u{e9}".to_owned(), 0), "");
    }

    mod properties {
        //! A cut keeps the longest beginning of the text that fits, and
        //! never a part of a character.

        use proptest::prelude::*;

        use crate::quota::cut;

        proptest! {
            #[test]
            fn a_cut_keeps_the_longest_whole_beginning_that_fits(
                text in "\\PC{0,40}",
                bytes in 0usize..120,
            ) {
                let kept = cut(text.clone(), bytes);
                prop_assert!(kept.len() <= bytes);
                prop_assert!(text.starts_with(&kept));
                // The next character, where there is one, would not have
                // fitted.
                if let Some(next) = text[kept.len()..].chars().next() {
                    prop_assert!(kept.len() + next.len_utf8() > bytes);
                }
            }
        }
    }
}
