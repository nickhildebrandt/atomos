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
//! The bounds of the wire itself -- unconsumed file descriptors, objects,
//! the buffered bytes of a client -- belong to the protocol's backend,
//! `wayland-backend`, which this crate does not yet hold; the compositor's
//! porting record names them as the next part of the fork.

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

/// Mime types one `wl_data_source` may offer; past it, the client is ended
/// with `wl_display.no_memory`. GTK offers a handful for a text.
pub const MIME_TYPES: usize = 64;

/// Bytes of a mime type: a type and its subtype of 127 characters each and
/// the slash between them (RFC 6838, section 4.2); a longer one names no
/// type, and is not kept.
pub const MIME_TYPE_BYTES: usize = 255;

/// Seats, keyboards and pointers one client may bind or make, together:
/// each is told of every key and motion its client is, so the bound is one
/// of the work a single event makes. GTK makes one of each.
pub const SEAT_OBJECTS: usize = 64;

/// Bytes of a keymap the compositor hands its clients, its NUL among them.
/// Every client maps it whole; a full keymap of XKB's is about 60 KiB.
pub const KEYMAP_BYTES: usize = 1024 * 1024;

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
    use super::cut;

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
