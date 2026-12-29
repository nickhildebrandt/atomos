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
//!
//! **What bounds the compositor's descriptors.** Each descriptor a client
//! has the compositor keep counts against one bound, [`DESCRIPTORS`]
//! ([`crate::descriptors`]); the connections are bounded per process, per
//! sandboxed app's instance and over all ([`CONNECTIONS_PER_PROCESS`],
//! [`CONNECTIONS`]), with a reserve for the shell's roles
//! ([`ROLE_CONNECTIONS`], [`crate::clients`]). Together with what the
//! compositor holds of each connection itself and of each security context,
//! they bound every descriptor it holds for its clients,
//! [`HELD_DESCRIPTORS`], which its unit's `LimitNOFILE` is made of
//! (`atomos_modules::desktop`'s `COMPOSITOR_FILES`), so that no client can
//! fill the compositor's table of descriptors by these roads and keep
//! another client's from arriving. The road still open is the backend's
//! own, above: the descriptors it queues beside messages that take none.
//!
//! **What bounds the compositor's memory.** Each store of what a client
//! says has its own bound here, and every store a client may make as many
//! of as it holds objects counts its bytes against one bound,
//! [`RETAINED_BYTES`] ([`crate::retained`]), so that no client makes the
//! compositor keep more than that however it spreads its bytes.

use atomos_wayland_protocols::role::ShellRole;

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

/// Content updates one surface may have waiting for their constraints
/// (fifo-v1's barrier, commit-timing-v1's target time): past it, a commit
/// ends the client with `wl_display.no_memory`. Mesa's Vulkan swapchain
/// commits two updates a present and has no more presents in flight than
/// its images -- three at least with fifo-v1 served (Mesa 25.0's
/// `WSI_WL_DEFAULT_NUM_IMAGES`), more where the application asks, Mesa
/// naming no most (`maxImageCount` 0) --, so a swapchain of 32 images waits
/// with 64 at most; the presentation feedback a surface holds is bounded
/// alike ([`PRESENTATION_FEEDBACK`]).
pub const CONTENT_UPDATES: usize = 64;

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

/// Seats, keyboards, pointers and their swipe, pinch and hold objects one
/// client may bind or make, together: each is told of every key, motion
/// and gesture its client is, so the bound is one of the work a single
/// event makes. GTK makes one of each.
pub const SEAT_OBJECTS: usize = 64;

/// Bytes of a keymap the compositor hands its clients, its NUL among them.
/// Every client maps it whole; a full keymap of XKB's is about 60 KiB.
pub const KEYMAP_BYTES: usize = 1024 * 1024;

/// Text inputs one client may make: each is told of every move of the
/// focus. GTK makes one a seat.
pub const TEXT_INPUTS: usize = 16;

/// Data devices one client may make of a seat, of the clipboard's, of
/// the primary selection's and of data-control's each: each is told of
/// every selection its client is offered -- a data-control device of every
/// change of either -- and the clipboard's of every drag over its
/// surfaces. GTK makes one of each a seat; a clipboard history one
/// data-control device.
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

/// Motion objects of repeating motions one client may hold at a time
/// (`atomos_motion_v1`'s pulse): each keeps the compositor drawing a
/// frame a refresh while its window is seen, so their number is the work
/// one client may hand the compositor without waking itself (the user
/// interface library's review, A10). A view pulses one paused time; a few
/// paused timers side by side, each its own layer, are the most an app
/// shows. Past it, the client is ended with `too_many_repeating`.
pub const REPEATING_MOTIONS: usize = 8;

/// Motion objects of any motions one client may hold at a time
/// (`atomos_motion_v1`): the compositor looks at each motion's layer every
/// frame its motion changes. Under [`OBJECTS`] alone, a subsurface, its
/// surface and its motion three objects each, one client could hold some
/// 21,800 motions, and the look then cost one hash lookup each and a walk of
/// the window's tree, in the order of a millisecond a frame -- more than a
/// tenth of a frame at 120 Hz, from one client's motions alone. A view
/// runs its caret and a few fades and moves at once; 64 is far past what
/// one shows, and the look at that many is some 64 lookups and one walk of
/// each window's tree, which the frame walks to draw it already. Past it,
/// the client is ended with `too_many_motions`.
pub const MOTIONS: usize = 64;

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
/// at fault uses in a dispatch -- thirty times while its window is watched
/// and its account kept, 871 ns a handler more (measured 2026-12-26,
/// [`crate::clients::account`]). The pixels of a shared-memory buffer are
/// read at the frame, not in its dispatches; two things a dispatch does
/// with the GPU: a DMA-BUF is imported at the request that makes its
/// buffer (`zwp_linux_buffer_params_v1.create`), the client's own work and
/// charged to it, and a surface's texture is deleted with the surface --
/// at the client's own `wl_surface.destroy`, charged to it, or in the
/// clean-up after a client gone, charged to no one
/// ([`crate::clients::account`]). It counts the processor's time, not the
/// time that passes, so a compositor the machine's load kept waiting uses
/// none of it; and of the processor's time, only the client's own: what
/// the machine took of the thread's clock -- memory stalls as far as the
/// thread spent them in the kernel, and the hypervisor's time where
/// `/proc/stat` can be read -- is measured once a client nears the budget
/// and left out ([`JUDGED_TIME`]), so that a thrashing machine ends no
/// client that is not at fault, nor an overcommitted one where the steal
/// is measured (`crate::clients::machine`). And of the call, only its
/// requests: the destructors the backend put off and runs at the end of a
/// dispatch -- of clients gone, and of other clients' objects the
/// compositor was done with outside a dispatch -- are no client's
/// ([`crate::clients::account`]). A client that is holds the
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

/// The processor time one call of the backend -- a client's dispatch, or
/// the clean-up after clients gone -- uses before what its time goes to is
/// kept, kind by kind of message, and said at its end
/// ([`crate::clients::account`]). Derived: past it a call held the
/// compositor for more than three frames at 60 Hz, which a person sees as
/// a stutter, and for 37 times what a full socket buffer of requests costs
/// a release build (1.6 ms, [`DISPATCH_TIME`]) -- never a client's
/// ordinary work, so every call said is one to explain; and it is short
/// of a quarter of the budget, so that a dispatch ended for its time has
/// most of it accounted: three quarters where the deadline's thread wakes
/// on time, two thirds where a loaded machine wakes it 20 ms late.
pub const ACCOUNTED_TIME: std::time::Duration = std::time::Duration::from_millis(60);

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

/// Activation tokens one process may hold not yet used
/// (`xdg_activation_token_v1`) -- or one sandboxed app's instance, or one
/// role of the shell's, as the connections are counted
/// ([`crate::clients::connections::Holder`]), however many connections it
/// asks them through; past it, its own oldest is forgotten. A launcher asks
/// for one a launch.
pub const ACTIVATION_TOKENS_PER_PROCESS: usize = 32;

/// Activation tokens the compositor holds not yet used, of every client
/// and its own; past it, a token is refused -- answered with one that is
/// never held -- unless its asker holds one to forget, its own oldest.
pub const ACTIVATION_TOKENS: usize = 256;

/// Of [`ACTIVATION_TOKENS`], those only the shell's roles and the
/// compositor itself hold -- the apps' tokens together stop short of them
/// --, so that what the person launches from the shell starts in front
/// whatever the apps ask: a role's whole bound.
pub const ROLE_ACTIVATION_TOKENS: usize = ACTIVATION_TOKENS_PER_PROCESS;

/// Security contexts accepting at once, over all clients: one is made per
/// sandboxed app's instance, and each holds
/// [`SECURITY_CONTEXT_DESCRIPTORS`] of the compositor's descriptors, which
/// [`HELD_DESCRIPTORS`] counts. A context outlives the client that made it,
/// as the protocol asks, so its descriptors are no connection's and are
/// bounded here, over all, rather than by [`DESCRIPTORS`].
pub const SECURITY_CONTEXTS: usize = 128;

/// Descriptors the compositor holds for one security context: the
/// listening socket the sandbox handed over, and the end that hangs up
/// when it is to stop accepting.
pub const SECURITY_CONTEXT_DESCRIPTORS: usize = 2;

/// Security contexts accepting at once that one client made: the launcher
/// makes one per app instance it starts, and 64 instances running at once
/// is beyond any desktop's.
pub const SECURITY_CONTEXTS_PER_CLIENT: usize = 64;

/// Bytes of a security context's sandbox engine, application id or
/// instance id: a reverse-DNS name or an id is far shorter; a longer one is
/// the protocol's `invalid_metadata`.
pub const SANDBOX_METADATA_BYTES: usize = 255;

/// Descriptors of its own one client may have the compositor keep, of
/// every kind together -- a `wl_shm` pool's file, a DMA-BUF plane added to
/// a `zwp_linux_buffer_params_v1` or in a buffer made of them
/// ([`crate::descriptors`]); past it, the client is ended with
/// `wl_display.no_memory`. One counter for the one resource: a client
/// cannot take twice the bound by mixing kinds. GTK holds a few buffers a
/// window, of one to four planes each, or a pool a buffer where it draws
/// in software; a video player a few dozen planes.
pub const DESCRIPTORS: usize = 256;

/// Bytes of what it says one client may have the compositor keep, of
/// every kind together -- the rectangles of its regions and of the damage
/// and regions its surfaces hold, its windows' titles and application ids,
/// the mime types its sources offer, the application ids its activation
/// tokens are asked for ([`crate::retained`]); past it, the client is ended
/// with `wl_display.no_memory`. One counter for the one resource, as for
/// [`DESCRIPTORS`]: each store is bounded on its own, but a client may make
/// as many stores as it holds objects ([`OBJECTS`]), which took one client
/// to 1.2 GiB (archreview-r49). The GTK 4 clients of the compositor's
/// tests of GTK, selections, text input, windows and input kept at most
/// 1,323 bytes each (measured 2026-12-25, the porting record's F-19, with a
/// string's holder not yet counted: some 24 bytes a string more). The bound
/// is three thousand times that -- a region of all the rectangles a region
/// may hold is 20 KiB of it -- and a few hundred clients at it are a
/// gigabyte, a desktop's memory and not the machine's.
pub const RETAINED_BYTES: usize = 4 * 1024 * 1024;

/// Connections the compositor serves at once, over all: a desktop's apps,
/// each one connection or a few, its sandboxed apps' and the shell's. Past
/// it, a connection is accepted and closed at once ([`crate::clients`]).
/// With [`DESCRIPTORS`], it bounds what the compositor holds for its
/// clients ([`HELD_DESCRIPTORS`]).
pub const CONNECTIONS: usize = 256;

/// The sockets the shell's supervisor hands each role's process: the
/// private protocol's and GTK's, each served as one of the role's
/// connections (`atomos_compositor::shell::supervisor`, whose list of them
/// is this long by its type).
pub const SOCKETS_PER_ROLE: usize = 2;

/// Of [`CONNECTIONS`], those only the shell's roles may take -- a client
/// of the public socket or of a sandbox's never does: every role's
/// [`SOCKETS_PER_ROLE`], and each again while its process is started anew
/// and its old connections are not yet gone, so that the lock screen, the
/// login screen and the shell's parts connect whatever the apps hold. A
/// role added raises it.
pub const ROLE_CONNECTIONS: usize = ShellRole::ALL.len() * SOCKETS_PER_ROLE * 2;

/// Connections one process may have open at once, or, on a sandbox's
/// socket, one sandboxed app's instance, whose processes all count
/// together ([`crate::clients`]): an app opens one, a browser one a process
/// of a few, a sandboxed browser's processes a few together. Past it, the
/// connection is accepted and closed at once; an app's refusal is said at
/// most once in `clients::connections::REFUSALS_SAID_EVERY`, with how many
/// were refused unsaid since, by bound, and those unsaid are said once that
/// interval has passed though no refusal follows.
pub const CONNECTIONS_PER_PROCESS: usize = 16;

/// Descriptors the compositor holds of each connection itself: its socket,
/// which the protocol's backend reads, and the duplicate the dispatch polls
/// and shuts ([`crate::clients`]).
pub const CONNECTION_DESCRIPTORS: usize = 2;

/// Bytes the protocol's backend may hold queued for one client, not yet
/// sent: the bound of its buffer of what it sends, which
/// [`crate::clients::Clients`] sets on every client it serves, whatever the
/// display's default -- past it, the client is disconnected. A power of
/// two, as the backend rounds it up to one, and no less than its own
/// 4,096.
pub const OUTGOING_BYTES: usize = 4096;

// The bound the backend keeps is the one set: it rounds a bound up to a
// power of two, and to its own `DEFAULT_MAX_BUFFER_SIZE`, 4,096 bytes.
const _: () = assert!(OUTGOING_BYTES.is_power_of_two() && OUTGOING_BYTES >= 4096);

/// The fewest bytes an event of the protocols served takes on the wire
/// for each descriptor it carries: `zwp_linux_dmabuf_feedback_v1`'s
/// `format_table`, its header and its size, 12 bytes for one;
/// `wl_keyboard.keymap` and `wl_data_source.send` take 16.
pub const FEWEST_BYTES_PER_DESCRIPTOR: usize = 12;

/// Descriptors of the compositor's own the protocol's backend may hold
/// queued for one client, not yet sent: as many as [`OUTGOING_BYTES`] holds
/// of events at [`FEWEST_BYTES_PER_DESCRIPTOR`]. Each is a duplicate in the
/// compositor's table until it is sent.
pub const OUTGOING_DESCRIPTORS: usize = OUTGOING_BYTES / FEWEST_BYTES_PER_DESCRIPTOR;

/// Every descriptor the compositor may hold for its clients at once: for
/// each of [`CONNECTIONS`], the [`DESCRIPTORS`] it keeps, the
/// [`CONNECTION_DESCRIPTORS`] of the connection and the
/// [`OUTGOING_DESCRIPTORS`] queued for it; and for each of
/// [`SECURITY_CONTEXTS`], its [`SECURITY_CONTEXT_DESCRIPTORS`]. The
/// compositor's unit may open this many and its own besides
/// (`atomos_modules::desktop`'s `COMPOSITOR_FILES`), so that the
/// inequality its clients' descriptors plus its own never exceeding its
/// limit holds by construction for every descriptor these bounds count.
/// It does not hold for the descriptors a client sends beside messages
/// that take none, which `wayland-backend` queues uncounted (the porting
/// record's D-1): 300 such messages of 28 each leave 8,401 held, and a
/// client can fill the table that way until the backend of roadmap M22.5
/// counts them against [`DESCRIPTORS`].
pub const HELD_DESCRIPTORS: usize = CONNECTIONS
    * (DESCRIPTORS + CONNECTION_DESCRIPTORS + OUTGOING_DESCRIPTORS)
    + SECURITY_CONTEXTS * SECURITY_CONTEXT_DESCRIPTORS;

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::{
        alpha_modifier, atomos_clipboard_history, atomos_motion, commit_timing, desktop_shell,
        ext_data_control, ext_idle_notify, ext_session_lock, fifo, fractional_scale, input_method,
        linux_dmabuf, pointer_gestures, presentation_time, primary_selection, security_context,
        single_pixel_buffer, tearing_control, text_input, viewporter, virtual_keyboard, wayland,
        xdg_activation, xdg_session_management, xdg_shell, xdg_toplevel_tag,
    };
    use wayland_server::backend::protocol::{AllowNull, ArgumentType, Interface};

    use super::{
        CONNECTION_DESCRIPTORS, CONNECTIONS, DESCRIPTORS, DISPATCH_TIME,
        FEWEST_BYTES_PER_DESCRIPTOR, HELD_DESCRIPTORS, JUDGED_TIME, OUTGOING_BYTES,
        OUTGOING_DESCRIPTORS, SECURITY_CONTEXT_DESCRIPTORS, SECURITY_CONTEXTS,
    };

    /// Every interface of every protocol atomos generates, the compositor's
    /// among them: every one their XML declares, which
    /// [`every_interface_of_the_protocols_is_judged`] holds it to.
    const INTERFACES: [&Interface; 83] = [
        &alpha_modifier::interfaces::WP_ALPHA_MODIFIER_V1_INTERFACE,
        &alpha_modifier::interfaces::WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE,
        &atomos_clipboard_history::interfaces::ATOMOS_CLIPBOARD_HISTORY_V1_INTERFACE,
        &atomos_motion::interfaces::ATOMOS_MOTION_MANAGER_V1_INTERFACE,
        &atomos_motion::interfaces::ATOMOS_MOTION_V1_INTERFACE,
        &commit_timing::interfaces::WP_COMMIT_TIMING_MANAGER_V1_INTERFACE,
        &commit_timing::interfaces::WP_COMMIT_TIMER_V1_INTERFACE,
        &desktop_shell::interfaces::ATOMOS_DESKTOP_SHELL_V1_INTERFACE,
        &ext_data_control::interfaces::EXT_DATA_CONTROL_MANAGER_V1_INTERFACE,
        &ext_data_control::interfaces::EXT_DATA_CONTROL_DEVICE_V1_INTERFACE,
        &ext_data_control::interfaces::EXT_DATA_CONTROL_SOURCE_V1_INTERFACE,
        &ext_data_control::interfaces::EXT_DATA_CONTROL_OFFER_V1_INTERFACE,
        &ext_idle_notify::interfaces::EXT_IDLE_NOTIFIER_V1_INTERFACE,
        &ext_idle_notify::interfaces::EXT_IDLE_NOTIFICATION_V1_INTERFACE,
        &ext_session_lock::interfaces::EXT_SESSION_LOCK_MANAGER_V1_INTERFACE,
        &ext_session_lock::interfaces::EXT_SESSION_LOCK_V1_INTERFACE,
        &ext_session_lock::interfaces::EXT_SESSION_LOCK_SURFACE_V1_INTERFACE,
        &fifo::interfaces::WP_FIFO_MANAGER_V1_INTERFACE,
        &fifo::interfaces::WP_FIFO_V1_INTERFACE,
        &fractional_scale::interfaces::WP_FRACTIONAL_SCALE_MANAGER_V1_INTERFACE,
        &fractional_scale::interfaces::WP_FRACTIONAL_SCALE_V1_INTERFACE,
        &input_method::interfaces::ZWP_INPUT_METHOD_V2_INTERFACE,
        &input_method::interfaces::ZWP_INPUT_POPUP_SURFACE_V2_INTERFACE,
        &input_method::interfaces::ZWP_INPUT_METHOD_KEYBOARD_GRAB_V2_INTERFACE,
        &input_method::interfaces::ZWP_INPUT_METHOD_MANAGER_V2_INTERFACE,
        &linux_dmabuf::interfaces::ZWP_LINUX_DMABUF_V1_INTERFACE,
        &linux_dmabuf::interfaces::ZWP_LINUX_BUFFER_PARAMS_V1_INTERFACE,
        &linux_dmabuf::interfaces::ZWP_LINUX_DMABUF_FEEDBACK_V1_INTERFACE,
        &pointer_gestures::interfaces::ZWP_POINTER_GESTURES_V1_INTERFACE,
        &pointer_gestures::interfaces::ZWP_POINTER_GESTURE_SWIPE_V1_INTERFACE,
        &pointer_gestures::interfaces::ZWP_POINTER_GESTURE_PINCH_V1_INTERFACE,
        &pointer_gestures::interfaces::ZWP_POINTER_GESTURE_HOLD_V1_INTERFACE,
        &presentation_time::interfaces::WP_PRESENTATION_INTERFACE,
        &presentation_time::interfaces::WP_PRESENTATION_FEEDBACK_INTERFACE,
        &primary_selection::interfaces::ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE,
        &primary_selection::interfaces::ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
        &primary_selection::interfaces::ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE,
        &primary_selection::interfaces::ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE,
        &security_context::interfaces::WP_SECURITY_CONTEXT_MANAGER_V1_INTERFACE,
        &security_context::interfaces::WP_SECURITY_CONTEXT_V1_INTERFACE,
        &single_pixel_buffer::interfaces::WP_SINGLE_PIXEL_BUFFER_MANAGER_V1_INTERFACE,
        &tearing_control::interfaces::WP_TEARING_CONTROL_MANAGER_V1_INTERFACE,
        &tearing_control::interfaces::WP_TEARING_CONTROL_V1_INTERFACE,
        &text_input::interfaces::ZWP_TEXT_INPUT_V3_INTERFACE,
        &text_input::interfaces::ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE,
        &viewporter::interfaces::WP_VIEWPORTER_INTERFACE,
        &viewporter::interfaces::WP_VIEWPORT_INTERFACE,
        &virtual_keyboard::interfaces::ZWP_VIRTUAL_KEYBOARD_V1_INTERFACE,
        &virtual_keyboard::interfaces::ZWP_VIRTUAL_KEYBOARD_MANAGER_V1_INTERFACE,
        &wayland::interfaces::WL_DISPLAY_INTERFACE,
        &wayland::interfaces::WL_REGISTRY_INTERFACE,
        &wayland::interfaces::WL_CALLBACK_INTERFACE,
        &wayland::interfaces::WL_COMPOSITOR_INTERFACE,
        &wayland::interfaces::WL_SHM_POOL_INTERFACE,
        &wayland::interfaces::WL_SHM_INTERFACE,
        &wayland::interfaces::WL_BUFFER_INTERFACE,
        &wayland::interfaces::WL_DATA_OFFER_INTERFACE,
        &wayland::interfaces::WL_DATA_SOURCE_INTERFACE,
        &wayland::interfaces::WL_DATA_DEVICE_INTERFACE,
        &wayland::interfaces::WL_DATA_DEVICE_MANAGER_INTERFACE,
        &wayland::interfaces::WL_SHELL_INTERFACE,
        &wayland::interfaces::WL_SHELL_SURFACE_INTERFACE,
        &wayland::interfaces::WL_SURFACE_INTERFACE,
        &wayland::interfaces::WL_SEAT_INTERFACE,
        &wayland::interfaces::WL_POINTER_INTERFACE,
        &wayland::interfaces::WL_KEYBOARD_INTERFACE,
        &wayland::interfaces::WL_TOUCH_INTERFACE,
        &wayland::interfaces::WL_OUTPUT_INTERFACE,
        &wayland::interfaces::WL_REGION_INTERFACE,
        &wayland::interfaces::WL_SUBCOMPOSITOR_INTERFACE,
        &wayland::interfaces::WL_SUBSURFACE_INTERFACE,
        &wayland::interfaces::WL_FIXES_INTERFACE,
        &xdg_activation::interfaces::XDG_ACTIVATION_V1_INTERFACE,
        &xdg_activation::interfaces::XDG_ACTIVATION_TOKEN_V1_INTERFACE,
        &xdg_session_management::interfaces::XDG_SESSION_MANAGER_V1_INTERFACE,
        &xdg_session_management::interfaces::XDG_SESSION_V1_INTERFACE,
        &xdg_session_management::interfaces::XDG_TOPLEVEL_SESSION_V1_INTERFACE,
        &xdg_shell::interfaces::XDG_WM_BASE_INTERFACE,
        &xdg_shell::interfaces::XDG_POSITIONER_INTERFACE,
        &xdg_shell::interfaces::XDG_SURFACE_INTERFACE,
        &xdg_shell::interfaces::XDG_TOPLEVEL_INTERFACE,
        &xdg_shell::interfaces::XDG_POPUP_INTERFACE,
        &xdg_toplevel_tag::interfaces::XDG_TOPLEVEL_TAG_MANAGER_V1_INTERFACE,
    ];

    /// The fewest bytes `signature` takes on the wire, after the message's
    /// header of 8: a number or an id 4; a string its length and at least
    /// its NUL, padded to 4, or the length alone where it may be null; an
    /// array its length; a descriptor none, as it travels beside the bytes.
    fn fewest_bytes(signature: &[ArgumentType]) -> usize {
        8 + signature
            .iter()
            .map(|argument| match argument {
                ArgumentType::Int
                | ArgumentType::Uint
                | ArgumentType::Fixed
                | ArgumentType::Object(_)
                | ArgumentType::NewId
                | ArgumentType::Array
                | ArgumentType::Str(AllowNull::Yes) => 4,
                ArgumentType::Str(AllowNull::No) => 8,
                ArgumentType::Fd => 0,
            })
            .sum::<usize>()
    }

    #[test]
    fn a_client_is_judged_on_the_last_quarter_of_its_budget() {
        assert_eq!(JUDGED_TIME * 4, DISPATCH_TIME);
    }

    /// Verifies: R22.33. Technique: review of the protocols served. Oracle:
    /// specification -- the protocols' XML, which the code is generated
    /// from.
    #[test]
    fn every_interface_of_the_protocols_is_judged() {
        let protocols = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-wayland-protocols/protocols");
        let mut declared = Vec::new();
        for entry in std::fs::read_dir(&protocols).expect("the protocols") {
            let path = entry.expect("a protocol").path();
            if path.extension().is_none_or(|extension| extension != "xml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("its XML");
            declared.extend(text.split("<interface name=\"").skip(1).map(|rest| {
                rest.split_once('"')
                    .map_or(rest, |(name, _)| name)
                    .to_owned()
            }));
        }
        let mut judged: Vec<String> = INTERFACES
            .iter()
            .map(|interface| interface.name.to_owned())
            .collect();
        declared.sort();
        judged.sort();
        assert_eq!(judged, declared);
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    #[test]
    fn the_backend_queues_no_more_descriptors_for_a_client_than_its_bound() {
        // Oracle: the protocols' own tables. Each event takes at least its
        // bytes per descriptor; one takes no more, so the bound is tight.
        let per_descriptor: Vec<(usize, usize, &str)> = INTERFACES
            .iter()
            .flat_map(|interface| interface.events)
            .map(|event| {
                let descriptors = event
                    .signature
                    .iter()
                    .filter(|argument| **argument == ArgumentType::Fd)
                    .count();
                (fewest_bytes(event.signature), descriptors, event.name)
            })
            .filter(|(_, descriptors, _)| *descriptors > 0)
            .collect();
        for (bytes, descriptors, name) in &per_descriptor {
            assert!(
                *bytes >= FEWEST_BYTES_PER_DESCRIPTOR * descriptors,
                "{name}: {bytes} bytes for {descriptors}"
            );
        }
        assert!(
            per_descriptor
                .iter()
                .any(|(bytes, descriptors, _)| *bytes == FEWEST_BYTES_PER_DESCRIPTOR * descriptors),
            "zwp_linux_dmabuf_feedback_v1.format_table"
        );
        assert_eq!(
            OUTGOING_DESCRIPTORS,
            OUTGOING_BYTES / FEWEST_BYTES_PER_DESCRIPTOR
        );
        // An event with two descriptors counts twice against its bytes.
        assert_eq!(
            fewest_bytes(&[ArgumentType::Fd, ArgumentType::Fd, ArgumentType::Uint]),
            12
        );
        // The fewest bytes of a signature, checked by hand: a string that
        // may not be null is at least its length and its padded NUL.
        assert_eq!(
            fewest_bytes(&[ArgumentType::Str(AllowNull::No), ArgumentType::Fd]),
            16
        );
        assert_eq!(
            fewest_bytes(&[ArgumentType::Str(AllowNull::Yes), ArgumentType::Array]),
            16
        );
    }

    /// Verifies: R22.33. Technique: partition. Oracle: specification.
    #[test]
    fn the_descriptors_held_for_the_clients_are_every_connection_s_at_its_most_and_every_context_s()
    {
        // Oracle: the sum the bounds make, term by term.
        let connection = DESCRIPTORS + CONNECTION_DESCRIPTORS + OUTGOING_DESCRIPTORS;
        assert_eq!(connection, 256 + 2 + 341);
        assert_eq!(
            HELD_DESCRIPTORS,
            CONNECTIONS * connection + SECURITY_CONTEXTS * SECURITY_CONTEXT_DESCRIPTORS
        );
        assert_eq!(HELD_DESCRIPTORS, 153_600);
    }
}
