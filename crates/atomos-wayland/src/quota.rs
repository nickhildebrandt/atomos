// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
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
//! Two bounds of the wire are held from outside the server's side of the
//! wire, `atomos_wayland_server`, by [`crate::clients`]: the objects a
//! client holds ([`OBJECTS`]) and the processor time the dispatches of
//! every connection of one process, sandboxed app's instance or role may
//! use together within a window ([`DISPATCH_TIME`], [`DISPATCH_WINDOW`]).
//! One is stated here and held by the server's side, which the compositor
//! gives it as it makes its display: the ids a client's objects may take
//! ([`IDS`]). The server's side holds the bounds of a connection itself
//! (`atomos_wayland_server::bounds`), named here among the others: the
//! requests one dispatch reads, one read's (`READS`, `MESSAGES` there), the
//! descriptors a client has it keep ([`DESCRIPTORS`]), and what it queues
//! for a client beyond the socket's own buffer ([`OUTGOING_BYTES`],
//! [`OUTGOING_DESCRIPTORS`]), past which the client is disconnected.
//!
//! **What bounds the compositor's descriptors.** Each descriptor a client
//! has the compositor keep counts against one bound, [`DESCRIPTORS`]
//! ([`crate::descriptors`]); the connections are bounded per process, per
//! sandboxed app's instance and over all ([`CONNECTIONS_PER_PROCESS`],
//! [`CONNECTIONS`]), with a reserve for the shell's roles
//! ([`ROLE_CONNECTIONS`], [`crate::clients`]). Together with what the
//! compositor holds of each connection itself and of each security context,
//! and with the two ways a count is judged only after the descriptor is
//! held -- a read's before the server's side counts them, an event's before
//! its queue is judged ([`READ_DESCRIPTORS`], [`EVENT_DESCRIPTORS`]) --,
//! they bound every descriptor it holds for its clients,
//! [`HELD_DESCRIPTORS`], which with its own its unit's `LimitNOFILE` is
//! made of ([`DESCRIPTOR_LIMIT`]), so that no client can
//! fill the compositor's table of descriptors by these roads and keep
//! another client's from arriving -- the descriptors a client sends beside
//! messages that take none among them, which the server's side counts in
//! the same ledger while they wait (roadmap M22.5; before it, the porting
//! record's D-1).
//!
//! **What bounds the compositor's memory.** Each store of what a client
//! says has its own bound here, and every store a client may make as many
//! of as it holds objects counts its bytes against one bound,
//! [`RETAINED_BYTES`] ([`crate::retained`]), so that no client makes the
//! compositor keep more than that however it spreads its bytes.
//!
//! **How a count is kept.** Every bound of how many objects of a kind a
//! holder may have -- [`TEXT_INPUTS`], [`SEAT_OBJECTS`], [`DATA_DEVICES`],
//! [`TABLET_SEATS`], [`MOTIONS`] and [`REPEATING_MOTIONS`], the security contexts'
//! ([`SECURITY_CONTEXTS`], [`SECURITY_CONTEXTS_PER_CLIENT`]) and the
//! activation tokens' ([`ACTIVATION_TOKENS`],
//! [`ACTIVATION_TOKENS_PER_PROCESS`], [`ROLE_ACTIVATION_TOKENS`]) -- is
//! held by one [`Count`], the server's side's one ledger
//! (`atomos_wayland_server::Ledger`): an object of the kind is kept with a
//! [`Ticket`] taken as it is made, where its holder has fewer than the
//! bound, and given back by the ticket's drop as the module lets the object
//! go. A count is never raised or lowered apart from what it counts, nor
//! found by a walk of all a client holds.
//!
//! **How a bound is said.** Every bound past which a client is ended is a
//! [`Bound`]: its figure and what it bounds, the unit a [`Count`] wraps and
//! the one a store whose own length is its count -- a surface's frame
//! callbacks, a region's rectangles, a source's mime types -- names. A
//! client past one is ended in one way, told "at most" the bound and of
//! what (`Bound::refusal`): a make past it by `refuse`, with the
//! protocol's own error where its XML names one, else
//! `wl_display.no_memory`; any other request past it by `end`, with
//! `wl_display.no_memory`. The bytes a client has the compositor keep
//! ([`RETAINED_BYTES`]) end it with their own words
//! ([`crate::retained::EXHAUSTED`]), the one bound not of a count.

use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::{
    Client, ClientId, DataInit, DisplayHandle, Ledger, New, ObjectId, Resource, Taken, Ticket,
};

use crate::compositor::{NO_MEMORY, exhausted};

/// A bound of this module's on what one holder may have, and what it
/// bounds: what a client past it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    most: usize,
    kind: &'static str,
}

impl Bound {
    /// At most `most` of `kind`, named in the plural with whose they are
    /// ("text inputs of one client").
    #[must_use]
    pub const fn new(most: usize, kind: &'static str) -> Self {
        Self { most, kind }
    }

    /// The most a holder may have.
    #[must_use]
    pub const fn most(self) -> usize {
        self.most
    }

    /// Whether a holder of `held` may have one more.
    #[must_use]
    pub const fn admits(self, held: usize) -> bool {
        held < self.most
    }

    /// What a holder past the bound is told: the bound, and of what.
    #[must_use]
    pub fn refusal(self) -> String {
        format!("at most {} {}", self.most, self.kind)
    }
}

/// How many objects of one kind each holder -- a client, or whoever the
/// kind is counted for -- has, against one bound of this module's, and what
/// the kind is called; a clone is the same count.
#[derive(Debug, Clone)]
pub struct Count<K = ClientId> {
    ledger: Ledger<K>,
    bound: Bound,
}

impl<K: Ord + Clone> Count<K> {
    /// No object counted yet, each holder bounded to `bound` objects of
    /// the kind `kind`, named in the plural with whose they are ("text
    /// inputs of one client").
    #[must_use]
    pub fn new(bound: usize, kind: &'static str) -> Self {
        Self {
            ledger: Ledger::new(bound),
            bound: Bound::new(bound, kind),
        }
    }

    /// How many objects of the kind `holder` has.
    #[must_use]
    pub fn held(&self, holder: &K) -> usize {
        self.ledger.held(holder)
    }

    /// One more object of the kind, counted for `holder` while the ticket
    /// lives, where it has fewer than the bound; none where it has that
    /// many.
    #[must_use]
    pub fn take(&self, holder: &K) -> Option<Ticket<K>> {
        self.ledger.take(holder)
    }

    /// The bound, and of what.
    #[must_use]
    pub const fn bound(&self) -> Bound {
        self.bound
    }
}

/// An object of a counted kind as its module holds it, with its
/// [`Ticket`]: the object's place in its holder's count is given back as
/// the module lets it go, and only then.
#[derive(Debug)]
pub(crate) struct Counted<R, K: Ord = ClientId> {
    object: R,
    /// Held for its drop alone.
    _ticket: Ticket<K>,
}

impl<R, K: Ord> Counted<R, K> {
    /// `object`, counted by `ticket`.
    pub(crate) const fn new(object: R, ticket: Ticket<K>) -> Self {
        Self {
            object,
            _ticket: ticket,
        }
    }
}

impl<R, K: Ord> std::ops::Deref for Counted<R, K> {
    type Target = R;

    fn deref(&self) -> &R {
        &self.object
    }
}

/// How a client is ended whose make would take it past a [`Bound`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ending<'a> {
    /// The protocol's own error, where its XML names one: its code, posted
    /// on the object the request was made on.
    Protocol(&'a ObjectId, u32),
    /// `wl_display.no_memory`, where the protocol names none.
    NoMemory,
}

/// The object `id` left unmade, as its client past `bound` is ended: the
/// one way every make past a bound ends its client, told the bound it
/// passed.
pub(crate) fn refuse<I, D>(
    data_init: &mut DataInit<'_, D>,
    id: New<I>,
    bound: Bound,
    ending: Ending<'_>,
) -> Taken
where
    I: Resource + 'static,
    D: 'static,
{
    match ending {
        Ending::Protocol(object, code) => data_init.refuse_on(id, object, code, bound.refusal()),
        Ending::NoMemory => data_init.refuse_on_display(id, NO_MEMORY, bound.refusal()),
    }
}

/// `client` ended with `wl_display.no_memory`, as a request of its other
/// than a make would take it past `bound`: the one way such a request ends
/// its client, told the bound it passed.
pub(crate) fn end(client: &Client, handle: &DisplayHandle, bound: Bound) {
    exhausted(client, handle, &bound.refusal());
}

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

/// Tablet seats one client may make (`zwp_tablet_manager_v2`), each told
/// of every tablet, tool and pad, whose objects it is handed: GTK makes one
/// a seat. The objects a tablet seat is handed are bounded by the devices
/// plugged, not by the client.
pub const TABLET_SEATS: usize = 8;

/// Seats, keyboards, pointers and their swipe, pinch, hold and relative
/// pointer objects, and touches, one client may bind or make, together:
/// each is told of every key, motion and gesture its client is, so the
/// bound is one of the work a single event makes. GTK makes one of each.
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
/// 21,800 motions, and the look then cost one table lookup each and a walk
/// of the window's tree, in the order of a millisecond a frame -- more than a
/// tenth of a frame at 120 Hz, from one client's motions alone. A view
/// runs its caret and a few fades and moves at once; 64 is far past what
/// one shows, and the look at that many is some 64 lookups and one walk of
/// each window's tree, which the frame walks to draw it already. Past it,
/// the client is ended with `too_many_motions`.
pub const MOTIONS: usize = 64;

/// Objects one client may hold -- every object of its connection the
/// backend keeps, those it made and those the compositor made for it;
/// past it, the client is ended with `wl_display.no_memory`
/// ([`crate::clients`]): a client making regions in a loop grew the
/// compositor without end (D-2). GTK 4 holds a few hundred; a browser a
/// few thousand. It bounds what a client holds, counted after a dispatch,
/// and not the ids it names: the server's map of a client's objects grows
/// to the highest id the client named, whatever it still holds, which
/// [`IDS`] bounds.
pub const OBJECTS: usize = 65_536;

/// Ids of each side one client's objects may take -- those the client
/// names, its `wl_display` among them, and those the compositor names for
/// it: the server's map of a client's objects grows to the highest id
/// named and never shrinks, so past it the next id ends the client with
/// `wl_display.no_memory`, at the request that names it, in words that
/// name the bound; the server's side alike, at the object the compositor
/// would make (`atomos_wayland_server::Display::new`). Before it, a client
/// that named a fresh id at each request, its earlier objects gone, grew
/// the compositor by 40 bytes an id, 307 MiB over 8,000,000 ids, and was
/// never ended (archreview-r168-2, D-2); at the bound a side's slots are
/// 5 MiB, 1.25 GiB over all of [`CONNECTIONS`], less than their live
/// objects may hold within [`OBJECTS`]. Twice [`OBJECTS`], because
/// libwayland's and wayland-rs' clients take a freed id before a new one
/// and free one only once they read its `wl_display.delete_id`, so a
/// client's highest id is the most it held at once -- its live objects and
/// those awaiting their `delete_id`, which the server's count of what it
/// holds does not see. How many may await is the client's reading, which
/// no server bound holds below this (the queue's [`OUTGOING_BYTES`] would
/// let some 87,000 `delete_id`s wait): the bound chooses to leave it as
/// many awaiting as it may hold live, a whole [`OBJECTS`] destroyed and
/// made anew before one event is read, where a library reads its events
/// at every dispatch of its queue.
pub const IDS: usize = 2 * OBJECTS;

/// The processor time the dispatches of one holder's connections -- a
/// process's, a sandboxed app's instance's or a role of the shell's
/// (`clients::connections::Holder`) -- may use together within
/// [`DISPATCH_WINDOW`]; past it every connection of the holder is ended
/// ([`crate::clients`]). The display reads a client once a dispatch, so a
/// client that never stops writing is served in turns with the others, and
/// it is this bound that ends it, as it ends one that writes in bursts on
/// one connection or on many, which would hold the compositor's one thread
/// at each.
///
/// Derived from what a person sees: 250 ms is fifteen frames at 60 Hz, a
/// stall a person notices -- a response within about 100 ms reads as
/// immediate, one past a second loses their attention -- and the most of
/// the thread one holder may take, once in a window. And from what a client
/// needs: a full socket buffer of requests, about 7,500, was handled in
/// 1.6 ms of a release build and 15 ms of a debug build (the porting
/// record's F-14), so the bound is above a hundred times what a client not
/// at fault uses in a dispatch -- thirty times while its window is watched
/// and its account kept, 871 ns a handler more (measured 2026-12-26,
/// [`crate::clients::account`]) -- and a dispatch reads at most one
/// buffer's worth of them now. The pixels of a shared-memory buffer are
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
/// requests, those the server answers itself among them: the destructors
/// the backend put off and runs at the end of a dispatch -- of clients
/// gone, and of other clients' objects the compositor was done with
/// outside a dispatch -- are no client's ([`crate::clients::account`]). A
/// holder that is at fault holds the others' frames for this much of the
/// processor's time, and the last quarter judged and one dispatch more,
/// longer in wall time on a loaded machine.
pub const DISPATCH_TIME: std::time::Duration = std::time::Duration::from_millis(250);

/// The last part of [`DISPATCH_TIME`] that a client must have used as its
/// own, the machine's share measured and left out, before it is ended
/// ([`crate::clients`]). The thread's clock alone is read for every
/// dispatch, at a few hundred nanoseconds; what the machine took is read
/// from the thread's `stat`, the control group's stalls and `/proc/stat`,
/// some microseconds a processor, so only for the dispatches of a holder
/// whose window is past a quarter of the budget. On a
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
/// of a quarter of the budget, so that a long call has most of its time
/// accounted: from the end of its first handler past this part on, which
/// the dispatching thread finds by the time that passed, its own clock
/// read only once that could be past it (`clients::call`).
pub const ACCOUNTED_TIME: std::time::Duration = std::time::Duration::from_millis(60);

/// The window over which the dispatches of one holder's connections
/// together may use [`DISPATCH_TIME`] of the processor
/// ([`crate::clients`]). Derived: with the budget once in two seconds, a
/// holder in bursts takes at most an eighth of the compositor's thread on
/// average, so the desktop keeps at least 105 of every 120 frames at 60
/// Hz. A longer window would let a client that is not at fault -- one that
/// resizes, say, in several large dispatches -- add up to the budget; a
/// shorter one lets bursts spaced past it go on. The window is the
/// holder's, never a connection's: a second connection of a process counts
/// in the same window, and so does one it makes anew after hanging up,
/// the window kept for one window after its last connection went (block
/// dispatchperholder; before it, a connection made anew started a window
/// of its own, the porting record's F-14).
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
/// every kind together -- those it sent that no request has taken yet, and
/// those a request had kept: a `wl_shm` pool's file, a DMA-BUF plane
/// ([`crate::descriptors`]). Held by the server's side of the wire, which
/// counts them in one ledger.
pub const DESCRIPTORS: usize = atomos_wayland_server::bounds::DESCRIPTORS;

/// Bytes of what it says one client may have the compositor keep, of every
/// kind together -- the rectangles of its regions and of the damage and
/// regions its surfaces hold, their content updates waiting among them, its
/// windows' titles, application ids and tags, their names in its sessions
/// and its session objects' ids, the mime types its sources offer and the
/// one its drag's target accepts, the application ids its activation tokens
/// are asked for ([`crate::retained`]); past it, the client is ended with
/// `wl_display.no_memory`. One counter for the one resource, as for
/// [`DESCRIPTORS`]: each store is bounded on its own, but a client may make
/// as many stores as it holds objects ([`OBJECTS`]), which took one client
/// to 1.2 GiB (archreview-r49). The GTK 4 clients of the compositor's tests
/// of GTK, selections, text input, windows and input kept at most 1,323
/// bytes each (measured 2026-12-25, the porting record's F-19, with a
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

/// Descriptors the compositor holds of each connection itself, at most:
/// its socket, which the protocol's backend reads and the compositor's loop
/// watches, one descriptor shared by both ([`crate::clients`]); a second
/// descriptor of it while the loop watches it for its peer's reading, by
/// its edges, which something waits for ([`crate::clients::passing`]);
/// and the pidfd of the process that connected, which a listening socket
/// hands over with the connection ([`crate::socket::Accepted::Client`])
/// and the client's access keeps for as long as it is served, to end its
/// program by at the person's word
/// ([`crate::access::ClientAccess::with_caller`]). A connection the
/// compositor made itself, of a socket pair, names no process and holds
/// the first two alone. The sum left the pidfd out until 2026-12-30, at
/// two: 256 descriptors short of what every connection holds (ESC-20);
/// until 2027-01-01 the socket was held twice, its duplicate watched by an
/// epoll instance of the clients' own beside the loop's.
pub const CONNECTION_DESCRIPTORS: usize = 3;

/// Bytes and descriptors the server's side of the wire may hold queued for
/// one client, not yet sent, beyond what its socket takes; past either the
/// client is disconnected (`clients::Dropped::Backlogged`). Each descriptor
/// queued is a duplicate in the compositor's table until it is sent.
pub const OUTGOING_BYTES: usize = atomos_wayland_server::bounds::OUTGOING_BYTES;

/// Descriptors the server's side of the wire may hold queued for one
/// client beyond what its socket takes ([`OUTGOING_BYTES`]).
pub const OUTGOING_DESCRIPTORS: usize = atomos_wayland_server::bounds::OUTGOING_DESCRIPTORS;

/// The most descriptors one event of the protocols served carries: a
/// keymap's, a format table's, or the pipe of a selection's `send`, one
/// each. The server's side judges a client's queue after an event is
/// queued, and only a queue past [`OUTGOING_DESCRIPTORS`] ends the client,
/// so a client's queue may hold that bound and one event's -- until the
/// clean-up where the client was ended for it, as nothing is queued for an
/// ended client that carries a descriptor.
pub const EVENT_DESCRIPTORS: usize = 1;

/// The most descriptors one read of a client's socket brings before the
/// server's side counts them: the kernel installs every descriptor of the
/// message read in the compositor's table, at most `SCM_MAX_FD`, and only
/// then are they counted against [`DESCRIPTORS`], those past it closed
/// before the read returns. The reads are made one at a time -- a client's
/// under its display's one lock, on the compositor's one thread -- so this
/// many are held past the bounds at most once over all clients, not once a
/// client. On that thread, too, a connection is accepted and judged, never
/// during a read: what it opens for a moment -- its socket and its
/// process's pidfd, refused or served, and what the shell's grant opens to
/// judge it, its process's pidfd again and the file its control group is
/// read from -- is held within this room, a few at a time.
pub const READ_DESCRIPTORS: usize = atomos_syscall::net::MAX_DESCRIPTORS;

/// Every descriptor the compositor may hold for its clients at once: for
/// each of [`CONNECTIONS`], the [`DESCRIPTORS`] it keeps, the
/// [`CONNECTION_DESCRIPTORS`] of the connection, the
/// [`OUTGOING_DESCRIPTORS`] queued for it, one event's past them
/// ([`EVENT_DESCRIPTORS`]) and the
/// [`HELD_PASSES`](crate::clients::passing::HELD_PASSES) waiting for its
/// reading, each a selection's pipe at most; once, the
/// [`READ_DESCRIPTORS`] of the read in flight; and for each of
/// [`SECURITY_CONTEXTS`], its [`SECURITY_CONTEXT_DESCRIPTORS`]:
/// 256 x (256 + 3 + 64 + 1 + 16) + 253 + 128 x 2 = 87,549. The compositor
/// may open this many and its own besides ([`DESCRIPTOR_LIMIT`]), so that
/// the inequality its clients' descriptors plus its own never exceeding its
/// limit holds by construction for every descriptor these bounds count --
/// the descriptors a client sends beside messages that take none among
/// them, which wait counted against [`DESCRIPTORS`] (roadmap M22.5: before
/// it, 300 such messages of 28 each left 8,401 held, uncounted) -- and
/// for those held before their count is judged, which the sum left out
/// until 2026-12-27, at 82,688 (roadmap M22.5), and for each connection's
/// pidfd, which it left out until 2026-12-30, at 83,197
/// ([`CONNECTION_DESCRIPTORS`]).
pub const HELD_DESCRIPTORS: usize = CONNECTIONS
    * (DESCRIPTORS
        + CONNECTION_DESCRIPTORS
        + OUTGOING_DESCRIPTORS
        + EVENT_DESCRIPTORS
        + crate::clients::passing::HELD_PASSES)
    + READ_DESCRIPTORS
    + SECURITY_CONTEXTS * SECURITY_CONTEXT_DESCRIPTORS;

/// The descriptors the compositor opens of its own, beside those its
/// clients have it hold: its listening socket and its lock, the event
/// loop's, the devices logind hands it, its bus, the shell's processes and
/// Mesa's -- systemd's own soft limit for a service, which is what the
/// compositor ran within before its clients' descriptors were counted.
pub const OWN_DESCRIPTORS: usize = 1024;

/// How many files the compositor may hold open, soft and hard alike: every
/// descriptor its clients may have it hold at once ([`HELD_DESCRIPTORS`])
/// and its own besides ([`OWN_DESCRIPTORS`]), 88,573. Derived here and
/// nowhere else: its unit's `LimitNOFILE` is written from it
/// (`atomos_modules::desktop`), and the test that holds the compositor at
/// every bound at once runs it under this limit (`descriptors_full`), so
/// that no client can fill its table by any road the bounds close and keep
/// another's descriptor from arriving (roadmap M22.5, closing the porting
/// record's D-1).
pub const DESCRIPTOR_LIMIT: usize = HELD_DESCRIPTORS + OWN_DESCRIPTORS;

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::{
        alpha_modifier, atomos_clipboard_history, atomos_keys, atomos_motion,
        atomos_protected_surface, commit_timing, desktop_shell, ext_data_control, ext_idle_notify,
        ext_session_lock, fifo, fractional_scale, linux_dmabuf, pointer_constraints,
        pointer_gestures, presentation_time, primary_selection, relative_pointer, security_context,
        single_pixel_buffer, tablet, tearing_control, text_input, viewporter, wayland,
        xdg_activation, xdg_dialog, xdg_session_management, xdg_shell, xdg_toplevel_tag,
    };
    use atomos_wayland_server::protocol::{ArgumentType, Interface};

    use super::{
        CONNECTION_DESCRIPTORS, CONNECTIONS, DESCRIPTOR_LIMIT, DESCRIPTORS, DISPATCH_TIME,
        EVENT_DESCRIPTORS, HELD_DESCRIPTORS, JUDGED_TIME, OUTGOING_DESCRIPTORS, OWN_DESCRIPTORS,
        READ_DESCRIPTORS, SECURITY_CONTEXT_DESCRIPTORS, SECURITY_CONTEXTS,
    };

    /// Every interface of every protocol atomos generates, the compositor's
    /// among them: every one their XML declares, which
    /// [`every_interface_of_the_protocols_is_judged`] holds it to.
    const INTERFACES: [&Interface; 97] = [
        &alpha_modifier::interfaces::WP_ALPHA_MODIFIER_V1_INTERFACE,
        &alpha_modifier::interfaces::WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE,
        &atomos_clipboard_history::interfaces::ATOMOS_CLIPBOARD_HISTORY_V1_INTERFACE,
        &atomos_keys::interfaces::ATOMOS_KEYS_V1_INTERFACE,
        &atomos_keys::interfaces::ATOMOS_KEYBOARD_V1_INTERFACE,
        &atomos_motion::interfaces::ATOMOS_MOTION_MANAGER_V1_INTERFACE,
        &atomos_motion::interfaces::ATOMOS_MOTION_V1_INTERFACE,
        &atomos_protected_surface::interfaces::ATOMOS_PROTECTED_SURFACE_MANAGER_V1_INTERFACE,
        &atomos_protected_surface::interfaces::ATOMOS_PROTECTED_SURFACE_V1_INTERFACE,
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
        &linux_dmabuf::interfaces::ZWP_LINUX_DMABUF_V1_INTERFACE,
        &linux_dmabuf::interfaces::ZWP_LINUX_BUFFER_PARAMS_V1_INTERFACE,
        &linux_dmabuf::interfaces::ZWP_LINUX_DMABUF_FEEDBACK_V1_INTERFACE,
        &pointer_constraints::interfaces::ZWP_POINTER_CONSTRAINTS_V1_INTERFACE,
        &pointer_constraints::interfaces::ZWP_LOCKED_POINTER_V1_INTERFACE,
        &pointer_constraints::interfaces::ZWP_CONFINED_POINTER_V1_INTERFACE,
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
        &relative_pointer::interfaces::ZWP_RELATIVE_POINTER_MANAGER_V1_INTERFACE,
        &relative_pointer::interfaces::ZWP_RELATIVE_POINTER_V1_INTERFACE,
        &security_context::interfaces::WP_SECURITY_CONTEXT_MANAGER_V1_INTERFACE,
        &security_context::interfaces::WP_SECURITY_CONTEXT_V1_INTERFACE,
        &single_pixel_buffer::interfaces::WP_SINGLE_PIXEL_BUFFER_MANAGER_V1_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_MANAGER_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_SEAT_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_TOOL_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_PAD_RING_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_PAD_STRIP_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_PAD_GROUP_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_PAD_V2_INTERFACE,
        &tablet::interfaces::ZWP_TABLET_PAD_DIAL_V2_INTERFACE,
        &tearing_control::interfaces::WP_TEARING_CONTROL_MANAGER_V1_INTERFACE,
        &tearing_control::interfaces::WP_TEARING_CONTROL_V1_INTERFACE,
        &text_input::interfaces::ZWP_TEXT_INPUT_V3_INTERFACE,
        &text_input::interfaces::ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE,
        &viewporter::interfaces::WP_VIEWPORTER_INTERFACE,
        &viewporter::interfaces::WP_VIEWPORT_INTERFACE,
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
        &xdg_dialog::interfaces::XDG_WM_DIALOG_V1_INTERFACE,
        &xdg_dialog::interfaces::XDG_DIALOG_V1_INTERFACE,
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

    /// The descriptors held for the clients count every connection at its
    /// bounds -- its socket, the second descriptor of it its reading is
    /// watched by and its process's pidfd among them -- with one event past
    /// its queue's and the sends that may wait for its reading, one read in
    /// flight, and every security context's: the two overshoots the
    /// server's side judges only after the descriptors are held are in the
    /// sum, which left them out until 2026-12-27, at 82,688, and the pidfd,
    /// which it left out until 2026-12-30, at 83,197 (roadmap M22.5).
    ///
    /// Verifies: R22.33. Technique: partition. Oracle: specification -- the
    /// sum the bounds make, term by term, the read's from the kernel's
    /// `SCM_MAX_FD` (253, `include/net/scm.h`).
    #[test]
    fn the_descriptors_held_for_the_clients_are_each_connection_s_one_read_s_and_each_context_s() {
        let connection = DESCRIPTORS
            + CONNECTION_DESCRIPTORS
            + OUTGOING_DESCRIPTORS
            + EVENT_DESCRIPTORS
            + crate::clients::passing::HELD_PASSES;
        assert_eq!(connection, 256 + 3 + 64 + 1 + 16);
        assert_eq!(READ_DESCRIPTORS, 253);
        assert_eq!(
            HELD_DESCRIPTORS,
            CONNECTIONS * connection
                + READ_DESCRIPTORS
                + SECURITY_CONTEXTS * SECURITY_CONTEXT_DESCRIPTORS
        );
        assert_eq!(HELD_DESCRIPTORS, 87_549);
    }

    /// The compositor's limit is what its clients may have it hold and its
    /// own besides: systemd's soft limit for a service, 1,024.
    ///
    /// Verifies: R22.33. Technique: partition. Oracle: specification -- the
    /// two terms, the second systemd's `DefaultLimitNOFILE` soft value
    /// (systemd-system.conf(5)).
    #[test]
    fn the_compositor_s_limit_is_its_clients_descriptors_and_its_own() {
        assert_eq!(OWN_DESCRIPTORS, 1024);
        assert_eq!(DESCRIPTOR_LIMIT, 87_549 + 1024);
    }

    /// No event of a protocol served carries more descriptors than
    /// [`EVENT_DESCRIPTORS`], by which a client's outgoing queue may pass
    /// its bound before it is judged: an event of more would hold more than
    /// [`HELD_DESCRIPTORS`] counts.
    ///
    /// Verifies: R22.33. Technique: review of the protocols served, every
    /// event's signature. Oracle: specification -- the protocols' XML, which
    /// the interfaces are generated from.
    #[test]
    fn no_event_served_carries_more_descriptors_than_the_queue_s_overshoot_counts() {
        let most = INTERFACES
            .iter()
            .flat_map(|interface| interface.events)
            .map(|event| {
                event
                    .signature
                    .iter()
                    .filter(|kind| matches!(kind, ArgumentType::Fd))
                    .count()
            })
            .max();
        assert_eq!(most, Some(EVENT_DESCRIPTORS));
    }
}
