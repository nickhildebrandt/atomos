// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The descriptors the compositor passes its clients, and what they leave
//! unread.
//!
//! A descriptor the compositor sends a client -- a keymap, a table of
//! DMA-BUF formats, the pipe a selection's data is to be written into --
//! is in flight until the client reads it, counted against the
//! compositor's user, the person's, meanwhile: the kernel refuses every
//! sender of that user once the count is past its soft limit of open files
//! (`ETOOMANYREFS`, unix(7); measurement 0497). A client that never reads
//! could so make the compositor carry its hoard, until every program of
//! the person is refused (rulebook R22.64). So a message that carries
//! descriptors is sent a client only while at most
//! [`UNREAD_DESCRIPTORS`] passed it stay unread with it
//! ([`atomos_syscall::net::Unread`]); only while its holder -- its process,
//! or its sandboxed app's instance, as its connections count -- holds at
//! most [`HOLDER_UNREAD`] so over all its connections, served and kept;
//! and only while the clients of its part hold at most theirs: the apps
//! [`APPS_UNREAD`], the shell's roles [`ROLES_UNREAD`], together
//! [`IN_FLIGHT`]. Else it waits, in the compositor's own queue of that
//! client, [`HELD_PASSES`] at most, past which the client is ended -- its
//! own end, never another's ([`super::Dropped::Waiting`]). A client's
//! reading is seen by its connection's watch in the compositor's waker, by
//! its edge, while something waits for it ([`super::Clients::dispatch`]).
//!
//! A part's bound reached is put down to the holder of that part that
//! holds the most: its connection that holds the most ended for it
//! ([`super::Dropped::Unread`]), its socket kept, with what it holds
//! counted and its place among its holder's connections, until it read or
//! closed -- the kernel lets go of nothing a client holds unread because
//! the compositor closed its end. Where that holder holds it all in
//! connections so kept, the bound is put down to no one: what it waits for
//! then is the kept ones' peers, and no other holder's client is ended for
//! them. A holder at its own bound waits alone, put down to no one. The
//! queue a client's sends wait in is bounded whatever they wait for: past
//! [`HELD_PASSES`] it is ended ([`super::Dropped::Waiting`]).
//!
//! **What other clients ask of a client.** A selection's or a drag's
//! `send` waits for its source's client because another client asked it,
//! with a `receive` (`crate::selection::forward`), and no client gets
//! another ended (the coordinator's ruling of 2026-12-31): such sends are
//! counted by the client that asked them, which may have
//! [`ASKER_PASSES`] waiting for one client, all that ask together
//! [`ASKED_PASSES`]. Past either, the asked send is refused: nothing waits
//! for it, the asker's descriptor closes with its request -- it reads the
//! data's end --, and the source's client is told nothing. A send of the
//! client's own finding its queue at [`HELD_PASSES`] refuses the newest
//! asked send waiting there, if one does: the client is ended only for
//! what its own requests left waiting.
//!
//! **What holds, and what does not.** One process, or one sandboxed
//! instance with any number of processes and connections, holds at most
//! [`HOLDER_UNREAD`]: the other apps pass on beside it. No app's hoard
//! touches the roles' part: the shell's parts, the lock screen among them,
//! pass whatever the apps hold. Ten holders hoarding at once -- a program
//! that forks, or starts ten instances -- fill the apps' part, and then
//! every app's sends wait until they read or close, an app with more than
//! [`HELD_PASSES`] waiting ended: app against app, until each app counts
//! as one holder whatever its processes (roadmap M22.313) and runs as a
//! kernel user of its own (M22.3).

use std::collections::{HashMap, VecDeque};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use atomos_syscall::net::{UNREAD_DESCRIPTORS, Unread};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::{Client, ClientId};

use super::connections::Holder;
use crate::access::ClientAccess;
use crate::locking::locked;
use crate::quota;

/// The most descriptors the compositor's clients may hold that it passed
/// them and they may not have read, together: a broker's
/// ([`atomos_syscall::net::IN_FLIGHT_BOUND`], 16,384), which no desktop's
/// use comes near -- a client is passed a keymap for each keyboard and a
/// table for each surface's feedback, and reads them as it starts. With an
/// app's most (`atomos_modules`'s `APPS_IN_FLIGHT`, 16,637) and the bound
/// of the same figure the session keeps room for the bus's (roadmap
/// M22.108), it stays below the soft limit of open
/// files of the person's session programs, 65,536, so that the count of
/// descriptors in flight that they share never refuses them (rulebook
/// R22.64).
pub const IN_FLIGHT: usize = atomos_syscall::net::IN_FLIGHT_BOUND;

/// The most messages carrying descriptors that may wait for one client to
/// read what it was passed before: past it, the client is ended. Each
/// holds one descriptor at most of the compositor's own, the pipe of a
/// selection's `send`, which [`crate::quota::HELD_DESCRIPTORS`] counts.
pub const HELD_PASSES: usize = 16;

/// Of [`HELD_PASSES`], the sends other clients' requests may have waiting
/// for one client together: half, so that what others ask never fills the
/// queue whose overflow ends the client, and its own sends keep the other
/// half. Past it, an asked send is refused (`Passing::asked`).
pub const ASKED_PASSES: usize = HELD_PASSES / 2;

/// Of [`ASKED_PASSES`], what one asking client may have waiting for one
/// client: a quarter of [`HELD_PASSES`] -- a paste asks one type, a
/// clipboard manager a few --, so that one asker that floods a source
/// leaves the others room. Past it, its send is refused.
pub const ASKER_PASSES: usize = HELD_PASSES / 4;

const _: () = assert!(
    0 < ASKER_PASSES && ASKER_PASSES < ASKED_PASSES && ASKED_PASSES < HELD_PASSES,
    "an asker holds a share of what others may ask, and they less than what ends a client"
);

/// What became of a send: passed now, held for the client's reading, or
/// refused -- held nowhere, the client past what may wait for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Passed {
    /// Passed now: the caller sends it.
    Now,
    /// Held for the client's reading, where `later` made a send to hold.
    Waits,
    /// Held nowhere: what the send carried closes with the request.
    Refused,
}

/// A send held for a client's reading.
pub(crate) type Later = Box<dyn FnOnce() + Send>;

/// Of [`IN_FLIGHT`], what the shell's roles alone may hold: every role's
/// sockets ([`quota::SOCKETS_PER_ROLE`]) at a message's worth each. No app
/// holds any of it, so that no app's hoard makes a role's send wait for the
/// bound on all, nor ends a role's client for what waits
/// ([`super::Dropped::Waiting`]); only the roles' own unread can.
pub const ROLES_UNREAD: usize = ShellRole::ALL.len() * quota::SOCKETS_PER_ROLE * UNREAD_DESCRIPTORS;

/// Of [`IN_FLIGHT`], what the apps may hold together: the rest.
pub const APPS_UNREAD: usize = IN_FLIGHT - ROLES_UNREAD;

/// What one holder of connections -- a process, or a sandboxed app's
/// instance, whose processes count together, as for its connections
/// ([`super::connections::Holder`]) -- may hold over all its connections,
/// served and kept: a sixteenth of [`IN_FLIGHT`], four messages' worth,
/// which no app reading what it is passed comes near, so that ten holders
/// must hoard at once to fill the apps' part. A holder at it waits, its
/// own sends alone: no other app's.
pub const HOLDER_UNREAD: usize = IN_FLIGHT / 16;

const _: () = assert!(
    HOLDER_UNREAD >= 4 * UNREAD_DESCRIPTORS
        && ROLES_UNREAD + APPS_UNREAD == IN_FLIGHT
        && APPS_UNREAD >= 10 * HOLDER_UNREAD,
    "a holder holds a few messages' worth, the apps many holders' and the roles their own"
);

/// The part of the bound on all a client's descriptors count in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// An app's, of a process or a sandboxed instance: [`APPS_UNREAD`].
    Apps,
    /// A role's of the shell: [`ROLES_UNREAD`].
    Roles,
}

impl Part {
    /// The part `holder`'s descriptors count in.
    pub(crate) const fn of(holder: &Holder) -> Self {
        if holder.is_role() {
            Self::Roles
        } else {
            Self::Apps
        }
    }
}

/// The most the clients may hold, by part and by holder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// [`APPS_UNREAD`].
    pub(crate) apps: usize,
    /// [`ROLES_UNREAD`].
    pub(crate) roles: usize,
    /// [`HOLDER_UNREAD`], of an app's holder.
    pub(crate) holder: usize,
}

impl Bounds {
    /// The compositor's.
    pub(crate) const COMPOSITOR: Self = Self {
        apps: APPS_UNREAD,
        roles: ROLES_UNREAD,
        holder: HOLDER_UNREAD,
    };

    /// The bound of `part`.
    const fn of(self, part: Part) -> usize {
        match part {
            Part::Apps => self.apps,
            Part::Roles => self.roles,
        }
    }
}

/// What all the clients hold, together: by part, and by holder.
#[derive(Debug)]
pub(crate) struct Whole {
    bounds: Bounds,
    counts: Mutex<Counts>,
}

/// What [`Whole`] keeps under its lock.
#[derive(Debug, Default)]
struct Counts {
    /// The descriptors passed and maybe unread, of the apps' part.
    apps: Count,
    /// Of the roles' part.
    roles: Count,
    /// Of each holder that holds any.
    by_holder: HashMap<Holder, usize>,
}

/// One part's count.
#[derive(Debug, Default)]
struct Count {
    /// The descriptors passed and maybe unread.
    held: usize,
    /// Whether a send waited for the part's bound since the last look.
    reached: bool,
}

impl Counts {
    /// `part`'s count.
    const fn of(&mut self, part: Part) -> &mut Count {
        match part {
            Part::Apps => &mut self.apps,
            Part::Roles => &mut self.roles,
        }
    }
}

impl Whole {
    /// None held, under `bounds`.
    pub(crate) fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            counts: Mutex::new(Counts::default()),
        }
    }

    /// The descriptors held, over all: what the tests read.
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        let counts = locked(&self.counts);
        counts.apps.held + counts.roles.held
    }

    /// The descriptors `holder` holds, over all its connections.
    pub(crate) fn held(&self, holder: &Holder) -> usize {
        locked(&self.counts)
            .by_holder
            .get(holder)
            .copied()
            .unwrap_or(0)
    }

    /// `read` of `holder`'s let go of.
    fn read(&self, holder: &Holder, read: usize) {
        if read == 0 {
            return;
        }
        let mut counts = locked(&self.counts);
        let part = counts.of(Part::of(holder));
        part.held = part.held.saturating_sub(read);
        let left = counts
            .by_holder
            .get(holder)
            .map_or(0, |held| held.saturating_sub(read));
        if left == 0 {
            counts.by_holder.remove(holder);
        } else {
            counts.by_holder.insert(holder.clone(), left);
        }
    }

    /// Whether `more` of `holder`'s may pass within its own bound and its
    /// part's: counted where they may. Its part's bound marked reached
    /// where that alone holds them back; a holder at its own waits by
    /// itself, and the bound on all is put down to no one for it.
    fn admits(&self, holder: &Holder, more: usize) -> bool {
        let part = Part::of(holder);
        let mut counts = locked(&self.counts);
        let held = counts.by_holder.get(holder).copied().unwrap_or(0);
        if part == Part::Apps && held + more > self.bounds.holder {
            return false;
        }
        let count = counts.of(part);
        if count.held + more > self.bounds.of(part) {
            count.reached = true;
            return false;
        }
        count.held += more;
        *counts.by_holder.entry(holder.clone()).or_default() += more;
        true
    }

    /// The parts a send waited for the bound of since this was last asked.
    pub(crate) fn reached(&self) -> Vec<Part> {
        let mut counts = locked(&self.counts);
        [Part::Apps, Part::Roles]
            .into_iter()
            .filter(|part| std::mem::take(&mut counts.of(*part).reached))
            .collect()
    }

    /// Whether `part`'s bound leaves no room for a message's most.
    pub(crate) fn full(&self, part: Part) -> bool {
        locked(&self.counts).of(part).held + UNREAD_DESCRIPTORS > self.bounds.of(part)
    }
}

/// What one client holds of what was passed it, and what waits for it.
#[derive(Default)]
pub(crate) struct Passing {
    /// Its connection, and what all the clients hold: set as it is taken
    /// in ([`super::Clients::insert`]); a client taken in otherwise is
    /// passed whatever is sent it. The connection held weakly: it closes
    /// with the client, as the dispatch lets go of it, but where the
    /// dispatch keeps it for what it holds ([`super::Clients::dispatch`]).
    /// With it, the holder its descriptors count against.
    ledger: OnceLock<Ledger>,
    /// What it holds unread, and what waits.
    state: Mutex<State>,
}

/// A client's place in what all hold.
#[derive(Debug)]
struct Ledger {
    socket: Weak<UnixStream>,
    whole: Arc<Whole>,
    holder: Holder,
}

/// What [`Passing`] keeps under its lock.
#[derive(Default)]
struct State {
    unread: Unread,
    held: VecDeque<Held>,
    /// The sends waiting that other clients asked, by the client that
    /// asked them, each once: none at none. [`ASKED_PASSES`] at most.
    asked: Vec<(ClientId, usize)>,
    /// Whether a send found [`HELD_PASSES`] waiting.
    overflowed: bool,
}

/// A send waiting for a client's reading.
struct Held {
    /// The descriptors it carries.
    descriptors: usize,
    /// The client that asked it of this one, where another did.
    asker: Option<ClientId>,
    send: Later,
}

impl State {
    /// Whether a send `asker` asked may wait: the queue below
    /// [`HELD_PASSES`], all asked below [`ASKED_PASSES`] and `asker`'s
    /// below [`ASKER_PASSES`].
    fn admits_asked(&self, asker: &ClientId) -> bool {
        self.held.len() < HELD_PASSES
            && self.asked.iter().map(|(_, count)| count).sum::<usize>() < ASKED_PASSES
            && self.count_of(asker) < ASKER_PASSES
    }

    /// The sends `asker` asked that wait.
    fn count_of(&self, asker: &ClientId) -> usize {
        self.asked
            .iter()
            .find(|(asking, _)| asking == asker)
            .map_or(0, |(_, count)| *count)
    }

    /// `send` held last, counted by its asker.
    fn hold(&mut self, descriptors: usize, asker: Option<&ClientId>, send: Later) {
        if let Some(asker) = asker {
            match self.asked.iter_mut().find(|(asking, _)| asking == asker) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => self.asked.push((asker.clone(), 1)),
            }
        }
        self.held.push_back(Held {
            descriptors,
            asker: asker.cloned(),
            send,
        });
    }

    /// The first send waiting, taken out and uncounted.
    fn first(&mut self) -> Option<Later> {
        let held = self.held.pop_front()?;
        self.uncount(held.asker.as_ref());
        Some(held.send)
    }

    /// The newest send another client asked let go of, uncounted -- what
    /// it carried closed --: whether one waited.
    fn refuse_asked(&mut self) -> bool {
        let Some(at) = self.held.iter().rposition(|held| held.asker.is_some()) else {
            return false;
        };
        let refused = self.held.remove(at);
        self.uncount(refused.as_ref().and_then(|held| held.asker.as_ref()));
        true
    }

    /// A send `asker` asked waits no longer.
    fn uncount(&mut self, asker: Option<&ClientId>) {
        let Some(asker) = asker else {
            return;
        };
        if let Some(at) = self.asked.iter().position(|(asking, _)| asking == asker)
            && let Some((_, count)) = self.asked.get_mut(at)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.asked.swap_remove(at);
            }
        }
    }
}

impl std::fmt::Debug for Passing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = locked(&self.state);
        formatter
            .debug_struct("Passing")
            .field("unread", &state.unread)
            .field("held", &state.held.len())
            .field("overflowed", &state.overflowed)
            .finish_non_exhaustive()
    }
}

impl Passing {
    /// Nothing passed, nothing waiting, no ledger yet.
    pub(crate) const fn new() -> Self {
        Self {
            ledger: OnceLock::new(),
            state: Mutex::new(State {
                unread: Unread::new(),
                held: VecDeque::new(),
                asked: Vec::new(),
                overflowed: false,
            }),
        }
    }

    /// Its connection, what all hold and the holder it counts against,
    /// set once.
    pub(crate) fn set(&self, socket: &Arc<UnixStream>, whole: Arc<Whole>, holder: Holder) {
        let _first = self.ledger.set(Ledger {
            socket: Arc::downgrade(socket),
            whole,
            holder,
        });
    }

    /// Its connection while it is open, what all hold and its holder.
    fn ledger(&self) -> Option<(Arc<UnixStream>, &Whole, &Holder)> {
        let ledger = self.ledger.get()?;
        Some((ledger.socket.upgrade()?, &ledger.whole, &ledger.holder))
    }

    /// The holder its descriptors count against, once set.
    pub(crate) fn holder(&self) -> Option<&Holder> {
        self.ledger.get().map(|ledger| &ledger.holder)
    }

    /// Whether `descriptors` may be passed now: counted then. Else
    /// `later`'s send is held, in order, for the client's reading -- where
    /// `later` makes one --, and `false`; past [`HELD_PASSES`] held, the
    /// newest send another client asked is refused to make room
    /// ([`Passing::asked`]), and where none waits the client is marked to
    /// be ended, and nothing more held.
    pub(super) fn passes_now(
        &self,
        descriptors: usize,
        later: impl FnOnce() -> Option<Later>,
    ) -> bool {
        self.passed(descriptors, None, later) == Passed::Now
    }

    /// A send of one descriptor that `asker`, another client, asked of
    /// this one -- a source's `send`, for its `receive` --: passed now, or
    /// held as [`Passing::passes_now`] holds while `asker` has fewer than
    /// [`ASKER_PASSES`] waiting and all that ask fewer than
    /// [`ASKED_PASSES`], the queue below [`HELD_PASSES`]; else refused,
    /// `later` never asked, and the client marked for nothing.
    pub(super) fn asked(&self, asker: &ClientId, later: impl FnOnce() -> Option<Later>) -> Passed {
        self.passed(1, Some(asker), later)
    }

    /// [`Passing::passes_now`] and [`Passing::asked`], by whether another
    /// client, `asker`, asked the send.
    fn passed(
        &self,
        descriptors: usize,
        asker: Option<&ClientId>,
        later: impl FnOnce() -> Option<Later>,
    ) -> Passed {
        let Some((_, whole, holder)) = self.ledger() else {
            return Passed::Now;
        };
        let mut guard = locked(&self.state);
        let state = &mut *guard;
        if state.held.is_empty() && admitted(&mut state.unread, whole, holder, descriptors) {
            return Passed::Now;
        }
        match asker {
            Some(asker) if !state.admits_asked(asker) => return Passed::Refused,
            None if state.held.len() >= HELD_PASSES && !state.refuse_asked() => {
                state.overflowed = true;
                return Passed::Refused;
            }
            _ => {}
        }
        if let Some(send) = later() {
            state.hold(descriptors, asker, send);
        }
        Passed::Waits
    }

    /// The sends held that may pass now, in order, taken out and counted:
    /// to be run by the caller, the lock let go.
    pub(crate) fn released(&self) -> Vec<Later> {
        let Some((_, whole, holder)) = self.ledger() else {
            return Vec::new();
        };
        let mut guard = locked(&self.state);
        let state = &mut *guard;
        let mut sends = Vec::new();
        while let Some(held) = state.held.front()
            && admitted(&mut state.unread, whole, holder, held.descriptors)
        {
            sends.extend(state.first());
        }
        sends
    }

    /// What it holds unread, looked at again: let go of where its peer
    /// read all. Asked once the backend wrote everything it held for the
    /// client: what it still holds would be no part of the socket's queue.
    pub(crate) fn looked_at(&self) -> usize {
        let Some((socket, whole, holder)) = self.ledger() else {
            return 0;
        };
        let mut state = locked(&self.state);
        let read = state.unread.read(&*socket).unwrap_or(0);
        whole.read(holder, read);
        state.unread.descriptors()
    }

    /// What it holds unread, as last counted.
    pub(crate) fn unread(&self) -> Unread {
        locked(&self.state).unread
    }

    /// Whether something waits for it.
    pub(crate) fn waiting(&self) -> bool {
        !locked(&self.state).held.is_empty()
    }

    /// Whether more than [`HELD_PASSES`] would have waited.
    pub(crate) fn overflowed(&self) -> bool {
        locked(&self.state).overflowed
    }

    /// What waits for it let go of, its client gone: a send to a client
    /// gone goes nowhere, and what it holds -- a selection's pipe, the
    /// seat's state -- is held no longer.
    pub(crate) fn forget_held(&self) {
        let mut state = locked(&self.state);
        state.held.clear();
        state.asked.clear();
    }
}

/// Whether `descriptors` pass now, against what the client holds unread
/// and what all hold, by the counts alone: counted where they do. The
/// socket is not asked here: what is sent goes into the backend's buffer
/// first, and a socket asked while that holds descriptors not yet written
/// would be found read too soon. It is asked once the client's buffer is
/// written ([`Passing::looked_at`]).
fn admitted(unread: &mut Unread, whole: &Whole, holder: &Holder, descriptors: usize) -> bool {
    if !unread.within(descriptors) || !whole.admits(holder, descriptors) {
        return false;
    }
    unread.passed(descriptors);
    true
}

/// What becomes of a send of one descriptor that `asker` asked of
/// `client` -- a source's `send`, for `asker`'s `receive` --
/// ([`Passing::asked`]): where it is refused, or waits, the caller sends
/// nothing now. A client gone, or taken in otherwise, is passed it, as
/// [`passes_now`] passes it.
pub(crate) fn asked(
    client: Option<Client>,
    asker: &ClientId,
    later: impl FnOnce() -> Option<Later>,
) -> Passed {
    let Some(client) = client else {
        return Passed::Now;
    };
    client
        .get_data::<ClientAccess>()
        .map_or(Passed::Now, |access| access.passing().asked(asker, later))
}

/// Whether a message carrying `descriptors` may be sent `client` -- the
/// client of the object it is an event of -- now: then counted as passed.
/// Else `later`'s send, where it makes one, waits for the client's
/// reading, and `false`: the caller sends nothing now. A client gone, or
/// taken in otherwise, is passed what is sent it: the send goes nowhere,
/// or is no client's of [`super::Clients`].
pub(crate) fn passes_now(
    client: Option<Client>,
    descriptors: usize,
    later: impl FnOnce() -> Option<Later>,
) -> bool {
    let Some(client) = client else {
        return true;
    };
    client
        .get_data::<ClientAccess>()
        .is_none_or(|access| access.passing().passes_now(descriptors, later))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use atomos_syscall::net::{SendFlags, sendmsg};
    use atomos_wayland_protocols::role::ShellRole;
    use atomos_wayland_server::{ClientId, Display};

    use super::{
        ASKED_PASSES, ASKER_PASSES, Bounds, HELD_PASSES, Later, Part, Passed, Passing,
        UNREAD_DESCRIPTORS, Whole,
    };
    use crate::access::{Access, SandboxIdentity};
    use crate::clients::connections::Holder;

    /// The process `pid`, as a holder.
    const fn process(pid: i32) -> Holder {
        Holder::Process(Some(pid))
    }

    /// Bounds small enough to reach: `apps` and `roles` for the parts,
    /// `holder` for an app's holder.
    const fn bounds(apps: usize, roles: usize, holder: usize) -> Bounds {
        Bounds {
            apps,
            roles,
            holder,
        }
    }

    /// `count` descriptors of `/dev/null` written on `socket`, as the
    /// backend writes what a send queued.
    fn written(socket: &UnixStream, count: usize) {
        let null = std::fs::File::open("/dev/null").expect("opened");
        sendmsg(
            socket,
            b"m",
            &vec![null.as_fd(); count],
            SendFlags::DONTWAIT,
        )
        .expect("sent");
    }

    /// Verifies: R22.64. Technique: scenario, boundary. Oracle: unix(7),
    /// `SIOCOUTQ`; the sends run.
    ///
    /// A client that reads nothing is passed a message's worth; the next
    /// send waits, and the one after it behind it, in order, until the
    /// client read; past [`HELD_PASSES`] waiting it is marked to be ended.
    #[test]
    fn a_client_that_reads_nothing_holds_a_message_s_worth_and_the_rest_waits_in_order() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let whole = Arc::new(Whole::new(Bounds::COMPOSITOR));
        let passing = Passing::default();
        passing.set(&ours, Arc::clone(&whole), process(1));
        assert!(passing.passes_now(UNREAD_DESCRIPTORS, || None));
        written(&ours, UNREAD_DESCRIPTORS);
        let order = Arc::new(AtomicUsize::new(0));
        for place in 1..=2 {
            let order = Arc::clone(&order);
            let held = passing.passes_now(1, || {
                Some(Box::new(move || {
                    // Ordering: Relaxed -- the sends run on the test's own thread, in order; only
                    // the count itself is read.
                    assert_eq!(order.fetch_add(1, Ordering::Relaxed) + 1, place);
                }))
            });
            assert!(!held);
        }
        assert!(passing.waiting());
        assert!(passing.released().is_empty(), "nothing read yet");
        let mut byte = [0; 1];
        theirs.read_exact(&mut byte).expect("read");
        assert_eq!(passing.looked_at(), 0);
        for send in passing.released() {
            send();
        }
        // Ordering: Relaxed -- the sends run on the test's own thread, in order; only the count
        // itself is read.
        assert_eq!(order.load(Ordering::Relaxed), 2);
        assert!(!passing.waiting());
        assert_eq!(whole.count(), 2);
        // Past what may wait.
        written(&ours, 1);
        assert!(passing.passes_now(UNREAD_DESCRIPTORS - 2, || None));
        for _ in 0..HELD_PASSES {
            assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        }
        assert!(!passing.overflowed());
        assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        assert!(passing.overflowed());
    }

    /// `N` clients of one display of the test's, told apart: their ids,
    /// which outlive it.
    fn askers<const N: usize>() -> [ClientId; N] {
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let mut handle = display.handle();
        std::array::from_fn(|_| {
            let (theirs, _ours) = UnixStream::pair().expect("a pair");
            handle
                .insert_client(theirs, Arc::new(()))
                .expect("inserted")
                .id()
        })
    }

    /// Verifies: R22.64 (the coordinator's ruling of 2026-12-31: no client
    /// gets another ended). Technique: boundary, state-transition. Oracle:
    /// the documentation of [`Passing::asked`] and [`Passing::passes_now`].
    ///
    /// A client that reads nothing: one asker has [`ASKER_PASSES`] of its
    /// sends waiting and its next refused, never made; all askers together
    /// [`ASKED_PASSES`], a third refused. Released, they count no longer.
    /// The client's own sends past [`HELD_PASSES`] refuse the newest asked
    /// send each -- what it held let go of -- and end the client only once
    /// its own fill the queue; what waits let go of counts no longer.
    #[test]
    fn what_other_clients_ask_waits_by_its_asker_s_share_and_never_ends_the_client() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let passing = Passing::default();
        passing.set(&ours, Arc::new(Whole::new(Bounds::COMPOSITOR)), process(1));
        assert!(passing.passes_now(UNREAD_DESCRIPTORS, || None));
        written(&ours, UNREAD_DESCRIPTORS);
        let held = Arc::new(());
        let send = || {
            let held = Arc::clone(&held);
            Some(Box::new(move || drop(held)) as Later)
        };
        let never = || -> Option<Later> { panic!("a refused send is never made") };
        let [one, two, three] = askers();
        for _ in 0..ASKER_PASSES {
            assert_eq!(passing.asked(&one, send), Passed::Waits);
        }
        assert_eq!(passing.asked(&one, never), Passed::Refused);
        for _ in ASKER_PASSES..ASKED_PASSES {
            assert_eq!(passing.asked(&two, send), Passed::Waits);
        }
        assert_eq!(passing.asked(&three, never), Passed::Refused);
        assert_eq!(Arc::strong_count(&held), 1 + ASKED_PASSES);
        let mut byte = [0; 1];
        theirs.read_exact(&mut byte).expect("read");
        assert_eq!(passing.looked_at(), 0);
        let released = passing.released();
        assert_eq!(released.len(), ASKED_PASSES);
        for send in released {
            send();
        }
        assert!(passing.passes_now(UNREAD_DESCRIPTORS - ASKED_PASSES, || None));
        for _ in 0..ASKER_PASSES {
            assert_eq!(
                passing.asked(&one, send),
                Passed::Waits,
                "released, uncounted"
            );
        }
        for _ in ASKER_PASSES..HELD_PASSES {
            assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        }
        for refused in 1..=ASKER_PASSES {
            assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
            assert_eq!(Arc::strong_count(&held), 1 + ASKER_PASSES - refused);
        }
        assert!(!passing.overflowed(), "ended for no other client's send");
        assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        assert!(passing.overflowed(), "ended for its own");
        passing.forget_held();
        assert_eq!(
            passing.asked(&one, send),
            Passed::Waits,
            "let go of, uncounted"
        );
    }

    /// Verifies: R22.64. Technique: boundary. Oracle: the bound itself.
    ///
    /// Two clients under a bound on all of 300: the first passed 200, the
    /// second's 200 wait and mark the bound reached, though its own
    /// connection holds nothing; once the first read, the second's pass.
    #[test]
    fn the_bound_on_all_holds_a_client_back_that_holds_nothing() {
        let whole = Arc::new(Whole::new(bounds(300, 300, 300)));
        let (first, mut first_peer) = UnixStream::pair().expect("a pair");
        let (second, _second_peer) = UnixStream::pair().expect("a pair");
        let (first, second) = (Arc::new(first), Arc::new(second));
        let (one, other) = (Passing::default(), Passing::default());
        one.set(&first, Arc::clone(&whole), process(1));
        other.set(&second, Arc::clone(&whole), process(2));
        assert!(one.passes_now(200, || None));
        written(&first, 200);
        assert!(!other.passes_now(200, || Some(Box::new(|| {}))));
        assert_eq!(whole.reached(), [Part::Apps]);
        assert!(whole.reached().is_empty(), "told once");
        assert!(whole.full(Part::Apps));
        assert!(!whole.full(Part::Roles));
        assert_eq!(one.looked_at(), 200);
        let mut byte = [0; 1];
        first_peer.read_exact(&mut byte).expect("read");
        assert_eq!(one.looked_at(), 0);
        assert_eq!(other.released().len(), 1);
        assert_eq!(whole.count(), 200);
        assert_eq!(other.unread().descriptors(), 200);
    }

    /// Verifies: R22.64 (the coordinator's ruling of 2026-12-30 16:50:
    /// the bound per holder, served and kept connections together).
    /// Technique: boundary. Oracle: the bound itself.
    ///
    /// One holder over two connections is held to its own bound together:
    /// its second connection's send waits though that connection holds
    /// nothing, and marks no part reached -- the bound on all is put down
    /// to no one for it --; another holder's send passes beside it.
    #[test]
    fn a_holder_s_connections_together_hold_its_bound_and_another_passes_beside() {
        let whole = Arc::new(Whole::new(bounds(1000, 300, 300)));
        let sockets: Vec<_> = (0..3)
            .map(|_| UnixStream::pair().expect("a pair"))
            .map(|(ours, theirs)| (Arc::new(ours), theirs))
            .collect();
        let passings: Vec<Passing> = (0..3).map(|_| Passing::default()).collect();
        for ((socket, _), (passing, pid)) in sockets.iter().zip(passings.iter().zip([1, 1, 2])) {
            passing.set(socket, Arc::clone(&whole), process(pid));
        }
        assert!(passings[0].passes_now(200, || None));
        written(&sockets[0].0, 200);
        assert!(!passings[1].passes_now(200, || Some(Box::new(|| {}))));
        assert!(whole.reached().is_empty(), "its own bound, no part's");
        assert!(passings[2].passes_now(200, || None));
        assert_eq!(whole.held(&process(1)), 200);
        assert_eq!(whole.held(&process(2)), 200);
        // Its first connection read: its second's send passes.
        let mut theirs = sockets[0].1.try_clone().expect("a duplicate");
        let mut byte = [0; 1];
        theirs.read_exact(&mut byte).expect("read");
        assert_eq!(passings[0].looked_at(), 0);
        assert_eq!(passings[1].released().len(), 1);
        assert_eq!(whole.held(&process(1)), 200);
        assert_eq!(whole.count(), 400);
    }

    /// Verifies: R22.64 (the ruling of 2026-12-30 16:50: a hoarder over
    /// several processes of one instance). Technique: partition. Oracle:
    /// [`Holder::of`] -- a sandbox's connection counts against its
    /// instance, whatever its process.
    ///
    /// Two processes of one sandboxed instance hold its one bound
    /// together; the same process unsandboxed is a holder of its own.
    #[test]
    fn the_processes_of_one_sandboxed_instance_hold_one_bound_together() {
        let whole = Whole::new(bounds(1000, 300, 300));
        let identity = SandboxIdentity {
            engine: None,
            app_id: Some("org.example.Hoarder".to_owned()),
            instance_id: Some("1".to_owned()),
        };
        let (one, two) = (
            Holder::of(&Access::Sandboxed(identity.clone()), Some(10)),
            Holder::of(&Access::Sandboxed(identity), Some(11)),
        );
        assert!(whole.admits(&one, 200));
        assert!(!whole.admits(&two, 200), "its instance's bound, together");
        assert!(whole.admits(&process(11), 200));
        assert_eq!(whole.reached(), [] as [Part; 0]);
    }

    /// Verifies: R22.64 (the ruling of 2026-12-30 16:50: room held for the
    /// shell's roles). Technique: partition, boundary. Oracle: the bounds.
    ///
    /// The apps at their part's bound: another app's send waits and marks
    /// the apps' part reached, a role's passes in the roles' part; the
    /// roles at theirs, a role's waits and marks theirs alone.
    #[test]
    fn the_apps_at_their_part_leave_the_roles_theirs() {
        let whole = Whole::new(bounds(400, 300, 300));
        let panel = Holder::Role(ShellRole::ALL[0]);
        assert!(whole.admits(&process(1), 250));
        assert!(!whole.admits(&process(2), 200));
        assert_eq!(whole.reached(), [Part::Apps]);
        assert!(whole.admits(&panel, 300));
        assert!(!whole.admits(&Holder::Role(ShellRole::ALL[1]), 1));
        assert_eq!(whole.reached(), [Part::Roles]);
        assert_eq!(whole.count(), 550);
        whole.read(&panel, 300);
        assert_eq!(whole.held(&panel), 0);
        assert!(whole.admits(&Holder::Role(ShellRole::ALL[1]), 1));
    }

    /// Verifies: R22.64. Technique: scenario. Oracle: the documentation of
    /// [`Passing::forget_held`].
    ///
    /// What waits for a client gone is let go of: nothing waits, nothing
    /// is released, and what each send held -- here a count shared with
    /// the test -- is dropped.
    #[test]
    fn what_waits_for_a_client_gone_is_let_go_of() {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let passing = Passing::default();
        passing.set(&ours, Arc::new(Whole::new(Bounds::COMPOSITOR)), process(1));
        assert!(passing.passes_now(UNREAD_DESCRIPTORS, || None));
        written(&ours, UNREAD_DESCRIPTORS);
        let held = Arc::new(());
        for _ in 0..2 {
            let held = Arc::clone(&held);
            assert!(!passing.passes_now(1, || Some(Box::new(move || drop(held)))));
        }
        assert_eq!(Arc::strong_count(&held), 3);
        passing.forget_held();
        assert!(!passing.waiting());
        assert!(passing.released().is_empty());
        assert_eq!(Arc::strong_count(&held), 1, "what the sends held dropped");
    }

    /// Verifies: R22.64. Technique: partition. Oracle: the documentation
    /// of [`Passing::passes_now`] and [`super::passes_now`].
    ///
    /// A send held whose `later` makes none waits nowhere: nothing is held
    /// for it. A send to an object of no client -- its client gone -- is
    /// passed: it goes nowhere. What a client's passing holds is told by
    /// its debug form, counts alone.
    #[test]
    fn a_send_that_makes_no_later_one_waits_nowhere_and_one_of_no_client_passes() {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let passing = Passing::default();
        passing.set(&ours, Arc::new(Whole::new(Bounds::COMPOSITOR)), process(1));
        assert!(passing.passes_now(UNREAD_DESCRIPTORS, || None));
        written(&ours, UNREAD_DESCRIPTORS);
        assert!(!passing.passes_now(1, || None));
        assert!(!passing.waiting(), "nothing held");
        assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        assert_eq!(
            format!("{passing:?}"),
            "Passing { unread: Unread { descriptors: 253 }, held: 1, overflowed: false, .. }"
        );
        assert!(super::passes_now(None, 1, || None));
    }

    /// Verifies: R22.64. Technique: partition. Oracle: the documentation
    /// of [`Passing`].
    ///
    /// A client taken in without a ledger is passed whatever is sent it,
    /// and has nothing to look at or release.
    #[test]
    fn a_client_without_a_ledger_is_passed_whatever_is_sent_it() {
        let passing = Passing::default();
        assert!(passing.passes_now(UNREAD_DESCRIPTORS + 1, || None));
        assert!(passing.released().is_empty());
        assert_eq!(passing.looked_at(), 0);
        assert!(!passing.waiting());
    }

    mod properties {
        use std::collections::HashMap;

        use atomos_wayland_protocols::role::ShellRole;
        use proptest::prelude::*;

        use super::{bounds, process};
        use crate::clients::connections::Holder;
        use crate::clients::passing::{Part, Whole};

        /// A holder: one of a few processes or roles, so that each reaches
        /// its bound.
        fn holder() -> impl Strategy<Value = Holder> {
            prop_oneof![
                (0i32..6).prop_map(process),
                (0usize..3).prop_map(|index| Holder::Role(ShellRole::ALL[index])),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: R22.64. Technique: property, state-transition.
            /// Oracle: invariant -- a model of the counts.
            ///
            /// Whatever is passed and read, in whatever order, no holder of
            /// an app's holds past its bound, no part past its own, each
            /// count is what was admitted less what was read, and a part is
            /// marked reached only by a send its own bound held back.
            #[test]
            fn no_interleaving_takes_a_holder_or_a_part_past_its_bound(
                steps in prop::collection::vec((holder(), 1usize..120, prop::bool::weighted(0.7)), 0..400),
            ) {
                let (apps, roles, each) = (500, 200, 150);
                let whole = Whole::new(bounds(apps, roles, each));
                let mut model: HashMap<Holder, usize> = HashMap::new();
                for (holder, count, passing) in steps {
                    let part = Part::of(&holder);
                    let in_part = |model: &HashMap<Holder, usize>| -> usize {
                        model.iter().filter(|(held, _)| Part::of(held) == part).map(|(_, count)| count).sum()
                    };
                    let held = model.get(&holder).copied().unwrap_or(0);
                    if passing {
                        let own = part == Part::Apps && held + count > each;
                        let full = in_part(&model) + count > if part == Part::Apps { apps } else { roles };
                        let admitted = whole.admits(&holder, count);
                        prop_assert_eq!(admitted, !own && !full);
                        let reached = whole.reached();
                        prop_assert_eq!(reached == [part], !own && full);
                        if admitted {
                            *model.entry(holder.clone()).or_default() += count;
                        }
                    } else {
                        let read = count.min(held);
                        whole.read(&holder, read);
                        if let Some(left) = model.get_mut(&holder) {
                            *left -= read;
                        }
                    }
                    for (held, count) in &model {
                        prop_assert_eq!(whole.held(held), *count);
                        if Part::of(held) == Part::Apps {
                            prop_assert!(*count <= each);
                        }
                    }
                    let (in_apps, in_roles): (usize, usize) = model.iter().fold((0, 0), |(a, r), (held, count)| {
                        if Part::of(held) == Part::Apps { (a + count, r) } else { (a, r + count) }
                    });
                    prop_assert!(in_apps <= apps && in_roles <= roles);
                    prop_assert_eq!(whole.count(), in_apps + in_roles);
                }
            }
        }
    }
}
