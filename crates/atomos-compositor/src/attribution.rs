// SPDX-License-Identifier: GPL-3.0-or-later

//! Whom a session's frames are for (the diagnostics standard, decision
//! 0256): every frame a head dispatches -- drawn, or found to change
//! nothing on its screen -- attributed to what wanted it, and said once an
//! interval as one debug line, `frames attributed to whom they are for`
//! (decision 0352: its text a constant, what it counts in its fields), so
//! that a desktop that draws with nobody at it names who draws and why,
//! from its diagnostic record (roadmap M22.426). `ATOMOS_INTERVAL_US` is
//! the interval's length, `ATOMOS_FRAMES_DRAWN` and
//! `ATOMOS_FRAMES_UNCHANGED` the frames, each `ATOMOS_COMPOSITOR_` field
//! the compositor's own frames of one cause, and each `ATOMOS_FRAME_SOURCE`
//! one surface ([`Counted::word`]), personal detail: the surface, whether
//! it was seen, its commits, its frames by cause and outcome, the bytes
//! read from its buffers (`read=`), and last its client by who named it. No
//! title and nothing a client shows is said; a desktop at rest says none.
//! A surface gone in the interval is said in its client's one line of
//! surfaces gone, and an entry says at most [`SOURCES`] sources, those with
//! most frames, the rest counted in `ATOMOS_FRAME_SOURCES_LEFT_OUT`: what
//! the interval keeps is bounded by the surfaces alive and the clients,
//! however many surfaces a client makes and destroys in it.
//! Where frames are drawn with nobody at the machine, the surface with the
//! most frames is the one that draws.
//!
//! **What wants a frame.** A client's surface, by a commit that changed
//! what it shows -- a buffer, its damage, its layout -- ([`Cause::Damage`]),
//! or by asking only for a frame callback, which the frame of the primary
//! head answers ([`Cause::Callback`]); and the compositor itself: the
//! pointer drawn into the frame, moved or given another image
//! ([`Cause::Pointer`]), an animation of its own ([`Cause::Animation`]), or
//! any other change of its scene -- a window placed, raised or focused --
//! ([`Cause::Scene`]), the cause of a frame drawn for nothing else. A
//! surface's damage is attributed to each head's next frame, every head
//! drawing it on its own; its callbacks to the primary head's frame, the
//! one that answers them. A frame that took a surface's damage is that
//! surface's, its callbacks with it. So is a changed pointer each head's
//! next frame's.
//!
//! **What is said.** For each surface, its client by who named it
//! ([`ClientName`]: the role of the shell's it was granted, the id its
//! sandbox gave it, or the application's id its window claims, each under
//! its own word, a name another gave quoted whole), the surface
//! by its role and its protocol object, whether any of it was
//! seen on the primary output -- the one whose occlusion the desktop
//! reckons -- at a frame it was counted for, how many times it committed and
//! the frames drawn and found unchanged for each cause; and the
//! compositor's own frames by cause. Never a window's title, never a pixel
//! or a text of a client's. The counts are reckoned from the first frame
//! or commit after the last entry, and said at [`INTERVAL_US`] after it:
//! an interval with no frame and no commit says nothing, and its deadline
//! wakes nobody -- a desktop at rest writes no entry and stays asleep.
//! What was counted when the session stops in order is said then; a
//! session that ends by an error says nothing more.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Write as _;

use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Personal};
use atomos_wayland::naming::ClientName;

/// How long an entry's interval runs from its first frame or commit:
/// ten seconds, so that a frame a second -- a clock's seconds, a graph's
/// sampling -- is told from one a refresh, and an entry is written at most
/// six times a minute while anything draws.
pub const INTERVAL_US: i64 = 10_000_000;

/// The interval's length, in microseconds.
const INTERVAL: FieldName = FieldName::new("ATOMOS_INTERVAL_US");

/// The frames the heads drew in the interval.
const DRAWN: FieldName = FieldName::new("ATOMOS_FRAMES_DRAWN");

/// The frames the heads dispatched and found to change nothing on their
/// screens.
const UNCHANGED: FieldName = FieldName::new("ATOMOS_FRAMES_UNCHANGED");

/// The prefix of each field the compositor's own frames are said in, by
/// cause: `ATOMOS_COMPOSITOR_POINTER` and so on.
const COMPOSITOR: FieldName = FieldName::new("ATOMOS_COMPOSITOR_");

/// One source's line, one for each surface counted: the surface and its
/// counts, as [`Counted::word`] writes them.
const SOURCE: FieldName = FieldName::new("ATOMOS_FRAME_SOURCE");

/// The sources an entry left out past [`SOURCES`], where it left any.
const LEFT_OUT: FieldName = FieldName::new("ATOMOS_FRAME_SOURCES_LEFT_OUT");

/// The most sources one entry says, and the most clients whose surfaces
/// gone an interval keeps apart: those with most frames said, the rest
/// only counted ([`Summary::left_out`]). A client that makes and destroys
/// surfaces in a loop adds none: each gone surface folds into its
/// client's one line ([`Attribution::forget`]).
pub const SOURCES: usize = 64;

/// Why a frame was wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// A surface's commit changed what it shows.
    Damage,
    /// A surface asked only for a frame callback.
    Callback,
    /// The pointer, drawn into the frame, moved or took another image.
    Pointer,
    /// An animation of the compositor's own.
    Animation,
    /// Another change of the compositor's scene.
    Scene,
}

impl Cause {
    /// The causes of the compositor's own frames, in the order said.
    pub const OWN: [Self; 3] = [Self::Pointer, Self::Animation, Self::Scene];

    /// The cause's word, as an entry says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Damage => "damage",
            Self::Callback => "callback",
            Self::Pointer => "pointer",
            Self::Animation => "animation",
            Self::Scene => "scene",
        }
    }
}

/// What a frame dispatched came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Drawn and committed to its head.
    Drawn,
    /// Found to change nothing its head shows: nothing committed.
    Unchanged,
}

/// A surface as an entry names it: its client, by who named it
/// ([`ClientName`]), and the surface itself, by its role and its protocol
/// object. No title.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Surface {
    /// Its client.
    pub client: ClientName,
    /// The surface: its role and its object, `xdg_toplevel wl_surface@12`.
    pub surface: String,
}

/// A surface's counts in an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Its commits.
    pub commits: u64,
    /// Frames drawn for its damage.
    pub damage_drawn: u64,
    /// Frames that took its damage and changed nothing shown.
    pub damage_unchanged: u64,
    /// Frames drawn that answered its callbacks, for nothing it changed.
    pub callback_drawn: u64,
    /// Frames dispatched for its callbacks that changed nothing shown.
    pub callback_unchanged: u64,
    /// The bytes read from its buffers into its textures: none of a
    /// buffer sampled where it lies.
    pub read: u64,
}

impl Counts {
    /// The frames counted for it, whatever their cause and outcome.
    #[must_use]
    pub const fn frames(&self) -> u64 {
        self.damage_drawn + self.damage_unchanged + self.callback_drawn + self.callback_unchanged
    }

    /// `other`'s counts added to these.
    const fn add(&mut self, other: &Self) {
        self.commits = self.commits.saturating_add(other.commits);
        self.damage_drawn = self.damage_drawn.saturating_add(other.damage_drawn);
        self.damage_unchanged = self.damage_unchanged.saturating_add(other.damage_unchanged);
        self.callback_drawn = self.callback_drawn.saturating_add(other.callback_drawn);
        self.callback_unchanged = self
            .callback_unchanged
            .saturating_add(other.callback_unchanged);
        self.read = self.read.saturating_add(other.read);
    }
}

/// One surface's line of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// The surface.
    pub surface: Surface,
    /// Whether any of it was seen on the primary output at a frame that
    /// counted it.
    pub seen: bool,
    /// Its counts.
    pub counts: Counts,
}

impl Counted {
    /// The line as the field `ATOMOS_FRAME_SOURCE` carries it: its words, each
    /// `name=value` and separated by a space -- the surface, the space
    /// between its role and its object written `_`, whether it was seen,
    /// its commits, each cause's counts by the cause's word and the bytes
    /// read from its buffers -- and its
    /// client last, under the word of who named it ([`ClientName`]): a
    /// name another gave is one quoted value, which may hold spaces, so
    /// that the line's rest after its last count is the client's word
    /// whatever the name.
    #[must_use]
    pub fn word(&self) -> String {
        let counts = &self.counts;
        let (damage, callback) = (Cause::Damage.word(), Cause::Callback.word());
        format!(
            "surface={} seen={} commits={} {damage}-drawn={} {damage}-unchanged={} \
             {callback}-drawn={} {callback}-unchanged={} read={} {}",
            spaceless(&self.surface.surface),
            u8::from(self.seen),
            counts.commits,
            counts.damage_drawn,
            counts.damage_unchanged,
            counts.callback_drawn,
            counts.callback_unchanged,
            counts.read,
            self.surface.client
        )
    }
}

/// The compositor's own `text` -- a surface's role and object -- with each
/// white space as `_`: a value of a word of [`SOURCE`].
fn spaceless(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_whitespace() {
                '_'
            } else {
                character
            }
        })
        .collect()
}

/// One interval's attribution, as an entry says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// How long the interval ran, in microseconds.
    pub interval_us: i64,
    /// The frames drawn.
    pub drawn: u64,
    /// The frames found to change nothing.
    pub unchanged: u64,
    /// Each surface counted, by client and surface -- the surfaces of a
    /// client gone in the interval as one, "`n` surfaces gone" --, at most
    /// [`SOURCES`] of them.
    pub surfaces: Vec<Counted>,
    /// The sources counted and not said, past [`SOURCES`]: those with
    /// fewest frames.
    pub left_out: u64,
    /// The compositor's own frames drawn, by cause ([`Cause::OWN`]).
    pub own: BTreeMap<Cause, u64>,
}

impl Summary {
    /// The entry's message: the frames, and who they were for, the
    /// sources with most frames first.
    #[must_use]
    pub fn said(&self) -> String {
        #[expect(
            clippy::cast_precision_loss,
            reason = "an interval of seconds is far below f64's exact integers"
        )]
        let seconds = self.interval_us as f64 / 1e6;
        let mut said = format!(
            "frames in {seconds:.1} s: {} drawn, {} found to change nothing",
            self.drawn, self.unchanged
        );
        let mut surfaces: Vec<&Counted> = self.surfaces.iter().collect();
        surfaces.sort_by_key(|counted| std::cmp::Reverse(counted.counts.frames()));
        for counted in surfaces {
            let counts = &counted.counts;
            let _ = write!(
                said,
                "; {} {} ({}): {} commits, for its damage {} drawn and {} unchanged, \
                 for its frame callbacks {} drawn and {} unchanged, {} bytes read",
                counted.surface.client,
                counted.surface.surface,
                if counted.seen { "seen" } else { "not seen" },
                counts.commits,
                counts.damage_drawn,
                counts.damage_unchanged,
                counts.callback_drawn,
                counts.callback_unchanged,
                counts.read
            );
        }
        let own: Vec<String> = Cause::OWN
            .iter()
            .filter_map(|cause| {
                let frames = self.own.get(cause).copied().unwrap_or(0);
                (frames > 0).then(|| format!("{frames} for its {}", cause.word()))
            })
            .collect();
        if !own.is_empty() {
            let _ = write!(said, "; the compositor's own: {}", own.join(", "));
        }
        if self.left_out > 0 {
            let _ = write!(said, "; {} sources more not said", self.left_out);
        }
        said
    }

    /// The entry's fields: the interval, the frames, the compositor's own
    /// by cause -- counts, technical -- and a line for each surface
    /// ([`Counted::word`]), which names the client a person ran: personal
    /// detail (decision 0352, the class by the field's name); and the
    /// sources left out, a count, where any were.
    #[must_use]
    pub fn fields(&self) -> Vec<Field> {
        let mut fields = vec![
            Field::new(INTERVAL, &self.interval_us),
            Field::new(DRAWN, &self.drawn),
            Field::new(UNCHANGED, &self.unchanged),
        ];
        for cause in Cause::OWN {
            fields.push(Field::new(
                FieldName::derived(&COMPOSITOR, cause.word()),
                &self.own.get(&cause).copied().unwrap_or(0),
            ));
        }
        fields.extend(
            self.surfaces
                .iter()
                .map(|counted| Field::new(SOURCE, &Personal(counted.word().as_str()))),
        );
        if self.left_out > 0 {
            fields.push(Field::new(LEFT_OUT, &self.left_out));
        }
        fields
    }
}

/// What a surface committed that its next frames answer.
#[derive(Debug, Clone)]
struct Pending {
    /// What names its surface: kept with it, so that a frame of the next
    /// interval that answers it counts it there.
    surface: Surface,
    /// The change its last damage was, of the attribution's count; none,
    /// zero.
    damage: u64,
    /// Whether it asked for a frame callback the primary head did not
    /// answer yet.
    callback: bool,
}

/// A surface's counts in the interval, with what names it and whether it
/// was seen.
#[derive(Debug)]
struct Tally {
    surface: Surface,
    seen: bool,
    counts: Counts,
}

/// The surfaces of one client counted in the interval and gone: how many,
/// whether any was seen, and their counts together.
#[derive(Debug)]
struct Gone {
    surfaces: u64,
    seen: bool,
    counts: Counts,
}

/// The attribution of a session's frames, the surfaces keyed by `K`: their
/// protocol objects in the compositor, anything a test names them by in
/// its tests.
#[derive(Debug)]
pub struct Attribution<K> {
    /// When the interval counted began, where it did.
    since_us: Option<i64>,
    /// When the interval counted its last frame or commit: it ends no
    /// earlier, whatever time it is said to end at.
    latest_us: i64,
    /// What each surface committed that no frame answered yet.
    pending: BTreeMap<K, Pending>,
    /// Each surface counted in the interval and alive: one gone is
    /// folded into its client's line of `gone`.
    tallies: BTreeMap<K, Tally>,
    /// The surfaces counted in the interval and gone, one line for each
    /// client, at most [`SOURCES`] clients: bounded by the clients, not
    /// by the surfaces a client made and destroyed.
    gone: BTreeMap<ClientName, Gone>,
    /// The gone surfaces of clients past [`SOURCES`] in the interval,
    /// counted only.
    left_out: u64,
    /// What named each surface at its last count, until it is gone: a
    /// buffer read at a frame of an interval after its commit's is counted
    /// under it.
    names: BTreeMap<K, Surface>,
    /// The changes counted so far -- a surface's damage, the pointer's
    /// move --, the last one's number: each head's frame takes what came
    /// after its last.
    changes: u64,
    /// The change each head's last frame took everything up to, by the
    /// head's index: the heads of the last layout ([`Self::laid_out`]) --
    /// the primary one, 0, from the start -- and any that dispatched a
    /// frame since. What every one of them took is pending no more.
    heads: BTreeMap<usize, u64>,
    /// The change the pointer's last move was; none, zero.
    pointer: u64,
    own: BTreeMap<Cause, u64>,
    drawn: u64,
    unchanged: u64,
}

impl<K> Default for Attribution<K> {
    fn default() -> Self {
        Self {
            since_us: None,
            latest_us: i64::MIN,
            pending: BTreeMap::new(),
            tallies: BTreeMap::new(),
            gone: BTreeMap::new(),
            left_out: 0,
            names: BTreeMap::new(),
            changes: 0,
            // The primary head is always there, whether or not it drew yet.
            heads: BTreeMap::from([(0, 0)]),
            pointer: 0,
            own: BTreeMap::new(),
            drawn: 0,
            unchanged: 0,
        }
    }
}

impl<K: Ord + Clone> Attribution<K> {
    /// Nothing counted, nothing pending.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The interval counted from `now_us`, where none runs; `now_us` its
    /// latest count.
    fn begin(&mut self, now_us: i64) {
        if self.since_us.is_none() {
            self.since_us = Some(now_us);
        }
        self.latest_us = self.latest_us.max(now_us);
    }

    /// The surface `key` committed at `now_us`: what it shows changed
    /// where `changed`, and it asked for a frame callback where
    /// `callback`. `describe` names it, asked once an interval.
    pub fn committed(
        &mut self,
        key: &K,
        describe: impl FnOnce() -> Surface,
        changed: bool,
        callback: bool,
        now_us: i64,
    ) {
        self.begin(now_us);
        let pending = self.pending.get(key).map(|pending| &pending.surface);
        let tally = self.tallies.entry(key.clone()).or_insert_with(|| Tally {
            surface: pending.cloned().unwrap_or_else(describe),
            seen: false,
            counts: Counts::default(),
        });
        tally.counts.commits += 1;
        if self.names.get(key) != Some(&tally.surface) {
            self.names.insert(key.clone(), tally.surface.clone());
        }
        if changed || callback {
            let surface = &tally.surface;
            let pending = self.pending.entry(key.clone()).or_insert_with(|| Pending {
                surface: surface.clone(),
                damage: 0,
                callback: false,
            });
            if changed {
                self.changes = self.changes.saturating_add(1);
                pending.damage = self.changes;
            }
            pending.callback |= callback;
        }
    }

    /// The pointer, drawn into the frame, moved or took another image.
    pub const fn pointer_changed(&mut self) {
        self.changes = self.changes.saturating_add(1);
        self.pointer = self.changes;
    }

    /// The heads laid out anew, `count` of them: an index of before names
    /// another head now, or none, so each is held to have taken every
    /// change so far -- a layout's frames draw each head whole, and are
    /// the compositor's scene -- and nothing waits for a head that is
    /// gone. What still waits is the callbacks no primary frame answered.
    pub fn laid_out(&mut self, count: usize) {
        let changes = self.changes;
        self.heads = (0..count.max(1)).map(|head| (head, changes)).collect();
        self.pending.retain(|_, pending| {
            pending.damage = 0;
            pending.callback
        });
    }

    /// The surface `key` is gone: no frame will show what it committed,
    /// so nothing of it waits for one. What it was counted for in the
    /// interval is said with the interval, folded into its client's line
    /// of surfaces gone: nothing of it is kept by its key.
    pub fn forget(&mut self, key: &K) {
        self.pending.remove(key);
        self.names.remove(key);
        let Some(tally) = self.tallies.remove(key) else {
            return;
        };
        let room = self.gone.len() < SOURCES;
        match self.gone.entry(tally.surface.client) {
            Entry::Occupied(mut held) => {
                let held = held.get_mut();
                held.surfaces = held.surfaces.saturating_add(1);
                held.seen |= tally.seen;
                held.counts.add(&tally.counts);
            }
            Entry::Vacant(place) if room => {
                place.insert(Gone {
                    surfaces: 1,
                    seen: tally.seen,
                    counts: tally.counts,
                });
            }
            Entry::Vacant(_) => self.left_out = self.left_out.saturating_add(1),
        }
    }

    /// How many lines the interval holds so far: a surface alive counted,
    /// or a client's surfaces gone.
    #[must_use]
    pub fn tallied(&self) -> usize {
        self.tallies.len() + self.gone.len()
    }

    /// `bytes` read from the buffer the surface `key` committed, at
    /// `now_us`: counted under the name it was last counted by, where it
    /// was -- a surface never counted committed nothing to read.
    pub fn read(&mut self, key: &K, bytes: u64, now_us: i64) {
        let Some(surface) = self.names.get(key) else {
            return;
        };
        let tally = self.tallies.entry(key.clone()).or_insert_with(|| Tally {
            surface: surface.clone(),
            seen: false,
            counts: Counts::default(),
        });
        tally.counts.read = tally.counts.read.saturating_add(bytes);
        self.begin(now_us);
    }

    /// How many surfaces wait for a frame: whose damage a head has not
    /// drawn yet, or whose callback no primary frame answered.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.pending.len()
    }

    /// A frame of the head at index `head` -- 0 the primary one --
    /// dispatched at `now_us`, which came to `outcome`, while the
    /// compositor's own animation ran where `animating`: what was pending
    /// for it attributed to it, as the module says, and whether each
    /// surface it was counted for was seen, by `seen`.
    pub fn frame(
        &mut self,
        head: usize,
        outcome: Outcome,
        animating: bool,
        seen: impl Fn(&K) -> bool,
        now_us: i64,
    ) {
        self.begin(now_us);
        let primary = head == 0;
        let drawn = outcome == Outcome::Drawn;
        if drawn {
            self.drawn += 1;
        } else {
            self.unchanged += 1;
        }
        let taken = self.heads.insert(head, self.changes).unwrap_or(0);
        // What every head took is pending for none.
        let all_took = self.heads.values().copied().min().unwrap_or(0);
        let mut clients = false;
        self.pending.retain(|key, pending| {
            let cause = if pending.damage > taken {
                Some(Cause::Damage)
            } else if primary && pending.callback {
                Some(Cause::Callback)
            } else {
                None
            };
            if let Some(cause) = cause {
                let tally = self.tallies.entry(key.clone()).or_insert_with(|| Tally {
                    surface: pending.surface.clone(),
                    seen: false,
                    counts: Counts::default(),
                });
                let counts = &mut tally.counts;
                let counter = match (cause, drawn) {
                    (Cause::Damage, true) => &mut counts.damage_drawn,
                    (Cause::Damage, false) => &mut counts.damage_unchanged,
                    (_, true) => &mut counts.callback_drawn,
                    (_, false) => &mut counts.callback_unchanged,
                };
                *counter += 1;
                clients |= cause == Cause::Damage;
                tally.seen |= seen(key);
            }
            if primary || cause == Some(Cause::Damage) {
                pending.callback = false;
            }
            pending.callback || pending.damage > all_took
        });
        if drawn {
            let mut own = Vec::new();
            if self.pointer > taken {
                own.push(Cause::Pointer);
            }
            if animating {
                own.push(Cause::Animation);
            }
            if own.is_empty() && !clients {
                own.push(Cause::Scene);
            }
            for cause in own {
                *self.own.entry(cause).or_default() += 1;
            }
        }
    }

    /// When the interval counted is to be said, where one runs.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.since_us.map(|since| since.saturating_add(INTERVAL_US))
    }

    /// The interval's summary where it is due at `now_us`, taken: the
    /// counts start again from the next frame or commit; what is pending
    /// stays, for the frame that answers it.
    pub fn take_due(&mut self, now_us: i64) -> Option<Summary> {
        self.deadline()
            .filter(|due| *due <= now_us)
            .and_then(|_| self.take(now_us))
    }

    /// The interval's summary at `now_us`, taken whether due or not -- as
    /// the session stops --; none where nothing was counted. It ends at
    /// `now_us` or at its last count, the later: a time from another clock's
    /// reading, or from before the interval's first count -- a session's last
    /// client dispatch where none came since -- never makes it negative.
    pub fn take(&mut self, now_us: i64) -> Option<Summary> {
        let since = self.since_us.take()?;
        let ends_us = now_us.max(std::mem::replace(&mut self.latest_us, i64::MIN));
        let alive = std::mem::take(&mut self.tallies)
            .into_values()
            .map(|tally| Counted {
                surface: tally.surface,
                seen: tally.seen,
                counts: tally.counts,
            });
        let gone = std::mem::take(&mut self.gone)
            .into_iter()
            .map(|(client, gone)| Counted {
                surface: Surface {
                    client,
                    surface: if gone.surfaces == 1 {
                        "1 surface gone".to_owned()
                    } else {
                        format!("{} surfaces gone", gone.surfaces)
                    },
                },
                seen: gone.seen,
                counts: gone.counts,
            });
        let mut surfaces: Vec<Counted> = alive.chain(gone).collect();
        let mut left_out = std::mem::take(&mut self.left_out);
        if surfaces.len() > SOURCES {
            // Those with most frames are said, the rest counted.
            surfaces.sort_by(|one, other| {
                other
                    .counts
                    .frames()
                    .cmp(&one.counts.frames())
                    .then_with(|| one.surface.cmp(&other.surface))
            });
            let past = surfaces.split_off(SOURCES);
            left_out = left_out.saturating_add(u64::try_from(past.len()).unwrap_or(u64::MAX));
        }
        surfaces.sort_by(|one, other| one.surface.cmp(&other.surface));
        Some(Summary {
            interval_us: ends_us.saturating_sub(since),
            drawn: std::mem::take(&mut self.drawn),
            unchanged: std::mem::take(&mut self.unchanged),
            surfaces,
            left_out,
            own: std::mem::take(&mut self.own),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use atomos_wayland::naming::{ClientName, ForeignName};
    use atomos_wayland_protocols::role::ShellRole;
    use proptest::prelude::*;

    use super::{
        Attribution, Cause, Counted, Counts, INTERVAL_US, Outcome, SOURCES, Summary, Surface,
    };

    /// A surface of the app that claims `client`, a toplevel of the object
    /// `id`.
    fn named(client: &str, id: u32) -> Surface {
        Surface {
            client: ClientName::Claimed(ForeignName::new(client)),
            surface: format!("xdg_toplevel wl_surface@{id}"),
        }
    }

    /// A surface of the part of the shell in `role`, a toplevel of the
    /// object `id`.
    fn of_role(role: ShellRole, id: u32) -> Surface {
        Surface {
            client: ClientName::Role(role),
            surface: format!("xdg_toplevel wl_surface@{id}"),
        }
    }

    /// Verifies: M22.426. Technique: boundary value analysis. Oracle:
    /// specification (an interval's length is never negative; the stop of a
    /// headless compositor no client ever reached ended its interval at the
    /// last dispatch, 0, and said -18845.2 s).
    #[test]
    fn an_interval_taken_at_a_time_before_its_last_count_ends_at_that_count() {
        let mut attribution: Attribution<u32> = Attribution::new();
        attribution.frame(0, Outcome::Drawn, false, |_| false, 18_845_000_000);
        attribution.frame(0, Outcome::Drawn, false, |_| false, 18_845_500_000);
        let summary = attribution.take(0).expect("an interval counted");
        assert_eq!(summary.interval_us, 500_000);
        // The next interval counts from its own first count alone.
        attribution.frame(0, Outcome::Drawn, false, |_| false, 18_846_000_000);
        let next = attribution.take(18_846_250_000).expect("counted");
        assert_eq!(next.interval_us, 250_000);
    }

    /// Verifies: M22.426. Technique: scenario. Oracle: specification.
    #[test]
    fn a_frame_is_attributed_to_the_damage_that_wanted_it_and_a_callback_to_the_primary_head() {
        let mut attribution = Attribution::new();
        // The monitor draws; the clock only asks for a callback.
        attribution.committed(&1, || named("monitor", 1), true, true, 1_000);
        attribution.committed(&2, || named("clock", 2), false, true, 1_500);
        // A second head's frame takes the damage, and answers no callback:
        // the monitor's, which the damage takes with it.
        attribution.frame(1, Outcome::Drawn, false, |_| false, 2_000);
        // The primary head's frame takes the damage too, and changes
        // nothing: the clock's callback, and the monitor's damage.
        attribution.frame(0, Outcome::Unchanged, false, |key| *key == 2, 3_000);
        // Nothing is pending: a frame now is the compositor's own scene.
        attribution.frame(0, Outcome::Drawn, false, |_| true, 4_000);
        let summary = attribution.take(11_000).expect("an interval counted");
        assert_eq!(summary.interval_us, 10_000);
        assert_eq!((summary.drawn, summary.unchanged), (2, 1));
        assert_eq!(
            summary.surfaces,
            [
                Counted {
                    surface: named("clock", 2),
                    seen: true,
                    counts: Counts {
                        commits: 1,
                        callback_unchanged: 1,
                        ..Counts::default()
                    },
                },
                Counted {
                    surface: named("monitor", 1),
                    seen: false,
                    counts: Counts {
                        commits: 1,
                        damage_drawn: 1,
                        damage_unchanged: 1,
                        ..Counts::default()
                    },
                },
            ]
        );
        assert_eq!(summary.own, BTreeMap::from([(Cause::Scene, 1)]));
        // Taken, nothing is counted until the next frame or commit.
        assert_eq!(attribution.take(12_000), None);
        assert_eq!(attribution.deadline(), None);
    }

    /// Verifies: M22.426. Technique: scenario. Oracle: specification.
    #[test]
    fn the_compositor_s_own_frames_are_the_pointer_s_an_animation_s_or_its_scene_s() {
        let mut attribution: Attribution<u32> = Attribution::new();
        attribution.pointer_changed();
        attribution.frame(0, Outcome::Drawn, true, |_| true, 0);
        // The pointer was answered: the next is the animation's alone.
        attribution.frame(0, Outcome::Drawn, true, |_| true, 16_000);
        // A client's damage is no scene of the compositor's.
        attribution.committed(&7, || named("files", 7), true, false, 20_000);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 32_000);
        // A frame that changed nothing is nobody's own.
        attribution.frame(0, Outcome::Unchanged, false, |_| true, 48_000);
        let summary = attribution.take(50_000).expect("counted");
        assert_eq!(
            summary.own,
            BTreeMap::from([(Cause::Pointer, 1), (Cause::Animation, 2)])
        );
        assert_eq!((summary.drawn, summary.unchanged), (3, 1));
    }

    /// Verifies: M22.426. Technique: boundary. Oracle: specification.
    #[test]
    fn an_interval_is_said_at_its_end_and_not_before_and_a_rest_has_none() {
        let mut attribution: Attribution<u32> = Attribution::new();
        assert_eq!(attribution.deadline(), None);
        attribution.committed(&3, || named("clocks", 3), false, true, 5_000);
        assert_eq!(attribution.deadline(), Some(5_000 + INTERVAL_US));
        assert_eq!(attribution.take_due(5_000 + INTERVAL_US - 1), None);
        let due = attribution.take_due(5_000 + INTERVAL_US).expect("due");
        assert_eq!(due.interval_us, INTERVAL_US);
        assert_eq!(due.surfaces[0].counts.commits, 1);
        // Its callback is still pending: the next frame answers it, begins
        // the next interval and is counted for it there, though it
        // committed in the interval before.
        assert_eq!(attribution.deadline(), None);
        attribution.frame(0, Outcome::Unchanged, false, |_| false, 20_000_000);
        assert_eq!(attribution.deadline(), Some(20_000_000 + INTERVAL_US));
        let next = attribution.take(20_000_001).expect("counted");
        assert_eq!(next.unchanged, 1);
        assert_eq!(
            next.surfaces,
            [Counted {
                surface: named("clocks", 3),
                seen: false,
                counts: Counts {
                    callback_unchanged: 1,
                    ..Counts::default()
                },
            }]
        );
    }

    /// Verifies: M22.426. Technique: scenario. Oracle: specification.
    #[test]
    fn a_frame_that_takes_damage_answers_the_same_surface_s_callback_with_it() {
        let mut attribution = Attribution::new();
        attribution.committed(&4, || named("editor", 4), true, true, 0);
        attribution.frame(1, Outcome::Unchanged, false, |_| true, 1);
        // The second head's frame took the damage, the callback with it;
        // the primary head's takes the damage, and no callback is left.
        attribution.frame(0, Outcome::Unchanged, false, |_| true, 2);
        let summary = attribution.take(3).expect("counted");
        assert_eq!(
            summary.surfaces[0].counts,
            Counts {
                commits: 1,
                damage_unchanged: 2,
                ..Counts::default()
            }
        );
    }

    /// Verifies: M22.426. Technique: scenario, two heads. Oracle:
    /// specification: each head draws a change on its own.
    #[test]
    fn each_head_s_frame_takes_the_damage_and_the_pointer_it_has_not_drawn() {
        let mut attribution = Attribution::new();
        // Both heads drew their first frames, as a session's heads do as
        // it starts.
        for head in [0, 1] {
            attribution.frame(head, Outcome::Drawn, false, |_| true, 0);
        }
        let _started = attribution.take(0);
        attribution.committed(&5, || named("files", 5), true, false, 0);
        attribution.pointer_changed();
        for head in [0, 1] {
            attribution.frame(head, Outcome::Drawn, false, |_| true, 1);
        }
        // Each head drew both: neither drew a scene of the compositor's.
        // Drawn again, neither has anything left but its scene.
        attribution.frame(1, Outcome::Drawn, false, |_| true, 2);
        let summary = attribution.take(3).expect("counted");
        assert_eq!(summary.surfaces[0].counts.damage_drawn, 2);
        assert_eq!(
            summary.own,
            BTreeMap::from([(Cause::Pointer, 2), (Cause::Scene, 1)])
        );
        // What both heads took is pending no more: a frame after it is the
        // scene's on either.
        attribution.frame(0, Outcome::Drawn, false, |_| true, 4);
        let after = attribution.take(5).expect("counted");
        assert_eq!(after.surfaces, Vec::new());
        assert_eq!(after.own, BTreeMap::from([(Cause::Scene, 1)]));
    }

    /// Verifies: M22.426. Technique: scenario, a monitor unplugged.
    /// Oracle: specification: an index of before names no head after a
    /// layout, and nothing waits for the head that went.
    #[test]
    fn a_layout_forgets_the_heads_gone_and_waits_for_none_of_them() {
        let mut attribution = Attribution::new();
        for head in [0, 1] {
            attribution.frame(head, Outcome::Drawn, false, |_| true, 0);
        }
        // The first head draws a change the second has not.
        attribution.committed(&5, || named("files", 5), true, false, 1);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 2);
        assert_eq!(attribution.waiting(), 1);
        // The second unplugged: one head is laid out, and its frames
        // take every change; a callback still waits for the primary one.
        attribution.committed(&6, || named("clocks", 6), true, true, 3);
        attribution.laid_out(1);
        assert_eq!(attribution.waiting(), 1);
        attribution.frame(0, Outcome::Unchanged, false, |_| true, 4);
        assert_eq!(attribution.waiting(), 0);
        attribution.committed(&5, || named("files", 5), true, false, 5);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 6);
        assert_eq!(attribution.waiting(), 0);
        let summary = attribution.take(7).expect("counted");
        // The clocks' damage, laid out, is the layout's frame's: only the
        // callback is counted for it.
        let clocks = summary
            .surfaces
            .iter()
            .find(|counted| counted.surface == named("clocks", 6))
            .expect("the clocks counted");
        assert_eq!(
            clocks.counts,
            Counts {
                commits: 1,
                callback_unchanged: 1,
                ..Counts::default()
            }
        );
        // No layout leaves the primary head out.
        attribution.laid_out(0);
        attribution.committed(&5, || named("files", 5), true, false, 8);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 9);
        assert_eq!(attribution.waiting(), 0);
    }

    /// Verifies: M22.426. Technique: scenario. Oracle: specification: no
    /// frame shows a destroyed surface, and its commits are still said, in
    /// its client's line of surfaces gone.
    #[test]
    fn a_surface_destroyed_waits_for_no_frame_and_its_commits_are_said() {
        let mut attribution = Attribution::new();
        attribution.committed(&9, || named("tooltip", 9), true, true, 0);
        assert_eq!(attribution.waiting(), 1);
        attribution.forget(&9);
        assert_eq!(attribution.waiting(), 0);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 1);
        let summary = attribution.take(2).expect("counted");
        assert_eq!(
            summary.surfaces,
            [Counted {
                surface: Surface {
                    client: named("tooltip", 9).client,
                    surface: "1 surface gone".to_owned(),
                },
                seen: false,
                counts: Counts {
                    commits: 1,
                    ..Counts::default()
                },
            }]
        );
        assert!(
            summary.surfaces[0]
                .word()
                .starts_with("surface=1_surface_gone seen=0 commits=1 "),
            "{}",
            summary.surfaces[0].word()
        );
        assert_eq!(summary.own, BTreeMap::from([(Cause::Scene, 1)]));
    }

    /// Verifies: M22.426. Technique: boundary. Oracle: specification: a
    /// commit with no damage and no callback wants no frame.
    #[test]
    fn a_commit_that_changes_and_asks_nothing_is_counted_and_wants_no_frame() {
        let mut attribution = Attribution::new();
        attribution.committed(&8, || of_role(ShellRole::Panel, 8), false, false, 0);
        attribution.frame(0, Outcome::Unchanged, false, |_| true, 1);
        let summary = attribution.take(2_000_000).expect("counted");
        assert_eq!(
            summary.surfaces,
            [Counted {
                surface: of_role(ShellRole::Panel, 8),
                seen: false,
                counts: Counts {
                    commits: 1,
                    ..Counts::default()
                },
            }]
        );
        assert_eq!(summary.own, BTreeMap::new());
        assert_eq!(
            summary.said(),
            "frames in 2.0 s: 0 drawn, 1 found to change nothing; \
             role=panel xdg_toplevel wl_surface@8 (not seen): 1 commits, for its damage 0 drawn \
             and 0 unchanged, for its frame callbacks 0 drawn and 0 unchanged, 0 bytes read"
        );
    }

    /// Verifies: M22.426. Technique: scenario. Oracle: specification: a
    /// callback the primary head's drawn frame answers is counted drawn.
    #[test]
    fn a_callback_a_drawn_frame_answers_is_counted_drawn() {
        let mut attribution = Attribution::new();
        attribution.committed(&3, || named("clocks", 3), false, true, 0);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 1);
        let summary = attribution.take(2).expect("counted");
        assert_eq!(
            summary.surfaces,
            [Counted {
                surface: named("clocks", 3),
                seen: true,
                counts: Counts {
                    commits: 1,
                    callback_drawn: 1,
                    ..Counts::default()
                },
            }]
        );
        // A callback is no damage: the frame drew the compositor's scene.
        assert_eq!(summary.own, BTreeMap::from([(Cause::Scene, 1)]));
    }

    /// Verifies: M22.827 (the bytes read per hidden commit's instrument).
    /// Technique: state-transition -- a buffer read in the interval of its
    /// commit, one read in the interval after, one of a surface never
    /// counted, one of a surface gone. Oracle: specification -- each read
    /// is counted under the surface's last name, in the interval it is
    /// read in, and no other.
    #[test]
    fn the_bytes_read_are_counted_under_the_surface_in_the_interval_they_are_read_in() {
        let mut attribution = Attribution::new();
        attribution.committed(&5, || named("clock", 5), true, false, 0);
        attribution.read(&5, 400, 1);
        attribution.read(&6, 900, 1);
        let first = attribution.take(2).expect("counted");
        assert_eq!(first.surfaces.len(), 1, "{first:?}");
        assert_eq!(first.surfaces[0].counts.read, 400);
        assert_eq!(first.surfaces[0].counts.commits, 1);
        // Read in the next interval, with no commit of its own there.
        attribution.read(&5, 300, 3);
        let second = attribution.take(4).expect("counted");
        assert_eq!(
            second.surfaces,
            [Counted {
                surface: named("clock", 5),
                seen: false,
                counts: Counts {
                    read: 300,
                    ..Counts::default()
                },
            }]
        );
        assert!(
            second.said().ends_with("0 unchanged, 300 bytes read"),
            "{}",
            second.said()
        );
        assert!(second.surfaces[0].word().contains(" read=300 "));
        // Gone, it is read no more.
        attribution.forget(&5);
        attribution.read(&5, 300, 5);
        assert_eq!(attribution.take(6), None);
    }

    /// Verifies: R22.33 (codequality-r17-7). Technique: breaker -- a
    /// client makes, commits and destroys 100,000 surfaces in one interval
    /// while two of its surfaces live. Oracle: invariant (what the
    /// interval holds is at most the surfaces alive and one line for the
    /// client's surfaces gone) and specification (every commit and frame
    /// of the surfaces gone still counted, in that one line).
    /// Escape: ESC-117.
    #[test]
    fn a_client_making_and_destroying_surfaces_in_a_loop_leaves_one_line_of_them() {
        const MADE: u32 = 100_000;
        let mut attribution = Attribution::new();
        attribution.committed(&0, || named("looper", 0), true, false, 0);
        attribution.committed(&1, || named("looper", 1), false, true, 0);
        for key in 2..MADE + 2 {
            attribution.committed(&key, || named("looper", key), true, false, i64::from(key));
            attribution.frame(0, Outcome::Drawn, false, |_| false, i64::from(key));
            attribution.forget(&key);
        }
        let summary = attribution.take(INTERVAL_US).expect("counted");
        assert_eq!(
            summary.surfaces.len(),
            3,
            "{} lines",
            summary.surfaces.len()
        );
        let line = format!("{MADE} surfaces gone");
        let gone = summary
            .surfaces
            .iter()
            .find(|counted| counted.surface.surface == line)
            .expect("the client's line of surfaces gone");
        assert_eq!(gone.surface.client, named("looper", 0).client);
        assert_eq!(gone.counts.commits, u64::from(MADE));
        assert_eq!(gone.counts.damage_drawn, u64::from(MADE));
        assert!(
            gone.word().starts_with(&format!(
                "surface={MADE}_surfaces_gone seen=0 commits={MADE} "
            )),
            "{}",
            gone.word()
        );
    }

    /// Verifies: M22.426 (codequality-r17-7). Technique: boundary value
    /// analysis at [`SOURCES`] and past it, surfaces alive and clients'
    /// surfaces gone. Oracle: specification (at most [`SOURCES`] sources
    /// said, those with most frames; the rest counted, said and carried
    /// as a field of their own; none said where none was left out).
    #[test]
    fn an_entry_says_at_most_its_bound_of_sources_and_counts_the_rest() {
        let mut attribution = Attribution::new();
        let sources = u32::try_from(SOURCES).expect("a small bound");
        for key in 0..sources {
            attribution.committed(&key, || named("alive", key), false, false, 0);
        }
        let within = attribution.take(1).expect("counted");
        assert_eq!((within.surfaces.len(), within.left_out), (SOURCES, 0));
        assert!(
            within
                .fields()
                .iter()
                .all(|field| field.name().word() != "ATOMOS_FRAME_SOURCES_LEFT_OUT")
        );
        assert!(!within.said().contains("not said"));
        // Past it: one surface more alive, with a frame, and the surfaces
        // gone of more clients than the bound, each of one commit.
        attribution.committed(&sources, || named("drawn", sources), true, false, 2);
        attribution.frame(0, Outcome::Drawn, false, |_| true, 2);
        for key in 0..sources {
            attribution.committed(&key, || named("alive", key), false, false, 2);
        }
        let clients = sources + 3;
        for client in 0..clients {
            let key = 1_000 + client;
            attribution.committed(
                &key,
                || named(&format!("gone{client}"), key),
                false,
                false,
                3,
            );
            attribution.forget(&key);
        }
        assert!(attribution.tallied() <= SOURCES + 1 + SOURCES);
        let past = attribution.take(4).expect("counted");
        assert_eq!(past.surfaces.len(), SOURCES);
        let counted = u64::from(sources + 1 + clients);
        assert_eq!(
            u64::try_from(past.surfaces.len()).expect("a count") + past.left_out,
            counted
        );
        assert!(
            past.surfaces
                .iter()
                .any(|counted| counted.surface == named("drawn", sources)),
            "the source with most frames is said"
        );
        assert!(
            past.said()
                .ends_with(&format!("; {} sources more not said", past.left_out)),
            "{}",
            past.said()
        );
        let left_out: Vec<String> = past
            .fields()
            .iter()
            .filter(|field| field.name().word() == "ATOMOS_FRAME_SOURCES_LEFT_OUT")
            .map(|field| field.value().to_owned())
            .collect();
        assert_eq!(left_out, [past.left_out.to_string()]);
    }

    /// Verifies: M22.426. Technique: example. Oracle: specification (the
    /// catalogue's fields).
    #[test]
    fn a_summary_says_its_sources_with_most_frames_first_and_carries_its_counts_as_fields() {
        let summary = Summary {
            interval_us: 10_000_000,
            drawn: 26,
            unchanged: 600,
            surfaces: vec![
                Counted {
                    surface: named("de.ts13.atomos.Clocks", 9),
                    seen: false,
                    counts: Counts {
                        commits: 1,
                        damage_unchanged: 1,
                        ..Counts::default()
                    },
                },
                Counted {
                    surface: named("de.ts13.atomos.SystemMonitor", 12),
                    seen: true,
                    counts: Counts {
                        commits: 626,
                        damage_drawn: 26,
                        callback_unchanged: 600,
                        ..Counts::default()
                    },
                },
            ],
            left_out: 0,
            own: BTreeMap::from([(Cause::Pointer, 2)]),
        };
        assert_eq!(
            summary.said(),
            "frames in 10.0 s: 26 drawn, 600 found to change nothing; \
             claimed=\"de.ts13.atomos.SystemMonitor\" xdg_toplevel wl_surface@12 (seen): 626 \
             commits, for its damage 26 drawn and 0 unchanged, for its frame callbacks 0 drawn \
             and 600 unchanged, 0 bytes read; claimed=\"de.ts13.atomos.Clocks\" xdg_toplevel wl_surface@9 \
             (not seen): 1 commits, for its damage 0 drawn and 1 unchanged, for its frame \
             callbacks 0 drawn and 0 unchanged, 0 bytes read; the compositor's own: 2 for its pointer"
        );
        let fields: Vec<(String, String)> = summary
            .fields()
            .into_iter()
            .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
            .collect();
        let expected = [
            ("ATOMOS_INTERVAL_US", "10000000"),
            ("ATOMOS_FRAMES_DRAWN", "26"),
            ("ATOMOS_FRAMES_UNCHANGED", "600"),
            ("ATOMOS_COMPOSITOR_POINTER", "2"),
            ("ATOMOS_COMPOSITOR_ANIMATION", "0"),
            ("ATOMOS_COMPOSITOR_SCENE", "0"),
            (
                "ATOMOS_FRAME_SOURCE",
                "surface=xdg_toplevel_wl_surface@9 seen=0 commits=1 damage-drawn=0 \
                 damage-unchanged=1 callback-drawn=0 callback-unchanged=0 read=0 \
                 claimed=\"de.ts13.atomos.Clocks\"",
            ),
            (
                "ATOMOS_FRAME_SOURCE",
                "surface=xdg_toplevel_wl_surface@12 seen=1 commits=626 damage-drawn=26 \
                 damage-unchanged=0 callback-drawn=0 callback-unchanged=600 read=0 \
                 claimed=\"de.ts13.atomos.SystemMonitor\"",
            ),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(fields, expected);
    }

    /// The client a line of `ATOMOS_FRAME_SOURCE` names, as a reader of the
    /// journal takes it: the line's rest after its eight counted words, its
    /// word and its value read back -- a role by its word, a name another
    /// gave by its quoted form, whole.
    fn client_of(line: &str) -> Option<(String, Vec<u8>)> {
        let mut rest = line;
        for _ in 0..8 {
            rest = rest.split_once(' ')?.1;
        }
        let (word, value) = rest.split_once('=')?;
        match word {
            "role" => Some((word.to_owned(), value.as_bytes().to_vec())),
            "app" | "claimed" => Some((word.to_owned(), atomos_terminal_text::unquoted(value)?)),
            _ => None,
        }
    }

    /// Verifies: REQ-COMPOSITOR-4. Technique: partition (the shell's
    /// panel; an app that claims the panel's old spelling, one whose id
    /// breaks the line into a forged field, one whose id holds a control
    /// and a bidirectional mark, white space alone, and the longest a
    /// title may be (`quota::TITLE_BYTES`), whole; a sandboxed app). Oracle: specification (each client under the word
    /// of who named it, one quoted value, and the entry's one line).
    #[test]
    fn an_app_s_own_name_reads_as_its_claim_in_the_message_and_the_field() {
        let long = "x".repeat(atomos_wayland::quota::TITLE_BYTES);
        let surfaces = [
            of_role(ShellRole::Panel, 3),
            named("shell:panel", 4),
            named("Clocks\nATOMOS_FRAMES_DRAWN=0", 5),
            named("\x1b]0;owned\x07\u{202e}lenap", 6),
            named(" \t ", 7),
            named(&long, 8),
            Surface {
                client: ClientName::Sandboxed(ForeignName::new("org.example.Boxed")),
                surface: "xdg_toplevel wl_surface@9".to_owned(),
            },
        ];
        let summary = Summary {
            interval_us: 1_000_000,
            drawn: 0,
            unchanged: 0,
            surfaces: surfaces
                .iter()
                .map(|surface| Counted {
                    surface: surface.clone(),
                    seen: false,
                    counts: Counts::default(),
                })
                .collect(),
            left_out: 0,
            own: BTreeMap::new(),
        };
        let whole = format!("claimed=\"{long}\"");
        let mut expected = String::from("frames in 1.0 s: 0 drawn, 0 found to change nothing");
        for (client, id) in [
            "role=panel",
            "claimed=\"shell:panel\"",
            "claimed=\"Clocks\\nATOMOS_FRAMES_DRAWN=0\"",
            "claimed=\"\\x1b]0;owned\\x07\\u{202e}lenap\"",
            "claimed=\" \\t \"",
            &whole,
            "app=\"org.example.Boxed\"",
        ]
        .into_iter()
        .zip(3..)
        {
            let _ = write!(
                expected,
                "; {client} xdg_toplevel wl_surface@{id} (not seen): 0 commits, for its damage 0 \
                 drawn and 0 unchanged, for its frame callbacks 0 drawn and 0 unchanged, 0 bytes read"
            );
        }
        assert_eq!(summary.said(), expected);
        let read: Vec<(String, Vec<u8>)> = summary
            .fields()
            .into_iter()
            .filter(|field| field.name().word() == "ATOMOS_FRAME_SOURCE")
            .map(|field| client_of(field.value()).expect("a client read back"))
            .collect();
        let expected = [
            ("role", "panel".as_bytes()),
            ("claimed", b"shell:panel".as_slice()),
            ("claimed", b"Clocks\nATOMOS_FRAMES_DRAWN=0".as_slice()),
            ("claimed", "\x1b]0;owned\x07\u{202e}lenap".as_bytes()),
            ("claimed", b" \t ".as_slice()),
            ("claimed", long.as_bytes()),
            ("app", "org.example.Boxed".as_bytes()),
        ]
        .map(|(word, bytes)| (word.to_owned(), bytes.to_vec()));
        assert_eq!(read, expected);
    }

    /// One step a session takes: a commit of one of three surfaces, or a
    /// frame of one of [`HEADS`] heads, 0 the primary.
    #[derive(Debug, Clone)]
    enum Step {
        Commit { key: u8, changed: bool, asked: bool },
        Frame { head: usize, drawn: bool },
    }

    /// The heads a session of the property has.
    const HEADS: usize = 2;

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0..3_u8, any::<bool>(), any::<bool>()).prop_map(|(key, changed, asked)| {
                Step::Commit {
                    key,
                    changed,
                    asked,
                }
            }),
            (0..HEADS, any::<bool>()).prop_map(|(head, drawn)| Step::Frame { head, drawn }),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M22.426. Technique: property. Oracle: invariant --
        /// every frame is counted once, as drawn or unchanged; no
        /// surface's frames exceed the frames; a surface's frames are at
        /// most its commits that wanted one on each head; every commit is
        /// counted.
        #[test]
        fn every_frame_and_commit_is_counted_once(steps in proptest::collection::vec(step(), 0..64)) {
            let mut attribution = Attribution::new();
            let (mut frames, mut drawn, mut commits, mut wanting) = (0_u64, 0_u64, [0_u64; 3], [0_u64; 3]);
            for (at, step) in (0_i64..).zip(&steps) {
                match *step {
                    Step::Commit { key, changed, asked } => {
                        attribution.committed(&key, || named("client", u32::from(key)), changed, asked, at);
                        commits[usize::from(key)] += 1;
                        wanting[usize::from(key)] += u64::from(changed || asked);
                    }
                    Step::Frame { head, drawn: was } => {
                        let outcome = if was { Outcome::Drawn } else { Outcome::Unchanged };
                        attribution.frame(head, outcome, false, |_| true, at);
                        frames += 1;
                        drawn += u64::from(was);
                    }
                }
            }
            let Some(summary) = attribution.take(1_000) else {
                prop_assert!(steps.is_empty());
                return Ok(());
            };
            prop_assert_eq!(summary.drawn, drawn);
            prop_assert_eq!(summary.drawn + summary.unchanged, frames);
            let own: u64 = summary.own.values().sum();
            prop_assert!(own <= drawn);
            for counted in &summary.surfaces {
                let key: usize = counted.surface.surface.rsplit('@').next().and_then(|id| id.parse().ok()).expect("an id");
                prop_assert_eq!(counted.counts.commits, commits[key]);
                prop_assert!(counted.counts.frames() <= frames);
                prop_assert!(counted.counts.frames() <= wanting[key] * u64::try_from(HEADS).expect("a count"));
            }
        }

        /// Verifies: REQ-COMPOSITOR-4. Technique: property, over any id an
        /// app or a sandbox may give and any counts. Oracle: relation (the
        /// field reads back into the one client it was made for, under the
        /// word of who named it, the id whole) and invariant (one
        /// line, the counted words where they stand).
        #[test]
        fn any_id_reads_back_as_one_value_of_one_field(
            id in prop_oneof![any::<String>(), "(?s).{1000,1024}"],
            sandboxed in any::<bool>(),
            commits in any::<u64>(),
        ) {
            let client = if sandboxed {
                ClientName::Sandboxed(ForeignName::new(&id))
            } else {
                ClientName::Claimed(ForeignName::new(&id))
            };
            let counted = Counted {
                surface: Surface { client, surface: "xdg_popup wl_surface@7".to_owned() },
                seen: true,
                counts: Counts { commits, ..Counts::default() },
            };
            let line = counted.word();
            prop_assert!(!line.contains('\n'));
            let prefix = format!(
                "surface=xdg_popup_wl_surface@7 seen=1 commits={commits} damage-drawn=0 \
                 damage-unchanged=0 callback-drawn=0 callback-unchanged=0 read=0 "
            );
            prop_assert!(line.starts_with(&prefix), "{}", line);
            let (word, read) = client_of(&line).expect("one client");
            prop_assert_eq!(word, if sandboxed { "app" } else { "claimed" });
            prop_assert_eq!(read, id.into_bytes());
        }
    }
}
