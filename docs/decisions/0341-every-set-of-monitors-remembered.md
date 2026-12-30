# 0341 -- Every set of monitors remembered: a dock restores everything

**Date:** 2026-12-24 · **Status:** amended; accepted (the owner, 2026-12-24 05:50,
voice, on a call with QA; D-20261224-0550-2), its design the lane
displaylayouts' within his words -- but for point 3's rotation, a named
amendment of 0294 point 5 that waits for the owner's word (the
coordinator, 2026-12-24 09:30, puts it to him); points 2, 3, 7 and 8
and the owner's question amended by the owner's D-20261224-1344 (each
person's own arrangement; below, block displayperson, 2026-12-30) ·
**Amends:** the desktop rulebook's
R22.41 (a monitor known by its EDID, its connector only between twins);
roadmap M22.9 (its monitor configuration store), M22.76 and M22.82
(what the Displays page and `DisplayConfig` decide by) · **Builds on:**
[0294](0294-the-hand-over-between-sessions-compositors.md) point 5 (what
is the machine's and what each person's),
[0219](0219-the-compositor-s-privileged-interfaces.md) (the interface's
callers judged) · **Specification:**
[displays](../specification/displays.md), REQ-DISPLAY-1 to 12, 15
and 16 · **Roadmap:** M22.354, M22.757 · **Amended by:**
D-20261224-1344 (the owner, 2026-12-24 13:44: monitor arrangements,
rotation included, kept per person; who is new at a device and the
greeter start with the one last used there), carried by the block
displayperson on 2026-12-30

## The owner's words

"Bildschirmeinstellungen vor allem, dass auch der Bildschirm immer
remembered wird, dass wir eine gute Experience haben, wenn man an einem
Dock ist, dass das immer wieder alles wiederhergestellt wird. Das muss halt
noch viel, viel besser supported sein und viel, viel besser und stabiler
laufen als bei GNOME." (2026-12-24, about 05:55, relayed verbatim by QA.)

Display settings above all: every screen always remembered, a good
experience at a dock, everything restored every time, far better supported
and far more stable than in GNOME.

## What the study found

Read on 2026-12-24 from Mutter's `main` and KWin's `master` -- their
monitor managers and stores, not their documentation -- and from their
issue trackers (gitlab.gnome.org's API, bugs.kde.org's REST API);
Microsoft's documentation of `SetDisplayConfig`. Pages of Microsoft's and
Apple's support sites could not be fetched; nothing here rests on them.

**Mutter** keys a stored configuration (`monitors.xml`, version 2) by the
sorted specs of all its monitors -- connector, vendor, product, serial,
compared as exact strings (`meta_monitor_spec_equals`) -- and the layout
mode. A dock that numbers its connectors anew (`DP-5` today, `DP-7`
tomorrow) is a set never seen, and the file gains an entry each time; two
monitors of one model that give no serial are told apart by the connector
alone (issues 932, 3201, 3762 and 4036, all open). An unknown set is
configured by the current or previous configuration, a suggested one, a row
or a fallback, none of them stored. The scale lives inside each set's
entry, so a monitor in a new set falls back to a default scale (347, 2589).
A configuration by hand is applied and taken back after 20 s unless
confirmed. A closed lid takes the panel out of the set. Windows go to the
monitor they last preferred, else the primary, by their share of it, and
do not come back when the set returns (3692, 4463, 5263).

**KWin 6** (`kwinoutputconfig.json`, `OutputConfigurationStore`) finds an
output by its EDID identifier where that is unique, then by the EDID's hash,
the MST path, and the connector last; per output it keeps mode, scale and
the rest, per setup -- with the lid's state -- the positions, the enabled
outputs and the priority. An unknown setup takes the setup sharing the most
outputs; with the lid closed and none stored, the lid-open setup without
the panel. A placement tracker in memory restores the windows of a layout
that returns.

**Nobody waits for the monitors to settle.** Mutter, KWin and kanshi
configure every set the kernel reports as soon as it reports it; only KWin
holds an output that leaves while the screens are off, for two seconds.
Every partial set of a dock bringing its monitors up, of an MST hub, of a
bouncing link, is configured and the windows moved (Mutter 549, 2742; KDE
478994, 479694). A DisplayPort monitor in deep sleep drops off the link and
the windows are piled onto what is left (Mutter 1703, 1419; KDE 482361,
528196: a hot-plug pulse 15 to 18 s after the screens went off).

**Windows** applies "the last known display configuration for the current
connected monitors" from its database, its scaling too, and sets a whole
topology in one call "so the number of screen flashes is reduced"
(`SetDisplayConfig`, `SDC_USE_DATABASE_CURRENT`).

Each class of failure the trackers show, and what holds it here:

| Failure | Mutter, KWin | Held by |
| --- | --- | --- |
| Partial sets of a dock bringing its monitors up applied one by one, windows moved each time | Mutter 549, 2742; KDE 479694 | point 4; `a_hub_bringing_its_monitors_up_one_by_one_is_applied_once_whole` |
| Two monitors of one model without serials swapped or stacked | Mutter 3201; KDE 452614, 466136, 530732 | point 1; `two_monitors_alike_in_all_else_are_told_apart_by_their_connectors` |
| A dock numbering its connectors anew: the set's configuration lost | Mutter 932, 3762, 4036, 5258 | points 1, 2; `the_same_monitors_behind_a_dock_on_other_connectors_take_their_layout` |
| The lid closed or opened while docked: wrong primary, the panel's state lost | KDE 528875, 528936, 523355; Mutter 5205, 2268 | points 1, 2, 3; `a_closed_lid_leaves_the_desk_where_it_stood`, `the_primary_follows_its_monitor_to_other_connectors_and_into_a_smaller_set` |
| Resumed with another set: stale configuration, windows misplaced | Mutter 438, 2963; KDE 528916, 467230 | points 4, 5; `nothing_moves_while_the_screens_sleep_and_the_quiet_starts_when_they_wake` |
| A monitor in deep sleep leaves the link: windows piled onto one screen | Mutter 1703, 1419; KDE 482361, 528196 | point 4; `the_closed_lid_desk_of_one_monitor_never_falls_to_the_panel_for_a_bounce_or_a_sleep` |
| The scale lost in a new set or on replugging | Mutter 347, 2589; KDE 485353, 479952 | point 3; `a_monitor_joining_a_new_set_keeps_the_scale_it_was_last_shown_at`, `a_set_no_one_arranged_is_shown_the_same_whichever_set_was_shown_since` |
| A configuration the kernel refuses: a loop, a black screen | Mutter 4538, 4928; KDE 529700, 521411 | point 6; `a_layout_the_kernel_refused_falls_back_to_the_next_in_order` |
| Windows not returned when the set returns | Mutter 3692, 4463, 5263; KDE 502806, 521983 | point 5; `undocked_and_docked_again_every_window_returns_to_its_monitor_workspace_and_area` |
| Flicker through intermediate configurations, a bouncing link | Mutter 420; KDE 478994 | point 4; `a_link_that_bounces_back_moves_nothing` |
| Gaps or overlaps after a scale changed | KDE 479952 | point 3; `any_arrangement_at_any_sizes_is_one_piece_without_overlaps` |
| A primary lost or doubled after docking | KDE 521211; Mutter 5258 | point 3; `each_monitor_is_shown_at_its_layout_s_scale_and_the_panel_is_primary_by_default`, `the_primary_follows_its_monitor_to_other_connectors_and_into_a_smaller_set` |

The whole is driven as the compositor drives it, over any sequence of
plugging, lids, sleep, changes by hand and windows opened and closed, by
`whatever_the_dock_does_the_desk_settles_whole_and_every_window_comes_back`.

## Decision

1. **A set of monitors is recognised by who they are.** A monitor is known
   by its maker, product and serial as its EDID says them; its connector
   enters its key only between monitors of the set that say the same three
   -- two of one model without serials -- and for a monitor with no EDID
   (KWin's order, short of the MST path, which this slice does not read).
   While the lid is closed and a monitor that is no panel is connected, the
   panel does not count (Mutter's and KWin's lid). A connector names one
   place on the machine: two monitors on connectors named alike -- the same
   name on two devices -- are refused as no set, said, rather than merged
   into one and a monitor lost; a second device's connectors are named with
   their device. R22.41, which keyed by the connector, is amended so.

2. **Every set is remembered, and a set is shown in the best layout
   known.** The machine keeps one layout for every set arranged by hand,
   the most recently shown first, 64 at most. The same monitors are one
   desk whatever connectors they are on, with one layout, the newer
   replacing the older -- a person's primary and the windows' places
   alike --, the twins matched in their connectors' natural order: Mutter
   gains an entry each time a dock numbers its connectors anew. A set is
   shown in the layout remembered for its monitors; else in what is left of a
   larger set's where that is still one piece -- the desk with the lid
   closed, one monitor of three unplugged; else in a row, the panel first,
   each monitor in the mode and rotation it was last shown in, in any set,
   where it still offers that mode. Mutter's and KWin's unknown sets take
   defaults; here a monitor joining a new set keeps what it was set to.

3. **The machine's part and each person's, as 0294 point 5 divides
   them.** Which monitors are shown, their modes -- size, scan and a
   refresh rate the panel changes only by blanking -- and their
   arrangement are the machine's, alike for every person: a switch of
   person never sets a mode. A refresh rate the panel changes seamlessly
   (VRR, LRR, seamless DRRS) stays each person's, as 0294 point 5 keeps
   it; nothing yet reads whether a panel changes it so, and until it does
   every refresh rate is the machine's mode's (below, what follows).
   *Waiting for the owner's word:* the rotation is kept the machine's too,
   since a monitor turned on the desk is turned for everyone, though it
   costs no mode set -- 0294 point 5's own test makes it each person's, so
   this is an amendment of 0294 that holds once the owner says so. Each
   monitor's scale is each person's, and
   holds in every set the monitor joins (KWin's per output, not Mutter's
   per set); each set's primary is each person's, the panel where none was
   chosen. Since a monitor's logical size is its mode over its scale, the
   arrangement is kept without a scale: each monitor beside one placed
   before it, on a side, aligned at its start, centre, end or a share of the
   side. Laid out for any person's scales, the monitors are one piece and
   none overlaps.

4. **Arrivals settle before anything moves.** A set is applied once the
   device has said nothing new for 0.5 s where the machine knows the set,
   2 s where it does not -- a hub still bringing its monitors up looks like
   a new set -- and at the latest 6 s after the change began. A set that
   returns to the one applied changes nothing. Where no monitor shown is
   left the screen is dark, and the set waits the 0.5 s, known or not:
   applied at once, the closed-lid desk of one monitor would fall to the
   panel behind the lid whenever that monitor's link bounced or it left
   the link in deep sleep, every window moving there and back (Mutter's
   1703), for half a second saved on a screen already black (the review,
   ruled 2026-12-24 09:30). Which sets the machine knows is the
   layouts' to say: one remembered for the same monitors, on any
   connectors, or one a larger remembered set reduces to. While the
   screens are asleep nothing is applied at all; the quiet is counted from
   their waking, so a monitor that slept off the link is back before
   anything is decided. The 0.5, 2 and 6 s are first values, to be measured
   on the test laptop with a dock (below).

5. **Every window's place is kept per set and returned with it.** Its
   monitor, wherever that is plugged, its workspace and its area relative to
   the monitor are kept for each set it was shown in, in the session's
   memory, 16 sets at most. When a set is applied each window goes where it
   was the last time that set was shown, if its monitor is shown; else stays
   on its monitor; else goes to the primary at the same place relative to
   it; always fitted wholly onto its monitor.

6. **One change of the screen, with a fallback that is said.** The
   configuration is applied in one atomic commit, tested first (the atomic
   path of decision 0157's amendment). A layout the kernel refuses is
   followed by the next in point 2's order, and last by every monitor in
   its own preferred mode, before the kernel's path gives up heads; a
   remembered mode a monitor no longer offers -- a dock's link carries less
   than the cable did -- is replaced by the one chosen for it, and said.

7. **A change by hand is checked whole, then confirmed or taken back.** A
   configuration asked for on the Displays page -- each monitor's mode,
   rotation, scale and area, and the primary -- is refused whole, saying
   why, where a monitor is not connected or named twice, a mode is not
   offered, a scale not allowed by its mode, an area not of its size, the
   primary not shown, or the areas have a gap or an overlap; else it is
   parted into the machine's layout and the person's scales and primary,
   applied, and kept only once confirmed within 20 s, as GNOME does. Not
   confirmed, or refused by the kernel, the configuration before is applied
   again at once; the set changed before an answer, nothing of it is
   remembered. What was asked for is the trial's own, handed back to be
   remembered by a confirmation alone (`trial::Then::Keep`,
   `Parted::remember`), so that no other ending can keep any of it.

8. **Where each part is kept.** The person's preferences are a file of the
   person's, which their compositor reads and writes. The machine's
   layouts are a file of the machine's, alike for every person: which
   program writes it, and whether any person in front at the seat may
   change it, is the owner's question this record asks (below). Both files
   are lines of tab-separated fields in one form each, written by one
   writer and read by a fuzzed reader that refuses anything else whole.
   Not JSON: the files are read in the compositor, and a JSON reader in
   its graph changes how its tests' comparisons infer their types -- the
   reason `atomos-testkit` keeps one out; a form of a few words and
   numbers needs no general reader.

9. **What only hardware shows is a claim of the hardware harness.** A real
   MST hub's and Thunderbolt dock's time to bring every monitor up (point
   4's values), a DisplayPort monitor that leaves the link in deep sleep, a
   dock replugged into another port, two monitors of one model without
   serials, the lid closed and opened while docked on i915, a resume with
   another set, and a mode the dock's link cannot carry -- each on the test
   laptop with the owner's dock and monitors (decision 0263's harness).

## Built, and what follows

Built as roadmap M22.354: `atomos-monitor`, free of GTK and KMS and on
the Apache leaf `atomos-display-scale` alone, into which the
compositor's `monitor` module moved whole (its EDID reader, mode and
scale) and which holds points 1 to 8's decisions: `set`, `arrangement`,
`layout`, `preference`, `configuration`, `settling`, `places` and
`trial`, with their unit, integration, property and golden tests and the
fuzz targets `read_monitor_layouts` and `read_monitor_preferences`. A
scale is one type, `Scale` in 120ths from 1 to 4, in the Apache leaf
`atomos-display-scale` (REQ-DISPLAY-12), which this crate chooses and
keeps and which the output's state, `wp_fractional_scale_v1` and the
compositor's painter take: the compositor draws each monitor at the
scale chosen for it (the porting record's D-40, closed by block
scaledscene), so a scale kept here is of the one type drawn, with no
second kind of it. Not yet: the compositor applying it -- the settling
in place of the 200 ms coalescing, the layout chosen and laid out, every
window put by its places, the trial and the fallback in its KMS path
(M22.9, the compositor's monitor slice) --; `DisplayConfig` on the
compositor's interface, each caller judged as 0219 says (M22.82); the
Displays page on it (M22.76); the machine's file once point 8's question
is answered; the person's scale, where one is kept, in place of the
chosen one; MST paths read for point 1; a second device's connectors
named with their device, which the model asks for and refuses two
monitors on connectors named alike without (multi-GPU, DQ-11); the
seamless refresh rate each person's (point 3), once the KMS path reads
which panels change it without blanking (M22.9's VRR); mirroring, which
no point here decides.

## Amendment (2026-12-24, block layoutsport): one scale, in an Apache leaf

**What was asked.** The block that moved this record's model onto the
compositor that draws each monitor at its scale (block scaledscene,
porting record D-40) was to keep a monitor's scale in one place: the
layout a person keeps says which scale a monitor has, the compositor
draws by it, the choice where nothing is kept is one function in
`atomos-monitor` (`choose_scale`), and nobody else keeps a scale; the
compositor's code moved into this crate, not rewritten (the coordinator's
ruling for lane layoutsport).

**What was built.** Two types of a scale met: the compositor's, which
scaledscene had put into `atomos-wayland`'s output (any number of 120ths
but nought), and this crate's (120 to 480). They are one type now,
`Scale`, in a crate of its own, `atomos-display-scale`: an Apache-2.0 leaf
on nothing, holding the type and the integer arithmetic it is drawn by
(its ceiling for a client without fractional scaling, a logical
coordinate on the nearest pixel, a mode's logical size), bounded to 1 to
4 as this crate's type was. `atomos-monitor` keeps which scales a monitor
may have (`offered_scales`) and the choice (`choose_scale`); the output's
state in `atomos-wayland`, `wp_fractional_scale_v1` and the compositor's
painter take the same type (REQ-DISPLAY-12). The coordinator ruled it on
2026-12-24 (layoutsport's review, decision (a)).

**Why.** Three places were looked at:

- *In `atomos-monitor`, `atomos-wayland` depending on it*: what the ruling
  named. CONTRIBUTING §11 forbids it: `atomos-wayland` is Apache-2.0 and
  this crate GPL-3.0-or-later, and no Apache crate depends on a GPL one.
- *In `atomos-wayland`, this crate depending on it*: legal under §11, and
  it would have left scaledscene's code where it was. It was not taken:
  this crate is the monitors' decisions free of GTK and KMS, for the
  compositor and for the Settings' Displays page (M22.76) alike, and
  `atomos-wayland` would bring the Wayland server, the event loop and the
  system calls into that page's graph and into the fuzz targets of the
  monitors' files.
- *A leaf of its own*: what both reach, as the compositor and the kit
  reach `atomos-motion` and `atomos-palette`. Taken.

**The bound.** A scale is from 1 to 4 wherever one exists, so no code
guards a scale below 1 or above 4 (the theme's pointer size,
`cursor::size_at`, lost its saturation with it). A number outside is
refused where it enters, never brought into the range: a person's
preferences file refuses a scale below 120 or above 480 120ths whole,
saying so (`preference::read`, REQ-DISPLAY-10), and the choice from a
monitor's density answers only scales of `offered_scales`. No wire carries
a scale into atomos yet; `DisplayConfig` (M22.82), the first, takes a
number through the same constructor and refuses a configuration with a
scale its mode does not allow (REQ-DISPLAY-7).

## Amendment (2026-12-30, block displayperson): each person's own arrangement

**The owner's words** (D-20261224-1344, 2026-12-24 13:44, voice, passed
on into the chat; register `decided.tsv`): monitor arrangements, rotation
included, are kept per person; who is new at a device, and the greeter,
start with the one last used there. It answers this record's question
(below) by its option (c), for the modes too, and the rotation's
amendment of 0294 point 5 that waited for his word: the rotation is each
person's.

**Decision, in place of points 2, 3, 7 and 8 where they differ.**

1. *Each person has their own layout of every set they met* -- which
   monitors are shown, each one's mode, rotation and scale, where they
   stand, and which is the primary --, the most recently used first, 64
   sets at most: one record a set (`layout::Layout`, its scale and its
   primary in it). The person's scale is the set's now, as Windows keeps
   its scaling in each topology's entry: the brief that carries the
   owner's words names the scale among what each person keeps for each
   set, and a desk and a train are two sets. What Mutter's issues 347 and
   2589 lost stays held: a monitor joining a set the person never
   arranged keeps the mode, rotation and scale of the layout most
   recently arranged or confirmed that shows it, in any set (point 2's
   last clause, the scale added). Never of the one merely shown last: a
   set no one arranged, and what is left of a larger set, are shown the
   same whichever sets were shown between, as point 5's dock promises --
   only a change by hand moves them
   (`a_set_no_one_arranged_is_shown_the_same_whichever_set_was_shown_since`,
   and the dock's whole without conditions). The file keeps each set's
   rank in the order of arrangement beside the order of use, which alone
   decides what is let go past 64.
2. *The machine keeps only the last used here*, per set: the same
   record, of the layout last shown at the machine, written at a log
   out, a switch of person at the lock and a change by hand; no field of
   the file holds a person's name, and its bytes are the same whichever
   person left the layout (REQ-DISPLAY-16). It is what the greeter shows,
   and what a person meets in a set they never arranged, before what is
   left of a larger set of their own: the order is the person's own for
   the set's monitors (on any connectors), the machine's last for them,
   what is left of a larger set's -- the person's, then the machine's,
   each the most recently arranged first --, and the row; the machine's
   order of arrangement is the order the layouts were left at it. A layout met as the machine's becomes the person's once
   they change it or confirm it: a configuration asked for (point 7) is
   made whole into the person's layout of the set
   (`configuration::requested`, no longer parted), and a confirmed trial
   hands it back to be kept as theirs and as the machine's last
   (`trial::Then::Keep`); shown alone, it is never written into their
   file. The journal says whose a layout was, never
   whose name (`layout::Source::said`).
3. *A switch of person sets a mode only where one differs*
   (REQ-DISPLAY-15, `handover::handed`): a monitor whose mode is the same
   in both sessions stays lit, its next frame drawn at the other scale,
   rotation or place; one whose mode differs, or that one session alone
   shows, is set -- the only dark screen two persons' arrangements cost.
4. *Where each part is kept* (point 8): the person's file in their own
   state, the compositor's state directory the session's unit binds into
   its confinement (`$XDG_STATE_HOME/atomos-compositor/monitors`, beside
   the windows' record of `restoration::keeper`, written as it is written,
   off the compositor's thread, by `atomos_syscall_process::replacement`),
   so encrypted with their home where the home is. The machine's last
   used in the login daemon's state (`/var/lib/atomos-login/monitors`):
   the login daemon already stands
   between the sessions' compositors (0294 point 4's baton) and hears each
   compositor in front as its session's leader (R22.34), so it takes the
   layout from that compositor alone, at a log out, a switch at the lock
   and a change, and hands the machine's layouts to each compositor as it
   starts -- the greeter's and each person's; a compositor never writes the
   machine's state. Both files are of one form (`layout::read`,
   `Layouts::write`), read by one fuzzed reader (`read_monitor_layouts`);
   the preferences file and its reader are gone. A store that is full or
   read-only shall keep the session's layouts in memory and lose only what
   it could not write, the reader meeting the last write whole: the model
   of it is driven here
   (`every_person_meets_their_own_else_the_machine_s_last_whatever_the_stores_do`);
   the stores' own writing, and its test on a full and a read-only file
   system, come with the code that writes them (01-monitorslice for the
   person's, through the keeper's tested way, with the two-person QEMU
   claim; M22.757 for the machine's, before it -- both briefs queued).
5. *Who may change*: each person for themselves, so the question of an
   administrator's word (option (b), and the owner's question 10 of
   2026-12-24) falls. A kiosk's layout stays the project's: a kiosk has no
   person's file, and no person at it changes its layout.

**Built** (M22.354's amendment): `layout` holds both stores and the
order (`Known`, `Whose`, `Source`), `configuration::configure` lays a
layout out alone and `requested` answers the person's layout, `handover`
the switch, `preference` and the fuzz target `read_monitor_preferences`
deleted; a model-based property test drives persons, sets and machines,
their stores full or read-only, held to a model of what each remembers.
**Waits:** the login daemon's part (M22.757), the compositor reading and
writing both files and applying the layouts (01-monitorslice, M22.9's
slice), and the Displays page.

## The owner's question

*Answered* by the owner's D-20261224-1344 (the amendment above): option
(c), the modes too; option (b) falls.

**Who writes the machine's layouts, and who may change them?** Point 3
makes the arrangement and the modes the machine's, alike for every person,
so they cannot live in a person's files, and a person's compositor cannot
write the machine's.

- (a) *Recommended:* a small system service of the machine's owns the file
  and takes a new layout for a set from the compositor of the session in
  front at the seat, judged by logind as 0219 judges a caller -- any person
  at the desk may arrange the desk, as anyone at a Windows machine may.
- (b) The same service, a change taken only from a person who is an
  administrator; the others' changes by hand last until the set changes.
- (c) The arrangement and modes kept per person after all, which point 5 of
  0294 rules out for the modes: a switch of person would set a mode.

## Departures named

- From R22.41's key by connector: a monitor is known by its EDID, the
  connector only between twins (point 1), since a dock renumbers
  connectors.
- From Mutter's scale per set: a scale per monitor (point 3).
- From Mutter's `monitors.xml` and KWin's `kwinoutputconfig.json`: the
  files are lines of tab-separated fields (point 8).
- From every reference's immediate configuration: nothing is applied
  before the monitors settle, and nothing while the screens sleep (point
  4).
- *Answered* (D-20261224-1344, the amendment above): the rotation, the
  modes and the arrangement are each person's, an amendment of 0294
  point 5 that a switch of person pays for only where a mode differs.
- From this record's own point 3, a scale per monitor: a scale per set,
  each monitor keeping its last in a set not arranged (the amendment's
  point 1).
