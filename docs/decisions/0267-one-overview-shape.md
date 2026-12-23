# 0267 -- One overview shape: the Clocks' four lists, their selection, the kit's empty state and label colours

**Date:** 2026-12-22, amended 2026-12-23 · **Status:** amended; accepted
2026-12-22; the owner's only where "Whose choices" below says so (voice,
the clocks2 brief, with its additions of 13:35, 13:37, 13:40 and the
decision of 13:55), the rest the clocks2 lane's · **Amended by:** the
owner's answer of 2026-12-22, 21:50, to archreview-r3 Q-B1 (2026-12-23,
block menuellipsis; below, "Amended 2026-12-23: one label rule, menus
included"): no command's label ends in an ellipsis, menus included, in
code and every language · **Paragraphs:** §6b, §8; rulebook R23.5, R23.6,
R23.8, R23.16, R23.19; roadmap M12.79, M12.89, M12.91

## Whose choices

The owner's: the brief's wishes (names, deletion and multi-select,
uniform overviews, the world dialog's search, label colours, the
comparison, uniform empty states with "+" at the header's left and the
timer presets in the add dialog), the decision of 13:55 -- no button
label ends in an ellipsis, every empty state is the stopwatch's pattern
and one kit widget, tested positively with no negative lint -- and the
decision of 21:50 (voice), which answered archreview-r3 Q-B1: no menu's
entry ends in an ellipsis either, one rule for every app, and what is
dangerous asks first (amended below, 2026-12-23).

The lane's, recorded here and not confirmed by the owner: the alarm's
bell fading in over 30 s from 15 %; Undo on every deletion; a place
added as its search result is activated, the world dialog closing with
it; and the rest of the design below.

## Context

The Clocks' four faces had grown four shapes. The world clocks were
`AdwActionRow`s with a time pill at the end. The alarms had their time
large and a title above it. The stopwatches had their controls beside the
row, the timers below it, and an empty timer face showed the setup with
its quick-start presets instead of an empty state. Only the alarms and the
world clocks could be deleted from their rows; only one stopwatch at a
time, from its page. Each empty face said something different, two of the
add buttons ended in an ellipsis, and nothing was named or coloured but an
alarm. The owner asked for one shape, deletion of several items at once,
names for every item a person sets, optional colours, and one empty state
for every app.

## Decision

**One row shape** (`overview.rs`, the four `*_row.ui`). Every row of the
four lists is a `GtkListBoxRow` holding, left to right: the selection's
check (hidden unless the face selects), the texts -- a title (the item's
name, or "Alarm", "Stopwatch", "Timer" for one without; a world clock's
place), the time in `.overview-time` and a line under it (a world clock's
day and offset, an alarm's repeats, a stopwatch's laps, a timer's whole
duration) --, the face's own controls (an alarm's switch; a stopwatch's
Lap and Start or Pause; a timer's Reset while paused and Start or Pause),
and last the small round flat delete button (`edit-delete-symbolic`,
"Delete"). A row is activated to open its item: a world clock's page, an
alarm's dialog, a stopwatch's page, a timer's dialog of name and colour.

**Selection** (`selection/`, the window). GNOME's selection mode: the
header's toggle (`selection-mode-symbolic`, "Select") or Ctrl+A starts it
on the face shown; every row shows its check in place of its delete
button, the header shows "N Selected" in place of the view switcher, "+"
hides, and an action bar offers Select All and Delete (the Delete key).
Activating a row toggles its check. Escape, another face, or a deletion
ends it, and nothing stays selected; on a face without items the toggle
is insensitive, as in GNOME's apps. The window takes Ctrl+A and Delete in
its capture phase, before a focused list's own Ctrl+A, and passes them by
where an entry has the focus. Each item holds whether it is selected, so a selection outlives a
row the list makes anew. Each face holds a `Selection` object -- whether
it selects, how many are selected -- which the rows are joined to: the
list holds the function that makes its rows, the face holds the list, and
a row joined to the face itself would need a reference back to it.

**Deletion with Undo.** Every face deletes through one path, a row's
button and the selection alike: the items go at once, and one toast,
"N alarms deleted" (counted, `ngettext`), offers Undo while it shows.
Undo brings them back where they were: world clocks into their places,
alarms and timers set again on the alarm service as they were (a running
timer still counting: its record is written for its unchanged end),
stopwatches -- kept, counting on, until the toast ends -- back into the
list.

**The kit's one empty state** (`atomos_desktop_kit::empty_state`, R23.6).
A large symbolic icon, the title ("No Alarms"), and the one button that
adds the first ("Add Alarm"), which opens the same dialog as the header's
"+". The app gives the words; the kit carries no message, so that a new
kit widget makes no app's catalogue incomplete. The timer face's quick
start moves into the add-timer dialog, above its spin buttons.

**Label style.** A command's label -- a button's, a menu's entry's, a
dialog's response's, a shortcut's name -- is title case with its
mnemonic and never ends in an ellipsis (the owner, 13:55 for buttons,
21:50 for menus): the stopwatch's menu says "_Edit" and "_Export Laps".
Stated once in R23.6 and held by construction, the kit's `label::Label`
and the kit's `label` module, the one way code sets a command's label
(amended below); no check scans the sources for an ellipsis -- the owner
wants the positive form, not a negative lint.

**Add dialogs.** Adding a stopwatch or a timer opens a dialog like the
alarm's, with fewer settings: Cancel and Add (a timer's Start) in its
header, a name entry and a colour row (a timer's duration and quick start
above them). Activating a timer's row opens the same dialog as "Edit
Timer" with name and colour alone; a stopwatch's page has Edit in its
menu. The world clock's dialog is a search entry the dialog's full width
under a plain header with its close button, no Cancel and no Add: a
result chosen is added and closes it.

**Label colours** (R23.16). An alarm, a stopwatch or a timer may carry one
of libadwaita's nine accent colours, chosen in its dialog ("Colour",
default None), kept by the alarm service's record (`colour`, the
colour's word; an unknown word is refused) or the stopwatches' file, and
drawn by the kit's palette: the row's title in libadwaita's standalone
form of the colour and a small round swatch before it. The kit's tests
measure every colour as drawn against libadwaita's own standalone colour
and its contrast in the light and the dark style: a title at least 4.5:1
on the window, a view, a card in the window and a dialog; a swatch at
least 3:1 there and on a card in a dialog. A coloured title is never
written on a card in a dialog, where the dark style's red reaches 4.1:1
only. The high-contrast styles are not measured: libadwaita gives a test
no way to set them, its style manager only reports them. A dialog's
colour row shows the swatch and the colour's name. World clocks carry no
colour (the brief). A colour is never the only carrier of
meaning (WCAG 2.2, 1.4.1). *(Amended 2026-12-23, block timercolour:)*
the palette's nine colours and their words are one type of the leaf
crate `atomos-label-colour`, which the kit draws by libadwaita's
`--accent-<word>`,
the Clocks' model keeps and the shell's model reads; an alarm's, a
timer's or a stopwatch's live item carries its colour to the shell's top
bar, drawn there as the swatch (decision 0262, amended the same day).
*(Amended 2026-12-25, block onepalette:)* the one type
is `atomos-palette`'s `Accent`, beside the sRGB bytes of each accent that
the compositor draws and the portal tells apps: the leaf crate
`atomos-label-colour` held the same nine by their words, `atomos-palette`
by their names and bytes, and a test held the two lists equal; now an
accent's bytes are a function of it, and the leaf crate and its test are
gone. The desktop test kit holds the bytes to libadwaita's own
`adw_accent_color_to_rgba`.

**Laps and the bell.** From three laps on, a stopwatch's page marks the
fastest and the slowest lap under its number ("Fastest", "Slowest"; the
earliest of equal laps), as Apple's stopwatch marks its best and worst
lap; with two, the difference each row shows says it already.
An alarm's bell fades in over 30 s, from 15 % to full on GStreamer's cubic
volume scale, a repeat of its sound going on where the curve was; a
timer's bell is full at once, as a timer is asked for and expected.

## Compared, taken and left

Already in the port and kept: alarms with weekdays, snooze (1 to 30
minutes), ring duration and 22 sounds; timer quick-start presets (now in
the dialog) and a finished timer started again from its row; several
named stopwatches with laps, Copy Laps and RFC 4180 export, kept across a
restart; alarms and timers rung by the alarm service with Clocks closed,
each with a notification the shell shows (decision 0138).

Taken here, compared with GNOME Clocks' released design, Android's and Apple's
clocks, Windows' Clock and KDE Kclock: names and colours for timers and
stopwatches (the labels of Android's and Apple's timers; the colours
the owner's own, kept to the accent palette a person knows from
Settings); deleting several items at once (GNOME's selection mode, the
edit modes of Android and iOS); Undo for every deletion (GNOME's toasts);
the fastest and the slowest lap (Apple's); an alarm's sound fading in
(Android's "gradually increase volume"). The comparison is from the
products as their documentation and their current releases describe
them; GNOME Clocks main's sources could not be read from the build
machines, so its location dialog was followed from its released
design.

Left, and why: running timers, stopwatches, the next alarm and the world
clocks in the shell's top bar and date menu -- the shell's providers
block builds that through its one provider model (decision 0262), the
Clocks' provider included; a "+1 minute" button on a running timer
(Android) and skipping an alarm's next ring (Android) -- worth having,
each a small follow-up of the model and the service; bedtime and sleep
schedules (Android, iOS), focus sessions (Windows) and a world map
(macOS, Windows) -- other products than a clock; vibration and a volume
of an alarm's own -- no vibrating hardware, and the system's volume is
the one a person sets; puzzles to dismiss an alarm -- not a desktop's;
a timer's command at its end (Kclock) -- runs programs from a clock, no.

## Alternatives

- The rows as `AdwActionRow`s with suffixes: an action row puts its
  title above its subtitle and leaves no place for the time large between
  them, which three of the four faces show.
- A face's `selecting` property, rows joined to the face through a weak
  reference: the rows made after the face is gone would be joined to
  nothing, a branch no test can reach; the `Selection` object needs none.
- The selection as a `gtk::MultiSelection` over each list: GTK's list
  views have one, `GtkListBox` has its own and neither outlives a row made
  anew; the faces are list boxes for their boxed-list style.
- Colours of the app's own: unmeasured in the dark style, and a second
  palette beside the accent colours a person
  already knows from Settings.
- Words in the kit's empty state ("Add" and a noun): every app's catalogue
  would have to be re-blessed for each kit message, and the noun's case
  and gender differ by language.

## Amended 2026-12-23: one label rule, menus included

The owner, by voice on 2026-12-22 at 21:50, answering archreview-r3
Q-B1: no menu's entry ends in an ellipsis either -- the menus follow the
buttons, "vereinheitlicht" --, one rule for every app, the shell and every
language, and a command that does something dangerous asks first,
whatever its label. The lane's earlier reading of GNOME's HIG for the
entries that open a dialog is withdrawn: the HIG marks them with an
ellipsis, and atomos departs from it here as the owner decided (block
menuellipsis, roadmap M12.91).

- **The kit's label.** `atomos_desktop_kit::label::Label` is a command's
  label as a message: its `const` constructors refuse an identifier or
  plural that ends in an ellipsis, so a label constant with one is a
  program that does not compile (`Label::of` makes a model's message one,
  as constant). Code sets a command's label only through the kit's
  `label` module, each function taking a `Label`: a dialog's responses
  and a response's label, a button's label, a file dialog's accepting
  button, a toast's and a banner's button, a menu's entry and a
  submenu's; a shortcut's name and the About entry are `Label`s too.
  GTK's, libadwaita's and GIO's own ways to set one from a string are
  refused everywhere else by Clippy, rows of `ci/owners.tsv`; granted
  only where a button or an entry shows a value or names a thing rather
  than a command -- the Calculator's decimal point, the Console's zoom
  level, the Clocks' weekday toggles, the Camera's cameras, the System
  Monitor's columns, a button another app hands the shell's panel in its
  own words -- and to the test kit's tests of the rule, which build what
  it refuses. Each app lists its labels (`messages::LABELS`) for its
  translations. The review of the block found the Greeter's power menu
  still saying "Power Off…" and "Restart…", out of the test kit's reach;
  its labels are now `Label`s, refused when the program is compiled, and
  its own translations test holds every language to the rule. Where an ellipsis ends
  a text is said once, by `atomos_gettext::ends_in_ellipsis`, a `const fn`
  over every form translators write (`…`, `⋯`, three full stops, three
  full-width ones, before a mnemonic written apart), on which
  `without_ellipsis` drops what it finds.
- **Positive tests over every app.** The test kit's `label` check, in
  every app's one conformance call: every menu's entry, every command's
  label and every dialog's response the app's interface definitions
  declare -- the menus a page or a context opens later among them --,
  and every label and every menu entry its main window holds as GTK holds
  them. GtkBuilder builds no menu of a file that declares a template
  apart from it, so the declared menus are read where they are written,
  as the translations' template reads them: a reading of the menus'
  structure, each entry's label held by `Label`, not a search for the
  character. Ratified by the coordinator on 2026-12-23 (review of the
  block, finding 3 (a)): a positive check over the declared menu models,
  the reading the translations' template already does, and the one way
  to reach a menu declared in a template that no widget holds until a
  page or a context opens it.
- **Every language.** No catalogue's translation of a command's label
  ends in an ellipsis: the template marks every command's message (what
  the interface definitions declare as one, the kit's labels, the
  shortcuts' names), blessing drops an ellipsis a catalogue gives one
  (`without_ellipsis`), and each app's translations test asserts none is
  left. A status or a sentence keeps the translator's punctuation.
- **What keeps an ellipsis.** Text cut off where it does not fit -- what
  GTK ellipsizes, and the operations indicator's mark that more
  operations follow --, and running text: a status ("Loading…",
  "Searching for Scanners…", "Finding the location…"), a hint, a
  sentence, a command line's argument ("[URI…]").
- **Commands that ask first.** Every command that lost its ellipsis and
  asked before still asks, in an `AdwAlertDialog` (R23.8): Files' Delete
  Permanently and Empty Trash, the Text Editor's Discard Changes, and the
  System Monitor's End, Force Stop and Pause -- the System Monitor's
  unless the person turned its question off in its preferences
  (upstream's `kill-dialog`, "Alert Before Ending or Force Stopping
  Processes", on by default). Kept, decided by the coordinator on
  2026-12-23 (review of the block, finding 2 (a)): asking is the
  default, and turning it off is the person's own explicit choice; R23.6
  says so.

## Amendment 2026-12-23: every view without content, and the selection, in the kit (emptystates)

The brief emptystates (archreview-r3 R3-9 and r10 C-4, C-7) carried the
empty state and the selection from the Clocks to every app; the lane's
choices, not the owner's, but for his rule of 2026-12-21 13:55 that they
carry out.

- **One widget of three kinds, and a loading form** (`empty_state::Kind`,
  R23.6): *empty* --
  the shape above, with no button where a person adds nothing to the view
  (the Calculator's history); *no results* -- the search's icon, which the
  kit sets, and never a button; *failed* -- what failed, what to do, and
  the button that does it where there is one; and while the view loads,
  a spinner and the title of the view's `Scope::View` operation in the
  kind's place, given only by `EmptyState::follow` -- loading is no kind
  an app can set --, so that a view's load is always an operation the
  indicator and the dock show too (R23.5), never a spinner of a view's
  own. The operation drives the form: as it ends the state shows its kind
  again, with the app's own title and hint, which following leaves as they
  were; and a window is given its application's operations as it is made,
  every application the kit makes having them, so that no load runs
  outside one. Every status page of ten apps -- twenty-four, the two
  hand-made pages of the Text Editor's open popover, the Camera's page of
  a bus without its portal, the Text Editor's folder pane that cannot be
  read and Files' page of a file without earlier versions among them --
  and the loading
  pages of Files, Weather and the Document Scanner moved onto it; no app
  has an `AdwStatusPage` of its own. A read, a load or a search the
  person cancels says "Cancelled", the indicator's word, with the button
  that starts it again. The hint is text, escaped by the kit, never
  markup.
- **The words stay upstream's where they fit** (R9.5); where an empty
  view lists what a person adds, its title says what is not there ("No
  Recordings", "No Open Documents"), new messages listed in the apps'
  `po/untranslated.tsv`. A button that had an ellipsis upstream takes
  upstream's message and translations without it, an R5.4 departure each
  port's interaction review names; menu items follow the same rule, as
  the amendment above writes it.
- **The selection and the Undo toast are the kit's** (`selection`,
  `toast::undoable`, R23.19), moved from the Clocks unchanged in shape;
  the Undo label is the app's, a `label::Label` as every command's, as
  every word of the kit's patterns is the app's. Every
  Undo toast is the kit's -- the Sound Recorder's deletions and Files'
  trash were ported onto it (the coordinator's ruling of 2026-12-23) --
  and none undoes through an action of its window's.
  Files and the Archive Manager select through GTK's
  `gtk::MultiSelection` (the alternative above), Weather selects nothing;
  none of the three is ported onto `Selection`.
