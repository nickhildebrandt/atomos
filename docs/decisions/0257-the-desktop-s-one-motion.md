# 0257 -- The desktop's one motion

**Date:** 2026-12-22 · **Status:** amended; accepted (the owner's wish of
2026-12-22 on the test laptop; built by the motionstandard block, roadmap
M12.78) · **Rules:** R20.6 to R20.12 · **Paragraphs:** §6b · **Amended
by:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: each kind's motion made by atomos's own library; the
dockmotion block, 2026-12-29: the overview's dock moves with the
overview and the search

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): the one motion stands whole --
> every kind, its duration and its two curves, with `atomos-motion` the one
> source. What makes each kind's motion changes: the table's widgets of
> libadwaita and GTK (push and pop, the tab view, the popover-menu slide,
> the revealer, dialogs, the stylesheet's control states) give way to the
> transitions of atomos's own user interface library, by the same kinds,
> and a control's state takes atomos-style's values. The rulebook's R20.6
> is rewritten so (block uirulebook1). The caret's blink, the overlay
> scroll bars' and popovers' fades run in the compositor on the same
> curves. Until an application's port lands, the table below holds for it.

## Context

On the test laptop the owner found the apps "butter-smooth" and asked for
every change of an app's main content to move -- Clocks' World, Alarms,
Stopwatch and Timer, Settings' panels, Files' locations -- by one
standard for the whole desktop, so that it feels cast from one mould,
unlike GNOME, whose apps were made by different people in different
years.

What the apps did (develop at b38da90c7): 45 stacks in eleven crates'
templates.

- Three view switchers (Clocks, System Monitor) used `AdwViewStack`
  without transitions: a page changed at once.
- Content stacks were `GtkStack`s with no transition, or with a
  crossfade or a slide each chose itself (Camera, Text Editor, Sound
  Recorder, the Calculator's popovers).
- Settings changed panels with `AdwNavigationView::replace`, which never
  animates, so a panel chosen in the sidebar replaced the last at once.
- Files showed another folder in the same view, at once.
- One revealer set its duration itself.

The toolkits give the pieces but no standard:

- **libadwaita 1.7** has `AdwViewStack:enable-transitions`, a crossfade
  of 200 ms on its `ease` curve (its source, `adw-view-stack.c`). The
  brief's "AdwViewStack: none in 1.7" was wrong; 1.7 added it.
- `AdwNavigationView` slides on a critically damped spring (damping
  ratio 1, mass 1, stiffness 1000), and `AdwDialog` has its own motion.
- **GTK 4.18's** `GtkStack` crossfades linearly and slides on an
  ease-out cubic, 200 ms by default; `GtkRevealer` takes 250 ms. GTK's
  popover menus slide to a submenu with a `GtkStack` (slide-left-right,
  its size interpolated).
- Both skip every transition where `gtk-enable-animations` is off. GTK
  4.18 has no finer reduced-motion setting (`gtksettings.h`).
- Neither stack keeps input from the child going away: both leave it
  mapped while they cross, and GTK's pick takes the later child first,
  so a click during a crossfade can reach the view that is leaving.
- The GNOME HIG names no durations; Material 3 calls 200 ms `short4`, a
  change within a view, and uses "fade through" for peer destinations and
  shared-axis slides for sequences; Apple's HIG asks that reduced motion
  turn slides into dissolves.

## Decision

**One table of kinds (R20.6)**, each with its one motion:

| Kind | Motion |
|---|---|
| content (peer views, a view's states) | crossfade |
| hierarchy | libadwaita's push and pop |
| tabs, and the pane that follows the selected tab | libadwaita's tab view, at once |
| a popover's steps | GTK's popover-menu slide |
| disclosure | the revealer's own |
| dialogs | libadwaita's |
| a popover opened (the top bar's date menu and quick settings) | fade in as it opens, closed at once |
| reload | fade in |
| what goes (a passing label, a flash's white) | fade out |
| a surface flashed (a console's bell) | lit at once, faded back |
| a thing to another place (a view paged, a marker, the overview's windows) | move |
| a state that asks to be seen (a paused time) | pulse |
| a control's state (hovered, pressed) | libadwaita's stylesheet's |
| a control's face, or a size a breakpoint chooses | none |

- **Peers crossfade, never slide.** A slide claims a spatial order that a
  sidebar's items or a view switcher's pages do not have. This is
  libadwaita's own choice for `AdwViewStack` and Material 3's fade
  through.
- **One duration**, 200 ms, for every transition of atomos's own, and two
  curves: libadwaita's `ease` (CSS's `ease`) for what fades, ease-out
  cubic for what moves; libadwaita's spring for hierarchy. A pulse is a
  second each way, dimmed to libadwaita's `.dimmed`, 55 %. No program
  writes a duration or a curve (R20.5, R20.7).
- **Desktop-wide, by construction.** The values and curves are one leaf
  crate's, `atomos-motion`, on nothing: the kit gives them to
  libadwaita's animations, and the compositor, which draws without GTK,
  computes its overview's move and a capture's flash by them. Where
  gnome-shell took 250 ms and `EASE_OUT_QUAD` for its overview and
  500 ms for its flash, atomos takes the one duration and curves. The
  apps' own easings -- a camera's 400 ms flash, a label's 500 ms fade, a
  paging's 400 ms, two blinks on two curves, the shell's 250 ms dots, a
  console's bell, and stylesheet transitions copied from upstream -- are
  gone into the kit's kinds.

**One implementation, `atomos_desktop_kit::motion`.**

- `content(&adw::ViewStack)`: the crossfade, and the view going made
  untargetable until the crossfade ends (its own `can-target` given
  back, also when a crossfade is cut short by the next change). Every
  content stack becomes an `AdwViewStack`, so that every crossfade is
  libadwaita's and on one curve; a `GtkStack`'s linear crossfade is used
  nowhere.
  It also makes each view the accessible child of its own page:
  libadwaita 1.7 leaves a view added in code the stack's, and GTK then
  tells it a second time as the sibling of the view before -- the
  Calculator's panel, made when its view is first chosen, was told twice
  to a screen reader. A test of the kit's holds it; the fix belongs
  upstream, and goes when libadwaita has it.
- `steps(&gtk::Stack)`: GTK's popover-menu slide.
- `instant(&gtk::Stack)`: type none, duration 0. This differs from a
  `GtkStack` as GTK makes it (type none, 200 ms), so an undeclared stack
  is told from a declared one by its properties alone, without a
  registry.
- `Reload`: an `adw::TimedAnimation` of the view's opacity from 0, set
  to 0 on the frame the new data arrives in. libadwaita sets an
  animation's first value only at its first tick, which would show the
  new data whole for a frame before it faded. Files plays it when a new
  place's first items are listed, not when the place is named: the read
  is asynchronous, and a fade begun at the name would fade the place
  left back in.
- `FadeOut`, `Move` and `Pulse`, made the same way; `FLASH`, a class the
  kit's stylesheet flashes a window's header bars by, in the colour the
  app's stylesheet gives. The opacity kinds hold their widget weakly, as
  libadwaita's animations do, so that a widget may keep its own motion.
- `easing(Curve)`, libadwaita's easing of each of `atomos-motion`'s
  curves; the kit's test holds both curves to libadwaita's own values.
- `Transition::of(&widget)` reads the kind back.

**The guard is the conformance check every app's window test already
makes** (`atomos_desktop_testkit::conformance`, which the contract stage
requires):

- `motion::violations` walks the main window and fails every stack of
  the app's the kit did not give a motion, a popover's steps outside a
  popover, and every navigation view without transitions. The stacks GTK
  and libadwaita make inside their own widgets are told apart: a library
  makes its stacks in code without an identifier, which an app may not
  (`templates` refuses a stack without an identifier; and, amended
  2026-12-25 by motionfinish, Clippy refuses the types `gtk::Stack` and
  `adw::ViewStack` in code by their resolved paths, but where
  `ci/owners.tsv` grants them -- the module of a template's widget's
  struct, the kit's and the test kit's motion, tests -- so that
  `glib::Object::new::<gtk::Stack>()`, which `coded`'s words missed, is
  refused with every other way to make one outside those modules; a
  template's widget's module, which holds its stacks, is granted whole
  because gtk4-macros' `CompositeTemplate` names each child's type again
  in an impl beside the struct, and there `coded`'s words are what is
  read. The review holds what neither sees: a stack made by
  `glib::Object::new` in such a module -- in Clocks' window, `let pages:
  adw::ViewStack = glib::Object::new();` handed to `set_child` -- one
  whose type the compiler infers from a function that takes a stack
  (`motion::content(&glib::Object::new())`, a view switcher's
  `set_stack`), and one made from its type's name
  (`glib::Type::from_name`) or from an interface definition written in
  code; roadmap M12.106 narrows the grant to the template's struct and
  its derive), or in its own templates under
  identifiers the test kit lists by widget (`LIBRARY_STACKS`, read from
  GTK's and libadwaita's sources).
- `motion::declared` holds every stack of an app's templates to a call of
  the kit's naming it in the code of the template's widget, so that a
  stack in a row or a dialog no test shows is held too.
- `motion::templates` and `motion::coded` refuse a transition's type,
  duration or switch written in an app's templates -- as a property, a
  breakpoint's setter or a binding -- or code. Revealers are held there
  alone: libadwaita's own revealers have durations of their own
  (`AdwTabBar`'s 200 ms), and an app sets none.
- The repository rule §5d.49 (`atomos-conformance`, decision 0200, with
  its breakers and passers) holds the rest of the workspace: no Rust
  source but `atomos-motion`'s and the kit's motion module names a curve,
  libadwaita's animations or easings, and no stylesheet but the kit's
  sets a transition or an animation or names keyframes. That reaches the compositor and every component, not
  only the apps a conformance test checks.
- "An app switches main content without the kit's transition" is
  therefore a failing test, not a review finding -- for a stack. Content
  replaced in a container without a stack, and a content stack declared
  as a control's face, the checks cannot tell; R20.12 leaves them to the
  review.

**Settings' panels** are an `AdwViewStack` of one `AdwNavigationView` per
top-level panel. Choosing another panel crossfades; a subpanel is pushed
onto its panel's view and popped back; a subpanel reached from a sibling
subpanel is pushed over the panel's page in one motion (the sibling
popped without a motion of its own); one reached from another panel is
placed beneath the crossfade.

**Reduced motion (R20.10)**: the person's switch (`gtk-enable-animations`)
turns every transition off, as the toolkits do. The finer
`reduced-motion` preference (crossfades kept, slides turned into them)
waits for GTK's own setting; reading the portal in the kit to restyle
libadwaita's navigation, which the kit cannot reach, would make one half
of the desktop follow it and not the other.

**Decided 2026-12-22 (D-20261222-2056-13, the evening list's 14.10 and
14.11; recorded here 2026-12-25 by motionfinish):**

- **14.10: reduced motion keeps crossfades.** A crossfade moves
  nothing, so the person's preference for less motion does not take it
  away: the finer preference -- crossfades kept, slides turned into
  them -- is the one atomos follows, adopted once atomos's own GTK
  carries GTK's `gtk-interface-reduced-motion` (the GNOME stack built
  from its releases, M24.22; D-20261223-0206), by roadmap M12.105. Until
  then the toolkits' one switch is all the kit can read, and off it
  still ends every transition, crossfades among them, as the paragraph
  above says.
- **14.11: the switch is "Reduce Animation" on the Settings'
  Accessibility page,** as GNOME's is, when that page is built (M22.18),
  and no lone switch before it.

This record adds, as its design and not as 14.11's: until M12.105 the
switch writes `org.gnome.desktop.interface` `enable-animations`, which
GTK reads as `gtk-enable-animations` -- every transition off, as
today -- through the one owner decision 0217 asks of every setting,
the settings daemon that carries the accessibility settings (M22.19).
What the switch is once the finer preference is adopted -- whether it
becomes that preference's switch, keeping crossfades, and which key it
then writes -- 14.11 did not decide: this record leaves it open, to be
decided with M12.105.

**Frames (R20.11)**: `atomos_desktop_testkit::motion::recorded` reads the
frames a transition draws, and the app's work for each, from GDK's frame
clock. The kit's tests record each kind on the headless display. The
kernel's judgement on hardware stays M22.103's, through M22.31's
harness.

**Amended 2026-12-23 (the coordinator, the quicksettings1 review):** a
popover opened is a kind of its own. GTK 4 animates no popover, and the
brief of the quick settings asks their menu to open and close by this
decision, so the kit gives one kind, `motion::opening`, which the date
menu and the quick settings both take: the popover fades in from nothing
over the one duration on libadwaita's `ease`, as gnome-shell's menus open,
and at once where animations are off. It closes at once: GTK hides a
popover on the press that closes it, and no change waits for its motion,
so a closing menu never takes a press meant for what lies under it.

**Amended 2026-12-24 (D-20261224-1450 and D-20261224-1450-2; Nick,
2026-12-24 14:50):** a window's caption in the overview is part of the
window's motion. The overview's process draws each caption -- the app's
icon, the title -- once, into two surfaces it hands the compositor
(`atomos_shell_v1.set_caption`), and the compositor draws them with the
window at every frame of its opening, closing and rearranging: the icon
across the window's bottom edge, grown with the overview's passage as
gnome-shell's `_updateIconScale`; the title on the highlighted window
alone -- under the pointer or the keyboard's choice -- faded in as
`showOverlay`, above the shell and whole on the output. Drawn by the shell
at each window's final place, the captions stood while the windows flew
there, a second motion beside the window's. The dock moves in no one's
order but its own: every app by its name, folded, with no favourites,
pinning or reordering by the person.

**Amended 2026-12-29 (the dockmotion block; the owner's words of
2026-12-29 20:49, `nick-antworten-20261229-2050.md`):** the sentence above
speaks of the dock's order -- its apps by their names, which no person
rearranges -- and it stands. The dock itself now moves, as a thing to
another place (R20.6's move), by the compositor, which draws the
overview's component:

- **With the overview.** Opening, the dock comes in from below together
  with the windows' move, and leaving -- by Super, by Escape on an empty
  search, by an app started from the dock or a result -- it goes out
  below with them: it is drawn by the overview's passage itself, one
  transition on one clock, the one duration on the move's curve, so that
  both are one motion at every frame by construction.
- **With the search.** The first character typed -- the windows' place
  given to the results -- takes the dock out below; the search emptied, by
  hand, by Escape or by the entry's own button, brings it back from
  below: over the one duration on the move's curve, as the windows fade
  out and in beside it. Seen by the owner on the laptop: the results'
  cards have the very colour of the dock's plate, and the dock is not
  needed while searching.
- **Turned round mid-way**, it goes on from where it is, never from its
  start: how far it is in is the lesser of the passage and the search's
  share, each a transition that turns where it is.
- **Out of sight**, the dock is drawn nowhere and takes no pointer; the
  component takes the keyboard's focus and a screen reader's notice off it
  while its search shows. Moving, the pointer passes over it unseen, and a
  press is judged where the dock goes: on its way in, the press is the
  dock's where it comes to rest; on its way out, no one's (the
  coordinator's ruling with the firstoverviewclick block, 2026-12-29).
- **The results keep their room**: the dock's band is left to the dock
  and the compositor, the results are held above it and clipped there,
  and nothing of their layout moves while the dock goes or comes. Both
  ways were rendered and looked at (2026-12-30): on an output of a usual
  height they look the same, the results at the top of their place with
  room to spare; only on one too low for them (1024 x 300) would the room
  the dock leaves show their names, which the place held cuts at the
  dash's top edge. Growing them into it would paint them into the band
  the compositor moves with the dock -- they would slide out below with
  it -- or lay the shell's window out at every frame on its own clock, a
  second clock beside the motion. The dock in a surface of its own would
  let them grow; until an output that low is served, the clip stands.
- **Reduced motion**: the dock is in or out at once, until M12.105 and
  M22.606 give the finer preference -- "reduce" means "off" (R20.10), one
  rule for the whole desktop (the coordinator's ruling, 2026-12-30).

The component says where its dock is in the same request that gives the
windows' and the strip's areas (`atomos_desktop_shell_v1.set_overview_areas`),
and draws nothing but the dock in the band from the dock's top edge to the
output's bottom edge, which the compositor moves (`desktop::dock`).

## Consequences

- Every app's content now moves, the same way; the owner's examples --
  Clocks' pages, Settings' panels, Files' locations -- crossfade or fade
  in.
- A new app inherits the check through `conformance::violations`: it
  cannot ship a stack without a declared motion.
- `GtkStack` remains only for popover steps and control faces.
- The compositor's motions (M22.6, M22.7, M22.12) take the same
  duration and curves; a shell's or compositor's motion still to come
  takes them too, and §5d.49 refuses one of its own.
- A capture's flash, and with it the spacing between two captures, is
  200 ms, not gnome-shell's 500 ms; the overview opens in 200 ms on
  ease-out cubic, not gnome-shell's 250 ms on `EASE_OUT_QUAD`: one
  duration (the coordinator's decision of 2026-12-22, the block's
  questions Q3 and Q4). The flash counts its 200 ms from the first frame
  that draws it, as the overview counts its move, so a late first frame
  still shows it white, and a capture waits until the last one's flash
  has ended (decision 0219, point 6, amended).
- **Not done here.** The kernel-judged frame gate on the laptop (M22.103),
  and the finer reduced-motion preference until GTK has it.

## Alternatives not taken

- **Slides for peer views.** Directional, but they claim an order the
  views do not have, and they move a large area where a fade only
  changes opacity.
- **A registry of declared stacks in the kit.** Not needed: an instant
  stack's duration 0 tells it from GTK's default.
- **Keeping `GtkStack` for content with a crossfade.** GTK's crossfade is
  linear and libadwaita's eased: two curves for one kind.
- **The compositor keeping gnome-shell's durations and curves.** It is
  the same desktop: an overview that moves on another curve and duration
  than the apps' is the patchwork this decision removes.
- **Per-app easings kept where upstream had them.** Faithful to each
  upstream, but each upstream chose alone; that is the GNOME the owner
  wants the desktop not to be.
- **A wrapper widget around each stack.** `GtkStack` and `AdwViewStack`
  are final types, and a wrapper would change every app's API for what
  one call at construction does.
