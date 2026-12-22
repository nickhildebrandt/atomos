# 0257 -- The desktop's one motion

**Date:** 2026-12-22 · **Status:** accepted (the owner's wish of
2026-12-22 on the test laptop; built by the motionstandard block, roadmap
M12.78) · **Rules:** R20.6 to R20.12 · **Paragraphs:** §6b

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
| tabs | libadwaita's tab view, at once |
| a popover's steps | GTK's popover-menu slide |
| disclosure | the revealer's own |
| dialogs | libadwaita's |
| reload | fade in |
| a control's face, or a size a breakpoint chooses | none |

- **Peers crossfade, never slide.** A slide claims a spatial order that a
  sidebar's items or a view switcher's pages do not have. This is
  libadwaita's own choice for `AdwViewStack` and Material 3's fade
  through.
- **One duration**, 200 ms, for every transition the kit gives, and the
  toolkits' own curves (libadwaita's `ease` for fades, GTK's ease-out
  cubic for slides, libadwaita's spring for hierarchy). No app writes a
  curve (R20.5).

**One implementation, `atomos_desktop_kit::motion`.**

- `content(&adw::ViewStack)`: the crossfade, and the view going made
  untargetable until the crossfade ends (its own `can-target` given
  back, also when a crossfade is cut short by the next change). Every
  content stack becomes an `AdwViewStack`, so that every crossfade is
  libadwaita's and on one curve; a `GtkStack`'s linear crossfade is used
  nowhere.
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
- `Transition::of(&widget)` reads the kind back.

**The guard is the conformance check every app's window test already
makes** (`atomos_desktop_testkit::conformance`, which the contract stage
requires):

- `motion::violations` walks the main window and fails every stack of
  the app's the kit did not give a motion, a popover's steps outside a
  popover, and every navigation view without transitions. The stacks GTK
  and libadwaita make inside their own widgets are told apart: a library
  makes its stacks in code without an identifier, which an app may not
  (`coded` refuses a stack made in code, `templates` one without an
  identifier), or in its own templates under identifiers the test kit
  lists by widget (`LIBRARY_STACKS`, read from GTK's and libadwaita's
  sources).
- `motion::declared` holds every stack of an app's templates to a call of
  the kit's naming it in the code of the template's widget, so that a
  stack in a row or a dialog no test shows is held too.
- `motion::templates` and `motion::coded` refuse a transition's type,
  duration or switch written in an app's templates -- as a property, a
  breakpoint's setter or a binding -- or code. Revealers are held there
  alone: libadwaita's own revealers have durations of their own
  (`AdwTabBar`'s 200 ms), and an app sets none.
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

**Frames (R20.11)**: `atomos_desktop_testkit::motion::recorded` reads the
frames a transition draws, and the app's work for each, from GDK's frame
clock. The kit's tests record each kind on the headless display. The
kernel's judgement on hardware stays M22.103's, through M22.31's
harness.

## Consequences

- Every app's content now moves, the same way; the owner's examples --
  Clocks' pages, Settings' panels, Files' locations -- crossfade or fade
  in.
- A new app inherits the check through `conformance::violations`: it
  cannot ship a stack without a declared motion.
- `GtkStack` remains only for popover steps and control faces.
- **Not done here.** The kernel-judged frame gate on the laptop (M22.103),
  and the finer reduced-motion preference until GTK has it. The shell's
  and compositor's own animations (M22.6, M22.7, M22.12) follow
  R20.1-R20.5 and FL-4; this decision is the apps'.

## Alternatives not taken

- **Slides for peer views.** Directional, but they claim an order the
  views do not have, and they move a large area where a fade only
  changes opacity.
- **A registry of declared stacks in the kit.** Not needed: an instant
  stack's duration 0 tells it from GTK's default.
- **Keeping `GtkStack` for content with a crossfade.** GTK's crossfade is
  linear and libadwaita's eased: two curves for one kind.
- **A wrapper widget around each stack.** `GtkStack` and `AdwViewStack`
  are final types, and a wrapper would change every app's API for what
  one call at construction does.
