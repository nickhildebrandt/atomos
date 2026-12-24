# 0104 -- The atomos Desktop is built on GTK 4 and libadwaita through gtk-rs, and tested on a headless display of its own

**Date:** 2026-12-18 · **Status:** superseded in part; amended; accepted
(the coordinator's, within the owner's decision of 2026-12-18: the GNOME
desktop rewritten in Rust, GTK 4 and libadwaita only, nothing deprecated) ·
**Paragraphs:** §3, §4, §5, §7, §14 · [the desktop's
rulebook](../desktop/rules.md) · **Amended by:**
[0120](0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md) ·
**Superseded in part by:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: its toolkit

> **Superseded in part 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): atomos's own user interface
> library, in Rust, replaces GTK 4, libadwaita and GLib in atomos's
> programs. Superseded are this record's toolkit: gtk-rs's bindings,
> GtkBuilder's templates, GLib's main context, the C library's text domains
> for GTK, and the headless Weston as the test display (the library's test
> world replaces it). No new GTK view, widget, dialog or page is built (the
> coordinator, 2026-12-26 12:25); each application keeps this record's
> toolkit until its port lands, with its GTK code deleted in the same
> train. Its obligations stand for the library: every control named, golden
> trees, reference pictures, a language other than English in the tests.
> The record the block uirulebook2 writes supersedes the rest when the last GTK program is
> gone.

## Context

The owner decided that the atomos Desktop is GNOME rewritten in Rust,
GTK 4 and libadwaita only -- no GTK 2 or 3, nothing deprecated -- and
built against the Debian 13 every image is made of: GTK 4.18.6,
libadwaita 1.7.6, GLib 2.84.4 and GtkSourceView 5.16. Its apps must be
tested as every atomos crate is: every line covered by tests that assert,
including what a person sees and what a screen reader reads.

## Decision

1. **The bindings are gtk-rs's**, at the feature level of Debian 13, so
   that the `deprecated` lint, which clippy's `-D warnings` makes an error,
   fires for everything deprecated up to those versions:
   - `gtk4` 0.11 with `gnome_48`;
   - `libadwaita` 0.9 with `v1_7` and `gtk_v4_18`, the latter so that
     libadwaita's types carry GTK 4.18's interfaces; the workspace names
     it `adw`, as its own documentation and every example do;
   - `glib` and `gio` 0.22 with `v2_84`;
   - `gio-unix` 0.22 with `v2_84` (*named here 2026-12-21, block
     shell1*): `GDesktopAppInfo`, through which the shell reads the apps'
     desktop entries for its dock and search and the one launcher,
     `atomos-activation` (decision 0239), reads whether an entry is D-Bus
     activatable -- reading alone: an app is
     started by D-Bus activation on its well-known name (decision 0238),
     never by GIO -- and Files' mount monitor;
   - `sourceview5` 0.11 with `v5_16`;
   - `vte4` 0.10 with `v0_80`, the Console's terminal (**added
     2026-12-21**, M22.24): Debian 13's VTE 0.80.1, through gtk-rs's own
     binding, the one Rust binding of VTE for GTK 4. The alternative, a
     terminal emulator written anew in Rust, would have had to redo what
     VTE already does and GNOME Console relies on: the escape parser, the
     accessibility of the screen's text, and hyperlinks.

   They link Debian's libraries dynamically (decision 0039).
2. **Translations through the C library**, the domain bound by
   `atomos-textdomain`, atomos's own binding of the C library's two calls
   (**changed 2026-12-20**, [decision
   0120](0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md):
   `gettext-rs` 0.9 made them before, with its `gettext-system` feature):
   - Nothing is compiled: glibc holds both functions.
   - Only `bindtextdomain` and `bind_textdomain_codeset` are called. GTK
     sets the locale in `gtk_init`, so nothing calls `setlocale`, which is
     not safe while other threads run.
   - Every message is looked up with its domain named (`dgettext`,
     `dngettext`, `dpgettext2`), as GtkBuilder does for an interface whose
     `<interface domain="...">` names one.
   - The catalogues are atomos's own (decision 0105).
3. **Interfaces are GtkBuilder XML**, embedded with
   `#[template(file = ...)]`, which is `include_bytes!` underneath. Blueprint
   is refused: its own documentation calls it experimental, and every path
   to it runs its Python compiler, the gtk4 crate's `blueprint` feature at
   macro expansion included (§3). Nothing is a GResource: templates and
   stylesheets are compiled in, so there is no resource compiler and no
   build script.
   *Amended 2026-12-24* (recordsconform): templates and stylesheets are
   still compiled in, but an app's own in-window icons and sounds are a
   GResource, as [decision
   0109](0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md)
   proposes -- compiled by `glib-compile-resources` as a developer's step,
   committed under `data/resources/`, embedded with `include_bytes!` and
   held to the compiler by an oracle test, still with no build script. The
   Calculator, Clocks, the Console, Settings, the Text Editor and Weather
   carry one today. 0109 is proposed, so it changes no state of this
   record until the owner accepts it.
4. **No `unsafe`**: every desktop crate is `#![forbid(unsafe_code)]`.
   - A GObject type is subclassed only where GTK must see it, through
     gtk-rs's macros.
   - Neither Rust base classes nor GObject interfaces of our own are
     written (both need `unsafe impl`), and `set_data` is not called.
   - Composition takes their place.
5. **Window tests run on a headless display of their own**
   (`atomos-desktop-testkit`), in a `harness = false` target driven by
   `libtest-mimic` 0.8:
   - GTK is started once per process, and every call into it is made from
     that thread. libtest's runner gives each test a thread, so
     libtest-mimic runs the tests on the main thread, with libtest's
     arguments and output.
   - The target's process starts Weston's headless backend and a private
     bus in a runtime directory of its own, then starts itself again with
     an environment written whole. A process cannot change its own
     environment once it has threads. The bus is atomos's own broker
     (`atomos_testkit::bus::Bus`, since 2026-12-22, CONTRIBUTING §7); its
     system bus is the testkit's closed address, unless the target asks
     for a system bus of the run's own (`Harness::system_bus`).
   - The bus activates nothing. Until 2026-12-22 it was a `dbus-daemon`
     with a configuration of its own that named no service directory: on
     the system's `session.conf` it started the machine's portals,
     outside the harness's processes; the
     document portal's file system then kept the runtime directory after
     every run, until a build machine's `/tmp` ran out of inodes
     (2026-12-20).
   - When the tests have run, the display kills and reaps Weston, stops
     the bus and removes the directory whole. A directory it cannot remove fails
     the run. Only a harness killed by a signal, which unwinds nothing,
     leaves its directory.
   - In that environment:
     - GTK draws with its Cairo renderer (the same pixels run after run);
     - its default settings and no portal, asked neither by GTK
       (`GDK_DEBUG=default-settings:no-portals`) nor by libadwaita (`ADW_DISABLE_PORTAL`);
     - its test accessibility backend;
     - GSettings in memory;
     - one pinned font family;
     - a messages locale of the test's own (`qaa`, which ISO 639-2 reserves
       for local use). The C library translates nothing in `C.UTF-8`.
   - A widget is held to a reference picture with a tolerance. Its
     accessibility tree is held to a golden. A control nobody can name to a
     screen reader fails.
6. **Desktop crates run async on GLib's main context** (CONTRIBUTING §14's
   amendment): `glib::spawn_future_local` for what waits, and
   `gio::spawn_blocking` for what computes, with a panic it returns mapped
   to an error.
   - *Amended 2026-12-22* (block filessearchref, after QA's finding
     that Files aborted as a window closed during a search): **a worker
     holds no GObject, strong or weak**, and what it finds reaches the main
     thread through the kit's `worker` module ([the rulebook's
     R12.5](../desktop/rules.md)). Its channel is `futures-channel` 0.3's
     unbounded `mpsc`, a direct dependency of the kit: the channel of the
     futures project, which GLib's own futures support already builds on
     (`glib` and `gio` depend on it at the same version), so it adds no
     code to any program. Its receiver is a future, which the main
     context's executor polls; its sender is `Send` and holds no object.
     Receiving that stops sets the work's cancel flag, the one way the
     work hears that nobody reads it any more.
     The alternatives:
     - `glib::SendWeakRef` with `MainContext::invoke`, as Files had it, is
       the defect itself: its clone upgrades the reference on the worker;
     - glib-rs's own `MainContext::channel` is gone (0.22 has none),
       deprecated in favour of an async channel;
     - `async-channel` would be a second channel crate beside the one
       already built;
     - a queue of our own under a mutex, with a waker, would redo what
       `futures-channel` does.

     Dropping it would cost that queue of our own, about fifty lines in
     the kit, its callers untouched.

## Consequences

- The build machines carry GTK 4, libadwaita and GtkSourceView's
  development packages, Weston, the bus daemon, the DejaVu fonts and the
  Adwaita icons (`ci/host-setup.sh`). The mechanism stage refuses to run
  without them.
- `atomos-desktop-testkit` starts two programs and the test binary itself.
  It is in no image and is only ever a development dependency, like
  `atomos-testkit`, whose timeouts it waits by (§3, §5d rule 3).
- GtkShortcutsWindow is deprecated in GTK 4.18, and AdwShortcutsDialog only
  arrives in libadwaita 1.8. So the kit draws the shortcuts dialog itself,
  from libadwaita 1.7's widgets, in the shape of AdwShortcutsDialog's API.
  The move to 1.8 swaps one for the other.

## Alternatives

- **Blueprint, compiled once and checked in**: the generated XML would be
  what is reviewed and tested anyway, and the `.blp` beside it a second
  source of truth.
- **A GResource made by `gvdb` in a build script**: it buys nothing an
  app here needs. The Calculator ships no icon of its own, and templates
  and stylesheets compile in without it. It is taken up when an app has
  resources that must be one. *Amended 2026-12-24* (recordsconform): such
  apps came with the port of GNOME Clocks; the GResource that
  [decision 0109](0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md)
  proposes is compiled by the developer, not by `gvdb` in a build script.
- **`#[gtk::test]`**: it runs every test of a binary on one thread of a
  pool, in the developer's own session, with whatever display, bus, fonts
  and settings that session has. A reference picture made there is
  nobody else's.
- **cargo-nextest, a process per test**: a compositor per test, and a
  runner the workspace does not otherwise use.
