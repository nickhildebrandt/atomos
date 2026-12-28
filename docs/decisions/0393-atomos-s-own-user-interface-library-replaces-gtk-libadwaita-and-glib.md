# 0393 -- atomos's own user interface library replaces GTK, libadwaita and GLib

**Date:** 2026-12-26 · **Status:** amended 2026-12-31 by 0459 (F4
answered: the message format) and by 0457 (point 2's "never leaves the
process", design C6 and R59: the tree leaves an app over a socket the
compositor hands in, to atomos-mcp while the AI interface is on, never
from a protected view), 2026-12-27 by 0397 (point 9's tables the
libraries' own, held to the tree's one Unicode database), by 0407 (F1's
every modern card Intel's and AMD's, no NVIDIA's) and by 0423 (F2's
reading decided); accepted; the
owner's order, dictated
in chat on 2026-12-26 at 12:11 and registered as D-20261226-1736 (one user
interface library of atomos's own, in Rust, replaces GTK, libadwaita and
GLib and what hangs on them in atomos's programs), and his
answers of the same afternoon: the design and plan approved for now, without
accessibility (D-20261226-1638), the graphics exception for every program
that draws (D-20261226-1651, F1), a user of its own for each application
(D-20261226-1654, D-20261226-1655, F6 (a)), the order of the ports left to
the coordinator (D-20261226-1658-3, F5 (a)), every face and colour emoji in
the desktop's image (D-20261226-1702, F3 (d) and (e)), drawing on the
graphics card alone (D-20261226-1714, D-20261226-1715-2, F2); the
architecture is the design's (block uikitdesign), an implementation the
coordinator chose within the order and the owner approved for now; A19's
"answered" read by the coordinator (2026-12-26) as the questions that govern
what can start, so it lands while F6 (b) to (e) hold only M22.488, M22.610
and M22.611; F2's reading of what the processor computes decided by the owner on 2026-12-27 and recorded in 0423; open with the owner: F3 (a) to (c),
F5 (b), F6 (b) to (e), F8 (a) to (d) and F9, each marked below; F4 handed
by the owner to the coordinator (D-20261231-1832) and answered by 0459; point
6's order amended 2026-12-30 by the coordinator (D-20261230-0739), its
verdict fine-grained signals; point 8's protected surfaces ruled
2026-12-31 by the coordinator on the design's review, section 12 A10 ·
**Research:** the uikit study of 2026-12-26 (block uikitdesign over six
strands: inventory, frameworks, drawing, text, system, tools), kept with the
project's coordination records; the design's sections are cited as
"design §n" · **Paragraphs:** CONTRIBUTING §3, §4, §5, §5d, §7, §7a, §11; the
desktop rulebook R1, R4 to R6, R11, R12, R15, R16, R20, R22, R23 · **Rows:**
M22.470 (this record); the plan's M22.462 to M22.464, M22.471 to M22.544,
M22.546, M22.548, M22.550, M22.552, M22.554, M22.556 and M22.558 to M22.611
(the numbers between are block appaccounts') · **Supersedes in part:**
[0104](0104-gtk-4-and-libadwaita-through-gtk-rs.md) (GTK 4, libadwaita,
gtk-rs, GtkBuilder, GLib's main context and the headless Weston as the
desktop's toolkit and test display; its obligations stay) · **Amends:**
[0041](0041-libdbus.md) (GDBus only inside foreign GLib programs),
[0109](0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md) (the
GResource ends with each port), [0112](0112-atomos-s-own-smithay-fork.md)
(GTK's own libwayland connection ends with each port),
[0113](0113-the-graphics-exception-crate.md) (the graphics exception serves
every program that draws, F1),
[0120](0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md)
(exception TD retired with the last GTK program),
[0150](0150-atomos-dbus.md) (`atomos-dbus` in every atomos program),
[0244](0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md) (the
agent's dialog drawn by the library),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
(the kit's canvas a component of `atomos-components`),
[0257](0257-the-desktop-s-one-motion.md) (R20.6's "Made by" column the
library's), [0297](0297-one-protected-dialog-for-every-secret-and-approval.md)
(the prompt drawn by the library on the graphics card) · **Builds on:**
[0082](0082-no-compatibility-before-1-0.md),
[0103](0103-the-desktop-s-licence-boundary.md),
[0149](0149-the-event-loop-adopted-from-calloop.md),
[0205](0205-the-central-search-s-names-index.md) (one Unicode version),
[0217](0217-atomos-system-settings-and-its-page-to-service-map.md) (a page
a function of the service's state, now the whole library's model),
[0293](0293-the-graphics-device-s-five-rules.md),
[0301](0301-x86-64-v3-the-processor-baseline.md),
[0311](0311-no-plugins-and-no-webassembly.md),
[0323](0323-one-description-per-program-on-systemd.md) · **Amended
by:** [0397](0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md),
2026-12-27: point 9's tables are the libraries' own, held to the tree's one
Unicode database over every code point; [0407](0407-no-nvidia-graphics-in-atomos-1-0.md)
(2026-12-27, D-20261227-1051: the graphics card a program draws on is any but
NVIDIA's; no NVIDIA graphics in 1.0);
[0423](0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md),
2026-12-27: F2's reading decided, the atlas filled on the graphics card, documents
drawn by the card's one scan converter (points 7, 10 and 12);
[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(2026-12-31, the coordinator's ruling Q1 on D-20261231-1818: point 2's
tree leaves an app only over a handed socket; design C6 and R59);
[0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md)
(2026-12-31, D-20261231-1832: F4 answered -- PO and gettext's syntax kept,
CLDR's plural categories; point 9's last sentence and the refused
alternative's reason)

> **Amended 2026-12-27** by
> [0423](0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
> (the owner, 2026-12-27 19:53, 20:12 and about 21:00: D-20261227-1953-4,
> D-20261227-2012-2, D-20261227-2100). Each change below keeps the reason
> this record gave.
>
> - **Point 7, the atlas.** It was to be rasterised on the processor by a
>   port of FreeType's coverage rasteriser (`ftgrays.c`), so that glyphs
>   stay as GTK draws them, with F2's reading open. It is filled on the
>   graphics card by the one scan converter of 0423 point 3 (block
>   01-cardcoverage): the processor flattens a glyph's outline as
>   `ftgrays.c` does, in its 24.8 integer arithmetic, and bins the segments
>   into cells; the card computes the coverage as `ftgrays.c` accumulates
>   it, held to FreeType's within one level of 255 on llvmpipe and two on a
>   card. Glyphs stay as GTK draws them, the reason point 7 gave. No
>   processor port of `ftgrays.c`'s coverage is built for the interface;
>   on the processor, coverage is computed for printing alone, by the
>   print drawer's executor (0423 points 3 and 6).
> - **Point 7, "the rasteriser that documents use stays `atomos-paint`'s;
>   a single rasteriser for both is measured by the renderer's brief".**
>   `atomos-paint`'s rasteriser goes (block 01-geometryadopt); documents'
>   tile programs are drawn by the renderer's document programs in a
>   confined drawing worker (0423 point 4), with the interface's scan
>   converter: one rasteriser on the screen for both, the coordinator's
>   form (0423 point 3) within the owner's decision that the card draws.
> - **Point 5's licence paragraph**, "`atomos-renderer`'s module `raster`
>   ports FreeType's `ftgrays.c` and keeps the FreeType Licence": the
>   FreeType Licence goes with the code ported from `ftgrays.c`, wherever
>   it lands -- its flattening in `atomos-geometry` (block 01-cardcoverage),
>   and any crate a later block ports more of it into says so, as point 5
>   asks of the renderer.
> - **Point 10, the build machines' test pictures through Mesa's llvmpipe**
>   ("F2's reading, open"): decided as read. Tests draw with the shipped
>   renderer on llvmpipe through EGL's surfaceless platform on the build
>   machines, and on QEMU's virtual card; nothing else is drawn by a
>   processor graphics driver (0423 point 7).
> - **Point 12, F2's reading**, decided: of its three things, the atlas is
>   filled on the card (above), not on the processor; PDF pages are drawn
>   by the card in the drawing worker, the confined helper interpreting and
>   encoding them (0423 points 2 and 4); the test pictures are as read.
>   The processor computes geometry and decodes data and, outside
>   printing, no value of a drawn pixel (0423 point 1). Printing is the one
>   exception the owner named: the print service's drawer draws pages on
>   the processor, and no desktop program links its executor (0423 point
>   6). D-20261226-1715-2 is read so, printing excepted by D-20261227-2100.

## Context

atomos's 24 desktop crates stand on GTK 4.18.6, libadwaita 1.7.6, GLib
2.84.4, Pango, Cairo, gdk-pixbuf, GtkSourceView and VTE: about 2.1 million
lines of C, of which atomos names 663 items (the inventory strand). What
that stack costs was measured (drawing §1, system §6.3, tools §1.1):

- **Start:** 176 to 202 ms to the first frame without shader compiles, and
  1.3 s with GSK's shaders compiled on llvmpipe (virtual machine).
- **Scrolling:** 4.4 ms of main-thread time a scroll frame at 200 rows, and
  26 ms at 2,000 rows.
- **The caret:** 93 to 197 wakeups a second while it blinks.
- **Memory:** 78 to 94 MiB PSS an application on the test laptop.
- **Libraries:** 104 to 111 shared libraries mapped, and 30,021
  relocations before `main`.
- **Tests:** window tests that wait for 41 to 78 % of their time.
- **Crashes:** three classes of crash from GObject's lifetimes, one of them
  GTK's own open defect (gtk#8654, D-20261224-1413-6).

The owner decided on 2026-12-26 at 12:11 (D-20261226-1736) that one user
interface library of atomos's own, in Rust, takes their place, the drawing
beneath GTK too. His points, in his order:

1. look and feel unchanged;
2. no GLib;
3. deep research first, then build, then optimise;
4. clearly better in speed, battery, stability and security;
5. applications separated from one another;
6. Wayland and atomos's compositor only;
7. testability;
8. tools and a developer's experience, for others too;
9. less code, all Rust, gettext questioned, GStreamer looked at apart;
10. `unsafe` by atomos's rule: a handful of places, each listed to him.

The coordinator ruled at 12:25 that no new GTK view, widget, dialog or page
is built meanwhile, and limited the queued desktop work to its parts
without a toolkit. The study's design (block uikitdesign, 14:47) settled
the strands' thirteen contradictions (design §1, C1 to C13) and put nine
blocks of questions to the owner (design §10, F1 to F9). He approved the
design and its plan for now at 16:38, and answered F1, F2, F3 (d) and (e),
F5 (a), F6 (a) and F7 by 17:15.

## Decision

This record keeps three things apart: what the owner decided (points 1 to
3), what the design decides as its implementation, approved for now with
the plan (points 4 to 11), and what waits for him (point 12). Nothing open
is stated here as decided.

### What the owner decided

1. **One library of atomos's own replaces GTK, libadwaita and GLib in
   atomos's programs, and what hangs on them** (D-20261226-1736); the
   design names it (design §3.2 G2): Pango, Cairo, gdk-pixbuf,
   GtkSourceView, VTE, librsvg, libxkbcommon and fontconfig leave our
   applications. The look and the way of working stay libadwaita's
   and GNOME's; the colours stay Adwaita's scheme, as atomos's design
   (D-20261226-1638). The library serves atomos's own desktop alone, on
   Wayland alone, through atomos's compositor.
2. **No accessibility** (D-20261226-1638, answering F7; it replaces
   D-20261224-1434-4). Nothing for blind, deaf or otherwise disabled
   people is built, planned or tested: no screen reader, no AT-SPI bridge,
   no accessibility bus, no accessibility tests. The design reads it so
   (its amendment of 16:44, and the coordinator at 16:48): no magnifier, no
   captions, no high-contrast style, no text-size setting, no conformance
   tests of contrast or doubled text; what stays because it is no
   accessibility feature is every view operable by keyboard, right-to-left
   text, every language, reduced motion as its existing key says, and a
   small tree of role, name, state and value in each application, which
   tests find elements by and which never leaves the process.
3. **The owner's answers to the design's questions:**
   - **F1 (a)** (D-20261226-1651): the graphics exception `atomos-graphics`
     (GR, decision 0113) serves every program that draws, not only the
     compositor: one crate, one place for the calls into Mesa, about 17
     more entry points, each by the `unsafe` rule. Graphics performance is
     to be excellent and support complete on every modern card the kernel
     supports -- Intel, AMD and NVIDIA, each with its open-source driver.
   - **F2** (D-20261226-1714, D-20261226-1715-2): atomos's applications
     draw on the graphics card alone, the views of security (the prompt,
     the lock screen, the greeter) among them; there is no processor
     renderer, not as a fallback either. Which build of Mesa carries it
     (F2 (e)) is the coordinator's to choose. The design reads the answer as
     F2 (a), so a drawing service of its own for every application
     (F2 (c)) is not planned.
   - **F3 (d) and (e)** (D-20261226-1702; its record is 0254's, written by
     the block 02-fontfaces): every
     face atomos's languages and the web need, and colour emoji, are in the
     desktop's image, about 26 MB.
   - **F5 (a)** (D-20261226-1658-3): the order of the ports is the
     coordinator's; chosen: Files after the Calculator.
   - **F6 (a)** (D-20261226-1654, D-20261226-1655): every application of a
     person runs as a user of its own, a fixed number per person and
     application given by atomos's own rule -- no account, shown in no
     login and no list of users. The person notices nothing on the desktop.
     Its mechanism and record are block appaccounts'.

### What the design decides, as implementation

4. **The crates.** About fourteen crates with one job each form the
   library (design §2.1): `atomos-scene` and `atomos-renderer`;
   `atomos-font-index` and `atomos-text`; `atomos-icon-pack`;
   `atomos-semantics`; `atomos-display`; `atomos-layout` and
   `atomos-editing`; `atomos-view`; `atomos-style` and `atomos-components`;
   `atomos-application`; the test harness `atomos-view-testkit`; beside
   them the program `atomos-gallery` (never shipped), the Text Editor's
   engine `atomos-source` and the confined helper `atomos-media-host`.
   Every one carries `#![forbid(unsafe_code)]`, and there is no facade
   crate (§5d rule 11). `atomos-desktop-kit`, `atomos-desktop-testkit` and
   `atomos-textdomain` are replaced, not ported, and removed with the last
   GTK program.
5. **Licences** (0103 as amended on 2026-12-24, CONTRIBUTING §11): the
   crates that port or derive from GNOME are GPL-3.0-or-later from their
   first commit -- `atomos-style` (libadwaita's values), `atomos-components`
   (libadwaita's and GTK's widgets) and `atomos-source` (GtkSourceView's
   interpreter and schemes). What atomos writes without deriving from GNOME
   is Apache-2.0, as `atomos-desktop-kit` was: `atomos-application`,
   `atomos-gallery` and every other crate of the library; a brief that
   ports GNOME's code into one of them makes it GPL and says so, as a
   brief that ports GtkText's code would for `atomos-editing`.
   `atomos-renderer`'s module `raster` ports FreeType's `ftgrays.c` and
   keeps the FreeType Licence (FTL, permissive, combinable with GPL-3.0), so
   the renderer is `Apache-2.0 AND FTL` with FreeType's credit in its
   notice, and the brief that ports it puts FTL on `deny.toml`'s list and
   in the `deps` stage's table as permissive. Since D-20261224-1329-2 a
   program's licence follows what it links and the `deps` stage computes
   it, so every application on the components is conveyed under the GPL,
   version 3; the library's layers depend downwards only (design §2.1) for
   their structure, not for a licence. The confirmation of this reading is
   F8 (d), open.
6. **The programming model.** A view is a plain Rust function of the
   application's state. ~~Scopes re-run only when a value they selected
   changes, and a keyed difference writes only changed properties into a
   retained tree that owns layout, focus, editing, scrolling and animation
   (frameworks §7's rules, by construction where the types carry them).~~
   Only changed properties are written into a retained tree that owns
   layout, focus, editing, scrolling and animation (frameworks §7's rules,
   by construction where the types carry them). ~~Fine-grained signals are
   built beside it on the Calculator and taken if they are 10 % or more
   better in counted work per input.~~ The rulebook's Model (R3, R4) stays
   whole; its ViewModel layer goes.
   **Amended 2026-12-30** (the coordinator, in writing, 07:39,
   D-20261230-0739, and the coordinator's rulings of the same day on its
   review; the verdict measured by block uiverdictbc; the struck sentences
   above are what it changed, the sentence after the first the one that
   replaces it): the order, not the measure. Scopes that re-run when a value they
   selected changes (frameworks' candidate C, built first in
   `atomos-view`) and fine-grained signals whose bindings write the
   property they feed (candidate B) were weighed before any port, on two
   throw-away forms written in both: a display with 24 keys and a history
   of 2,000 entries of which 40 rows are shown, and a settings page of 20
   rows with a dialog. The measure stayed counted work per input --
   allocations, computations run and nodes written, from the input to the
   end of its flush -- and the threshold 10 %, written down before the
   run: signals are taken if their work is at most 0.9 times the scopes'
   on both forms. Measured on `atomos-view` as it stood on 2026-12-30
   (without its list component or a property bound straight to its node)
   against an adaptation of the uikit prototype's signals core (bindings,
   a selector, a keyed list and a shown branch), with the same nodes
   written by both for every input, signals cost 0.17 of the scopes' work
   on the keypad and history, where the margin lies in allocations (0.97
   without them), and 0.11 on the settings page; processor time, the
   second measure and deciding nothing, pointed the same way. **Views are
   therefore driven by fine-grained signals** whose bindings write the
   view runtime's own changes into the same retained tree, and they are
   the one surface an author writes: the block that builds signals into
   `atomos-view` removes the scope surface for authors. Frameworks §7's
   rules for that tree, for lists, time and tests stand, and so do its
   rules 1 and 3 (state is plain Rust the runtime owns; a handler gets
   `&mut` of the state it was declared on); its rules for scopes are
   restated for signals by that block. The measured B held its state in
   signals and its handlers closed over handles, so it did not carry
   rule 3: the block that builds signals counts its B under rules 1 and
   3 on both forms' scripts before the first port, and if the threshold
   then falls the other way, the coordinator hears it before any port
   starts. The Calculator is built in that form, and its proof still
   judges the whole library: a contradiction of this verdict beyond the
   threshold in the Calculator's counts goes to the coordinator before
   the second port lands.
   **Amended 2027-01-01** (the block uicomponentmodel1, roadmap M22.829,
   on the coordinator's ruling (a) on archreview-r136-1 of 2026-12-30;
   one record with the amendment above, never a second beside it): a
   value a component keeps -- whether a row is expanded, a page's scroll
   -- is a refinement within this point: a signal the runtime owns,
   scoped to its component's scope, read only through the runtime and
   freed with the scope. With no binding given the component keeps it;
   given one, the app holds it. The one binding is made from a signal,
   never from a closure, and a collection is an order and its items, each
   read on its own. These, and the tracking that wakes exactly the
   readers of what was written, are in `atomos-view`; the removal of the
   scope surface for authors stays with the block that builds memos and
   the bindings that write the retained tree on them (roadmap M22.500).
7. **Drawing.** One renderer of atomos's own on GLES 3 through
   `atomos-graphics`: instanced quads with distance functions in their edge
   bands, and masks from one atlas per application, rasterised by a port of
   FreeType's coverage rasteriser (`ftgrays.c`), so that glyphs stay as GTK
   draws them; that the atlas's rasterising on the processor is no software
   drawing is F2's reading, open (point 12). It draws into the application's own DMA-BUFs and repaints
   only the damage. The scene is a closed type the renderer alone reads,
   and the renderer knows no widget. The rasteriser that documents use
   stays `atomos-paint`'s (0254); a single rasteriser for both is measured
   by the renderer's brief.
8. **The compositor does what only it can.** It runs the caret's blink,
   the overlay scroll bars' and popovers' fades on atomos-motion's curves
   while the application sleeps; a scrolled view is a layer of its own
   where a prototype at fractional scale shows that clipping and stacking
   hold; a surface may be left out of screenshots and casts, granted only
   to a password field or a program whose description declares a security
   role. **Ruled 2026-12-31** (the coordinator, on the design's review,
   section 12 A10, and the review of block uiprotectedsurface): a PIN's
   field grants the mark as a password's does; the reason is asked when
   the mark is, and the mark stays while its surface stays in the tree of
   subsurfaces it was granted in -- a marked surface that leaves that tree
   loses its mark, and the surfaces under it theirs; each grant is said
   in the journal at notice, once of a client's connection, each refusal
   at warning (`atomos_protected_surface_v1`, roadmap M22.491); and the
   person is to be told by the screenshot's own result that a protected
   window was left out. The compositor interprets nothing rich from an application: no
   path, glyph, program or scene (0113's line). Resolving keys in the
   compositor is F6 (b), open.
9. **Text.** Shaping by harfrust; fonts and outlines by skrifa and
   read-fonts; segmentation by ICU4X on tables generated from the tree's
   one Unicode version (0205) -- **amended 2026-12-27** by
   [0397](0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md):
   on ICU4X's own compiled data, of that version, every property of which
   it reads is held to the tree's database over every code point; a paragraph layout taken from parley and
   made atomos's own, held to Pango's positions; slight hinting, as GTK
   hints (0254 §5's unhinted drawing stays the embedded fonts of PDF); a
   font index the image builder writes, in place of fontconfig for our
   programs. Translations are looked up in Rust, so no program of ours
   binds the C library's text domains: exception TD retires with the last
   GTK program. The message format is decision 0459's (**amended
   2026-12-31**; before, it was F4, open).
10. **Tests.** One deterministic test world in the process: a virtual clock,
    `settle`, input as a person gives it, strict queries by role and name,
    goldens of the semantic tree, and pictures drawn by the shipped renderer
    -- on the build machines through Mesa's llvmpipe, which is F2's reading,
    open (point 12) -- compared exactly.
    Budgets are counts. Weston leaves the test harness. Every QEMU test of a
    desktop draws on the virtual graphics card (virgl). The look is proven
    against references captured from GTK before the first port (M22.463).
11. **System.** Three doors only: Wayland; D-Bus through atomos's broker,
    on `atomos-dbus` with a non-blocking dispatch; Varlink to system
    services. The library serves `org.freedesktop.Application` itself.
    Settings live in the settings store (D-20261225-0931). A session store
    keeps a person's work within two seconds of input. There are no
    in-process fallbacks: the file chooser, links and printing go through
    the portal. No module of ours is loaded at run time (Mesa loads its
    own). Every reader of fonts, the font index, catalogues and icons has a
    fuzz target and a bound on every length it reads; foreign data of
    unbounded structure is parsed in confined helpers. GStreamer runs in a
    confined media helper (`atomos-media-host`), so that no atomos
    application links GLib; that helper is the one program of ours that
    does.

    **`unsafe`:** none in the library. Four new places, all inside
    existing exceptions (design §3): about 17 Mesa entry points in GR (F1,
    answered); read-only `mmap` in SC, of sealed memory files and files on a
    read-only file system alone; `landlock_add_rule` in SC; `memfd_secret`,
    as 04-secretmemory plans it. TD retires, and CONTRIBUTING §3 then lists
    five exceptions.

    **Icons, read at build time:** `atomos-icon-pack` holds the Adwaita
    icon theme's symbolic icons, of the release the images ship (48.1), and
    the symbolic icons of atomos's own applications, compiled into the
    library: each as its outlines in the roles GTK recolours, looked up by
    name, size and scale with GTK's fallbacks. The format holds full-colour
    icons as their pictures too; the theme's are drawn into the pack by
    their own block (02-uiiconpack2), and an application's full-colour app
    icon stays in its application's crate. `cargo xtask generate icons`
    writes the pack from the theme's files, held to their SHA-256, and the
    pack is checked in. A symbolic icon's SVG is read there alone, at build
    time, by atomos's one XML reader (`atomos-xml`, on quick-xml) and
    kurbo's path data and shapes, as GTK's style sheet over a symbolic icon
    draws it: what the icons hold is read, anything else refused by its
    place, and a group GNOME's older exports keep wholly off the canvas
    left out and named in the pack's `data/left-out.tsv`. No SVG library
    is taken: usvg, with its own XML, style-sheet and value readers, would
    be a second XML reader beside the one (`ci/owners.tsv`). Nothing parses
    SVG, XML or CSS at run time, and no GResource holds an icon. The
    alternatives weighed: resvg whole, a second rasteriser beside
    `atomos-paint`'s (0254); librsvg at build time, C over GLib; usvg, a
    second XML reader. The crate is `GPL-3.0-or-later AND LGPL-3.0-only`,
    the expression naming what the pack holds: the ports' icons under the
    GPL, and Adwaita's under the LGPL, version 3, as point 5 makes a crate
    that carries GNOME's work.

    **The order of work:** the references and Pango's positions taken from
    GTK first; then the foundation, the components, and the Calculator as
    the measured proof; then the ports, each landing as one train with its
    GTK code deleted; then GTK, libadwaita, GtkSourceView, VTE and the
    GStreamer GTK sinks removed from the images.

### What waits for the owner

12. Each of these is open, the owner's; the plan builds on the design's
    recommendation, so that another answer is a small change:
    - **F2, its reading:** open, the owner's (F2). That three things the
      processor computes are no software drawing: glyphs and symbols
      rasterised once into the atlas on the graphics card, as GTK does;
      PDF pages in the confined helper (0254); and the build machines' test
      pictures through Mesa's llvmpipe, the shipped renderer. D-20261226-1715-2
      ("no processor rendering in anything atomos ships") is read so.
    - **F3 (a)** the face: open, the owner's (F3). Measured: today's
      desktop shows Cantarell 11; recommended: Cantarell.
    - **F3 (b)** the caret: open, the owner's (F3). Recommended: it fades,
      as today.
    - **F3 (c)** the look's sign-off: open, the owner's (F3).
    - **F4** the translations' format: answered 2026-12-31 by
      [0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md):
      the owner handed it to the coordinator (D-20261231-1832), who decided
      it on the study messagestudy -- PO and gettext's syntax kept, looked
      up in Rust with typed messages, each catalogue's plural forms CLDR's
      categories, counts said, sentences never composed, every desktop
      message named; it amends 0105.
    - **F5 (b)** the first desktop on atomos's own base: open, the owner's
      (F5). Whether GTK is built once more on atomos's own base for the
      weeks before the ports land; recommended: it is not, and that desktop
      waits for the ports.
    - **F6 (b)** keys resolved once in the compositor: open, the owner's
      (F6). It would amend 0222.
    - **F6 (c)** applications that survive a crash of the compositor: open,
      the owner's (F6). It would amend 0269 and R22.39.
    - **F6 (d)** a person's own fonts read in a confined helper: open, the
      owner's (F6).
    - **F6 (e)** documents handed to applications as open files: open, the
      owner's (F6). It would amend 0329.
    - **F8 (a)** the Console's window on the library, D-20261224-1340's first
      half overtaken: open, the owner's (F8).
    - **F8 (b)** other people's native applications live in a clone of
      atomos (0311): open, the owner's (F8).
    - **F8 (c)** "no GLib" means that no application of ours needs GLib,
      while it stays in the confined media helper and in the images for
      foreign programs: open, the owner's (F8).
    - **F8 (d)** the licences of point 5: open, the owner's (F8).
    - **F9 (a)** real hardware after 2027-01-02 (the laptop's last day,
      D-20261229-0241), and **F9 (b)** the weeks without a lock screen
      until the lock view is on the library: open, the owner's (F9).

## The plan's rows

Every brief of the plan has its roadmap row, claimed for it by this
record's block (M22.470) and written in the roadmap's M22 table with its
phase, its size and what it waits for; the rows of uireferences,
uipangopositions and uigbmprobe (M22.463, M22.462, M22.464) were claimed by
their own blocks and are written by them. By phase:

| Phase | Rows |
|---|---|
| Now, before the foundation | this record M22.470, the rulebook M22.471, the faces' study M22.472; M22.462 to M22.464 |
| Foundation: drawing, text, icons, semantics, display | M22.473 to M22.487 |
| System and compositor | M22.488 to M22.497, M22.523 |
| Runtime | M22.498 to M22.504 |
| Look, text field, components and tools | M22.505 to M22.522, M22.524 |
| Application layer | M22.525 to M22.531 |
| The Calculator's proof | M22.532 to M22.535 |
| Ports | M22.536 to M22.604, but for the seven numbers between M22.544 and M22.558 that are block appaccounts' |
| Removal, and the rulebook's last words | M22.605 to M22.609 |
| Conditional on the owner's answer | M22.610 (F6 (d)), M22.611 (F6 (c)) |

The two conditional rows are built only on those answers.

## Alternatives

- **Stay on GTK and libadwaita:** refused by the owner on 2026-12-26.
- **Adopt a toolkit in Rust** (frameworks §2.1, drawing §2.2):
  - Slint: 727 `unsafe`, and GPL-3.0 or a royalty licence.
  - iced and libcosmic: the whole view re-run a message, as COSMIC's
    battery figures show.
  - GPUI: whole views rendered anew.
  - Xilem and Masonry: three redesigns since 2022, `memoize` unfinished.
  - egui: immediate mode, built anew every frame.
  - Dioxus: about 432 crates.
  - Makepad: 1,482 `unsafe`, no Wayland.

  Their lessons are taken (frameworks §2.2); their code is not.
- **wgpu, Vello's GPU renderer, Skia, Vulkan:** 300,237 lines and 2,166
  `unsafe` blocks (wgpu); no native GLES (Vello); about 370,000 lines of
  C++ (Skia); a second interface and exception (Vulkan).
- **Applications drawn on the processor:** excluded by the owner
  (D-20261226-1714, D-20261226-1715-2).
- **A shared glyph atlas through the compositor:** a side channel between
  applications, and the compositor parsing fonts applications name
  (design C2).
- **A zygote for start-up:** excluded by D-20261223-0720 and its cost in
  security. One executable or one program an application is measured at
  the third port.
- **Fluent or MessageFormat 2 for translations:** a lossy conversion of
  about a million lines, and no translators' tooling; put to the owner as
  F4. **Amended 2026-12-31** by
  [0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md),
  which keeps the refusal with its own reasons: for the owner's 25
  languages the plural forms map onto CLDR's categories without loss (the
  study messagestudy's lab); the costs are Fluent's run-time plurals in
  lt, lv and ro, the English key and the workflow state (fuzzy, the
  previous identifier) lost, markup and date patterns left out, and a
  conversion at every import of GNOME's catalogues; and neither has a
  translators' tool that edits its plurals as forms.

## Consequences

- **Goals** (design §4; hypotheses until the graphics path is measured on
  the test laptop by uigbmprobe): main-thread time a scroll frame ≤ 2 ms
  at p95 at any length of a list; no wakeup of the application while the
  caret blinks; first frame and PSS below GTK's on the laptop, their numbers
  set by uigbmprobe; the Calculator's window tests in ≤ 3 s. A missed goal
  is reported with its cause, never raised without one.
- **GLib leaves our applications, not yet the images:** it stays in the
  confined media helper with GStreamer, and in the images with WirePlumber,
  NetworkManager until M21.27, BlueZ, Chromium and libwacom (F8 (c)).
- **The records this one changes** (design §9): 0104 is superseded in its
  toolkit, and wholly once the last GTK program is gone; 0109's GResource
  and 0120's TD end with the ports; 0041 and 0150 keep GDBus only inside
  foreign GLib programs; 0112's GTK clause ends; 0113 serves every program
  that draws; 0244 and 0297 keep their dialog's look and are drawn by the
  library on the graphics card; 0254's canvas moves to `atomos-components`;
  0257's motion stands whole and its "Made by" column becomes the
  library's transitions. 0222 (on F6 (b)), 0269 (on F6 (c)) and 0329 (on
  F6 (e)) are amended only on the owner's answer; 0105 was amended on F4 by
  0459 (2026-12-31), on the coordinator's decision the owner handed over
  (D-20261231-1832).
- **The owner's earlier decisions** (design §9): D-20261224-0120-3's
  clause that a GTK application is the builders' choice ends, so the
  credentials application is born on the library; D-20261224-1413-6 (GTK's
  rare crash waits for GTK's mend) stands until each crate's port and then
  ends by itself; D-20261224-1427's list of build-end programs shrinks as
  uiremoveimages removes each program that loses its reason;
  D-20261223-0229-4 (no GTK 2 or 3) stands and grows to no GTK in our
  programs; D-20261224-1340's first half is F8 (a).
- **The rulebook and CONTRIBUTING are rewritten for the library** by
  uirulebook1 (R4, R4.7, R5, R6, R12, R15.2, R15.4, R11.5, R20.4, R20.6's
  "Made by" column, R22.17 to R22.19, R23.13; R1.5, R11.3 and R11.6 go) and,
  at the end, uirulebook2, whose record then supersedes 0104, 0109 and
  0120's binding.
- **Roadmap rows:** M22.27's backport to GTK 4.18 and libadwaita 1.7 ends:
  the Image Viewer is ported onto the library. M24.22's GTK 4.24,
  libadwaita 1.10 and GtkSourceView, and M24.25's VTE for GTK 4, are no
  longer built for atomos's programs; whether GTK is built once more for the
  first desktop on atomos's own base is F5 (b), open. GLib stays in M24.22
  for the foreign programs that link it. M12.36's GTK catalogues move into
  atomos's own text domains with the ports.
- **Until the ports land:** 10 held and 63 limited briefs (the coordinator, 12:25)
  come free in the order of design §8. GTK's own defects are not worked
  around meanwhile.
- **Reversing it** would mean GTK's stack again in every program, its
  measured costs back, and the library's crates removed; nothing of the
  ports could be kept.

## Amended 2026-12-27: no NVIDIA graphics in 1.0

[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (the owner, D-20261227-1051): F1's graphics exception serves
every program that draws on Intel's and AMD's cards and any other but NVIDIA's; no
NVIDIA card is driven in atomos 1.0. The library and its renderer stay
vendor-neutral: nothing in them names a vendor.

## Amended 2026-12-31: the tree leaves an app only over a handed socket

[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(the owner's D-20261231-1818, "the toolkit and the desktop are designed for
it from now on"; the coordinator's ruling Q1 of 2026-12-31 19:2x) amends
point 2's last words, "which never leaves the process", the design's C6
("the tree never leaves the process") and its R59 ("no accessibility bus
for secret dialogs", held by construction because no tree leaves the
process): the element tree leaves an app only to atomos-mcp, over a socket
the compositor hands in, only while the module is on, never from a
protected view (prompt, lock screen, greeter, password and secret dialogs);
no accessibility bus. On two conditions: the person sees by a sign while
the interface reads or acts, and one compositor key stops it at once. And
the lab's findings win: identity is the keyed node id with its generation,
the change list of the runtime's own flush is kept only while a reader is
attached and bounded, answers are bounded. R59 now holds by the protected
views' refusal at construction: no socket is handed for them, and a
protected page shuts its window's socket while it shows (0457 point 4).
The tree is still no accessibility feature: nothing of D-20261226-1638
changes, no screen reader, AT-SPI bridge or accessibility bus is built, and
the development inspector reads the same interface on a development socket
in a development image alone (0457 point 4).
