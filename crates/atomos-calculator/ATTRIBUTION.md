# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-calculator | git+https://gitlab.gnome.org/GNOME/gnome-calculator | 51.1 | 51.1 | GPL-3.0-or-later |

This crate, the Calculator of the atomos Desktop, is a port of
**GNOME Calculator** (<https://apps.gnome.org/Calculator/>, repository
<https://gitlab.gnome.org/GNOME/gnome-calculator>) to Rust. GNOME is named
here as the origin only; the product is "Calculator" of the atomos Desktop.

It ports the application in upstream's `src/*.vala` -- the window, the
button panels, the dialogs, the preferences, the popovers, the history,
the converter, the display and the command line -- and the front of its
search provider (`search-provider/search-provider.vala`) to Rust in
`src/`, file by file as `## Files` lists them. Beside the code it takes:

- **Interface definitions**: `src/ui/*.blp`, converted once to GtkBuilder
  XML in `data/ui/`; the history's, `history-view.blp` and
  `history-entry.blp`, were written anew for the history pane that
  replaced the tape.
- **Assets**: the stylesheet `src/ui/style.css` as `data/style.css`; the
  app icons `org.gnome.Calculator.svg` and `org.gnome.Calculator-symbolic.svg`
  under `data/icons/`.
- **Data**: the settings schema, the desktop entry and the AppStream
  metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

The engine, upstream's `lib/`, is ported in the sibling crate
`atomos-calculator-model`, which carries its own `ATTRIBUTION.md`.

## Licence

GNOME Calculator is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
Upstream gives the reason in its about dialog: it links MPFR and MPC, which
are LGPL-3.0-or-later, so it cannot be conveyed under GPL-2.0. This crate is
GPL-3.0-or-later accordingly, as every port of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developers (the about dialog, `src/gnome-calculator.vala`): Robert Roth,
  Robert Ancell, Klaus Niederkrüger, Robin Sonefors, Rich Burridge.
- Documenters (the same dialog): Sun Microsystems.
- Copyright holders named in the headers of `src/*.vala`: Sun Microsystems,
  Inc. (1987-2008), Robert Ancell (2008-2012), Rich Burridge (2009), Garima
  Joshi (2013), ELITA ASTRID ANGELINA LOBO (2014), Robert Roth (2021).
- The AppStream metainfo: Michael Catanzaro and contributors (2013, 2016).
- The application icon: the GNOME Design Team, as the metadata of upstream's
  icon source drawing (`data/org.gnome.Calculator.Source.svg`) names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog states the whole as "© 1986–2026 The Calculator authors".

### Files under other licences

- `data/de.ts13.atomos.Calculator.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Icons

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under the project's GPL-3.0-or-later. The Inkscape source
they were exported from, which this crate does not take, carries the
Adwaita Icon Template's metadata naming CC-BY-SA-4.0.

## What atomos changed

- One process keeps the person's windows, each of tabs, every tab a
  workspace of its own -- its view, its keys, its names and its history --
  kept between runs in one file (roadmap M12.53, M12.54); upstream started
  a process per launch, each with one window, and kept one window's mode,
  history and names in its settings and files.
- The history is a pane beside the keys, the kit's utility pane, with a
  search, a menu on each row and a cap on what it keeps; upstream's was a
  tape above the display.
- A setting is written the moment it changes, not as the program quits.
- Every solve and financial calculation runs off the main thread, bounded
  by the engine's budget and cancelled by clearing.
- The shell's search is answered by a confined helper kept running while
  questions come (decisions 0139 and 0262), not by a process of
  `--solve` per query.
- The stylesheet's high-contrast rules, written there as media queries,
  are not taken: atomos offers no high-contrast style (the owner,
  2026-12-26, D-20261226-1638).
- The currencies' settings keys and the conversion panel's and the
  preferences' currency parts are gone with the currencies; the metainfo
  carries no screenshots and no release history, and there is no Devel
  icon.

## Not taken

- `gnome-calculator:lib/currency.vala` -- the currencies and their rates:
  a rate is fetched from the network, and the engine converts no
  currencies
- `gnome-calculator:lib/currency-provider.vala` -- the rate providers'
  interface: as the currencies
- `gnome-calculator:lib/providers/` -- the rate providers, which download
  the rates: as the currencies
- `gnome-calculator:gcalc/` -- the GCalc library, and `gci` with it: the
  engine is `atomos-calculator-model`; GCalc's tests only lend expressions
  to its tests
- `gnome-calculator:src/gcalccmd.vala` -- the interactive prompt:
  `--solve` is the command line's way to an answer
- `gnome-calculator:help/` -- the Mallard help pages: F1 and Help open
  the Calculator's page of atomos's manual installed on the machine
  (R23.11)

## Files

- `gnome-calculator:src/buttons-advanced.vala` -> `src/advanced_panel/imp.rs` -- the panel's template children as a gtk-rs subclass: the Vala class split as gtk-rs splits every type
- `gnome-calculator:src/buttons-advanced.vala` -> `src/advanced_panel/mod.rs` -- the advanced keys and their actions, the basic keys the shared keypad's: the grid upstream wrote three times is one widget here
- `gnome-calculator:src/gnome-calculator.vala` -> `src/application.rs` -- the application, its options and actions: one process keeps every window and the session, and the kit gives the actions every app has
- `gnome-calculator:src/math-buttons.vala` -> `src/button_actions.rs` -- the keys' shared actions, the group `cal`: a panel's own actions in a group of its own, which GTK looks in first
- `gnome-calculator:src/gnome-calculator.vala` -> `src/command_line.rs` -- `--solve`, solved as the window solves it: the same editor and precision, a translated failure and exit code 1
- `gnome-calculator:src/math-display.vala` -> `src/completion_proposal/imp.rs` -- the proposal's properties as a gtk-rs subclass: a GObject because GtkSourceView lists it
- `gnome-calculator:src/math-display.vala` -> `src/completion_proposal/mod.rs` -- `CompletionProposal`, a word and what it is: a GObject because GtkSourceView lists it
- `gnome-calculator:src/math-display.vala` -> `src/completion_provider/imp.rs` -- the provider's subclass: one type of three kinds where upstream had a class each
- `gnome-calculator:src/math-display.vala` -> `src/completion_provider/mod.rs` -- the built-in, function and variable providers: one type of three kinds; the currencies' provider not ported, as the currencies
- `gnome-calculator:src/buttons-conversion.vala` -> `src/conversion_panel/imp.rs` -- the panel's template children as a gtk-rs subclass: without the exchange rates' details, as without the currencies
- `gnome-calculator:src/buttons-conversion.vala` -> `src/conversion_panel/mod.rs` -- `ConversionButtonPanel`, keys that edit the converter: the exchange rates' details not ported, with the currencies
- `gnome-calculator:src/math-converter.vala` -> `src/converter/imp.rs` -- the converter's template children and state as a gtk-rs subclass: no currencies, which needed rates from the network
- `gnome-calculator:src/math-converter.vala` -> `src/converter/mod.rs` -- `MathConverter`, a category and a value in two units: no currencies, and the entry edited told by its focus controller, as `has-focus` is set only in an active window
- `gnome-calculator:src/math-display.vala` -> `src/display/imp.rs` -- the display's template children as a gtk-rs subclass: the view's typing routed through the engine's editor
- `gnome-calculator:src/math-display.vala` -> `src/display/mod.rs` -- `MathDisplay`, the equation's view, its keys and the status line: typing taken as edits of the engine's editor, the one truth
- own -> `src/engine.rs` -- the program's one door to the engine's session and editor, and the person's names they solve with
- `gnome-calculator:src/buttons-programming.vala` -> `src/equation/bits.rs` -- `update_bit_panel`'s bits and bases: computed in the equation the view binds to, not in the panel
- `gnome-calculator:lib/math-equation.vala` -> `src/equation/imp.rs` -- the equation's properties and buffer: the buffer half of `MathEquation`, whose logic the engine took over
- `gnome-calculator:lib/math-equation.vala` -> `src/equation/mod.rs` -- the buffer half of `MathEquation`: the engine's editor the one truth, a solve bounded by the engine's budget and cancelled by clearing (the porting record, 13 #2 and #3)
- `gnome-calculator:src/buttons-financial.vala` -> `src/financial_panel/imp.rs` -- the panel's template children and dialogs as a gtk-rs subclass: no currency conversion key, as the converter has no currencies
- `gnome-calculator:src/buttons-financial.vala` -> `src/financial_panel/mod.rs` -- `FinancialButtonPanel`, its keys and the ten calculations' dialogs: no currency conversion key, as the converter has no currencies
- `gnome-calculator:src/math-function-popover.vala` -> `src/function_popover/imp.rs` -- the popover's template children as a gtk-rs subclass: its list a model of the workspace's names
- `gnome-calculator:src/math-function-popover.vala` -> `src/function_popover/mod.rs` -- `MathFunctionPopover`, the functions by kind and the person's own: filled anew as it opens, from the tab's workspace
- `gnome-calculator:src/ui/style.css` -> `src/gap/imp.rs` -- a widget of a natural height and no minimum: upstream's padding was space a short window could never take
- `gnome-calculator:src/ui/style.css` -> `src/gap/mod.rs` -- the converter's two gaps of `mathconverter textview:not(:first-child)` as widgets that give way: a short window takes them before it scrolls the keys
- `gnome-calculator:src/math-history.vala` -> `src/history/imp.rs` -- the history's list and the search's filter as a gtk-rs subclass: the engine's history decides, the list follows
- `gnome-calculator:src/math-history.vala` -> `src/history/mod.rs` -- `HistoryView`'s model, a window's calculations: every change through the engine's history, which caps it, and a search (R23.4)
- `gnome-calculator:src/math-history.vala` -> `src/history_entry/imp.rs` -- the row's labels, menu and gestures: a menu that copies, which upstream's rows had none of
- `gnome-calculator:src/math-history.vala` -> `src/history_entry/mod.rs` -- `HistoryEntry`, a row of the answer and its equation: used as a whole, with a menu, the equation reached by Alt+Left
- `gnome-calculator:src/math-history.vala` -> `src/history_item/imp.rs` -- the item's properties as a gtk-rs subclass: a list model's item, where upstream's rows were the only list
- `gnome-calculator:src/math-history.vala` -> `src/history_item/mod.rs` -- `HistoryEntry`'s fields as a list model's item: the pane's rows bound to it
- `gnome-calculator:src/math-history.vala` -> `src/history_view/imp.rs` -- the pane's search bar, pages and list as a gtk-rs subclass: the tape grown into a pane with a search
- `gnome-calculator:src/math-history.vala` -> `src/history_view/mod.rs` -- `HistoryView`, the calculations newest first: the tape above the display become the kit's utility pane beside the keys (R23.7), with a search (R23.4)
- `gnome-calculator:src/ui/buttons-basic.blp` -> `src/keypad/imp.rs` -- the grid `basic`'s keys as a gtk-rs subclass: one widget for the three panels that show it
- `gnome-calculator:src/ui/buttons-advanced.blp` -> `src/keypad/imp.rs` -- the grid `basic` as the advanced panel wrote it out again: one widget for the three panels that show it
- `gnome-calculator:src/ui/buttons-financial.blp` -> `src/keypad/imp.rs` -- the grid `basic` as the financial panel wrote it out again: one widget for the three panels that show it
- `gnome-calculator:src/ui/buttons-basic.blp` -> `src/keypad/mod.rs` -- the grid `basic`, its radix key and popovers: written once, in `data/ui/keypad.ui`, where upstream wrote it three times
- `gnome-calculator:src/ui/buttons-advanced.blp` -> `src/keypad/mod.rs` -- the grid `basic` as the advanced panel wrote it out again: written once here
- `gnome-calculator:src/ui/buttons-financial.blp` -> `src/keypad/mod.rs` -- the grid `basic` as the financial panel wrote it out again: written once here
- `gnome-calculator:src/gnome-calculator.vala` -> `src/keys.rs` -- the application's accelerators: one table the kit sets them and builds the dialog from (R7.3); `Ctrl+T` opens a tab (R23.9)
- `gnome-calculator:src/ui/math-shortcuts.blp` -> `src/keys.rs` -- the shortcuts dialog's sections and titles: the same table, so that neither names a key the other does not (R7.3)
- own -> `src/lib.rs` -- the library the program and the UI tests build the same widgets from
- own -> `src/main.rs` -- the program, which runs the application
- `gnome-calculator:src/ui/math-shortcuts.blp` -> `src/messages.rs` -- the messages as upstream wrote them, and the port's own: each the desktop's one message type (CONTRIBUTING §5d rule 28)
- own -> `src/name_item/imp.rs` -- a popover's list item's properties
- own -> `src/name_item/mod.rs` -- a variable or a function as the popovers' list models hold it
- `gnome-calculator:lib/math-variables.vala` -> `src/names.rs` -- `MathVariables`, a store of the person's variables: each tab's workspace has its own, kept with its worksheet (the owner's decision Q5)
- `gnome-calculator:lib/function-manager.vala` -> `src/names.rs` -- `FunctionManager`, a store of the person's functions: each tab's own, the scope's logic the engine's (`Scope`)
- `gnome-calculator:src/buttons-basic.vala` -> `src/panel.rs` -- what the panels share, keys laid out left to right among it: functions of one module, where upstream wrote them in each panel
- `gnome-calculator:src/buttons-advanced.vala` -> `src/panel.rs` -- what this panel shares with the others: functions of one module, where upstream wrote them in each panel
- `gnome-calculator:src/buttons-financial.vala` -> `src/panel.rs` -- what this panel shares with the others: functions of one module, where upstream wrote them in each panel
- `gnome-calculator:src/buttons-programming.vala` -> `src/panel.rs` -- what this panel shares with the others: functions of one module, where upstream wrote them in each panel
- `gnome-calculator:src/buttons-conversion.vala` -> `src/panel.rs` -- what this panel shares with the others: functions of one module, where upstream wrote them in each panel
- `gnome-calculator:src/math-popover.vala` -> `src/popover.rs` -- `MathPopover`'s name entry, its check and the rows: functions, each popover keeping its own type, the list filled anew as it opens
- `gnome-calculator:src/math-preferences.vala` -> `src/preferences/imp.rs` -- the dialog's template children as a gtk-rs subclass: no currency rows, as no currencies
- `gnome-calculator:src/math-preferences.vala` -> `src/preferences/mod.rs` -- `MathPreferencesDialog`: the result format moved here from the primary menu (R23.2), the angle unit and word size a workspace's, no currency rows
- `gnome-calculator:src/buttons-programming.vala` -> `src/programming_panel/imp.rs` -- the panel's template children and bit keys as a gtk-rs subclass: the bits computed in the equation
- `gnome-calculator:src/buttons-programming.vala` -> `src/programming_panel/mod.rs` -- `ProgrammingButtonPanel`, its keys, base, word size and bits: the base and word size a workspace's (roadmap M12.54)
- own -> `src/resources.rs` -- the views' own icons as one compiled GResource (decision 0109)
- `gnome-calculator:search-provider/search-provider.vala` -> `src/search_provider.rs` -- the provider's front on `org.gnome.Shell.SearchProvider2`: every question asked of a confined helper kept warm, never a `--solve` process per query (decisions 0139 and 0262)
- own -> `src/session.rs` -- the windows, their tabs and workspaces kept in one file between runs (roadmap M12.54)
- `gnome-calculator:data/org.gnome.calculator.gschema.xml` -> `src/settings.rs` -- the schema's keys and enumeration, in `de.ts13.atomos.Calculator`: each written as it changes, not at quit; the mode, units and history a workspace's (roadmap M12.53, M12.54)
- `gnome-calculator:src/math-window.vala` -> `src/sheet/imp.rs` -- a tab's template children as a gtk-rs subclass: the window's content moved into each tab (roadmap M12.54)
- `gnome-calculator:src/math-buttons.vala` -> `src/sheet/imp.rs` -- the panels' stack as a tab's: each tab a workspace of its own view (roadmap M12.53)
- `gnome-calculator:src/math-window.vala` -> `src/sheet/mod.rs` -- the window half of `MathWindow`, made a tab: each tab one workspace (roadmap M12.54)
- `gnome-calculator:src/math-buttons.vala` -> `src/sheet/mod.rs` -- `MathButtons`, the panel of the view shown: the view, the angle, base and word size the workspace's (roadmap M12.53)
- own -> `src/task.rs` -- what a task on another thread came to, a panic as an error the program says (R12.2)
- own -> `src/unit_item/imp.rs` -- a converter list item's properties
- own -> `src/unit_item/mod.rs` -- a unit as the converter's lists hold it
- `gnome-calculator:src/math-variable-popover.vala` -> `src/variable_popover/imp.rs` -- the popover's template children as a gtk-rs subclass: its list a model of the workspace's names
- `gnome-calculator:src/math-variable-popover.vala` -> `src/variable_popover/mod.rs` -- `MathVariablePopover`, the variables, constants and a store: filled anew as it opens, from the tab's workspace
- `gnome-calculator:src/math-window.vala` -> `src/window/actions.rs` -- the window's actions, undo, redo, copy, paste and clear among them: they follow the selected tab, and the tabs' own join them (R23.3)
- `gnome-calculator:src/math-window.vala` -> `src/window/imp.rs` -- `MathWindow`'s template children and actions as a gtk-rs subclass: tabs and the history pane beside them
- `gnome-calculator:src/math-window.vala` -> `src/window/mod.rs` -- `MathWindow`: tabs, each a workspace, and the view picker (roadmap M12.53, M12.54); the history the kit's utility pane (R23.7); Ctrl+W closes a tab
