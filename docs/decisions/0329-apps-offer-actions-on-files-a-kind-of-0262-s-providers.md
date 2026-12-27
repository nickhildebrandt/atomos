# 0329 -- Apps offer actions on files, a kind of 0262's providers

**Date:** 2026-12-23 · **Status:** accepted (the owner, voice, 2026-12-22
~23:47 and ~23:48: apps can offer actions on files in Files, as they do in
the shell, secured and dynamic -- "good as proposed; worked out in full,
weighed, as secure and sensible as possible, the coordinator decides the
rest alone"; amended 2026-12-24 by the coordinator's rulings on the
review: the Text Editor offers the actions, a project leaves an app out
rather than one action, entries only beneath the image's `/usr`) ·
**Paragraphs:** §3, §5, §13a · rulebook R14.3, R18.2,
R18.9, R23.17 · roadmap M22.312, M22.23, M22.154 · **Builds on:**
[0262](0262-apps-contribute-to-the-shell-as-declared-providers.md) (one
provider model, declared by `Implements=`),
[0238](0238-apps-are-launched-by-d-bus-activation.md) and
[0239](0239-every-app-is-activatable-by-its-own-unit.md) (an app reached
by D-Bus activation, in its own unit),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (a
confined app's files through the document store),
[0311](0311-no-plugins-and-no-webassembly.md) (no plugins)

## Context

The owner asked that programs attach themselves to the file manager as
they do to the shell -- "Open in Console", "Convert..." and others --
secured and dynamic, as GNOME has it to a degree, made to fit atomos.
Files had no way for it: its porting specification dropped upstream's
extensions, as an app runs no plug-in (rulebook §3), and planned "Open in
Console" (M22.23) as Files's own.

How others do it:

- **GNOME Files** loads `libnautilus-extension` modules -- shared
  libraries, Python scripts through `nautilus-python`, and the scripts in
  `~/.local/share/nautilus/scripts` -- into its own process and asks each
  `NautilusMenuProvider` for items on every menu it shows. An extension
  runs with Files's rights, can hold the menu up, and is code from
  anywhere: what 0311 refuses for atomos.
- **The Desktop Entry Specification** has `MimeType=` (the types an app
  opens), `Actions=` (actions with no files: an app's quick actions,
  0262's) and, since 1.5, `Implements=` with a group of keys named after
  the interface for what an interface needs to declare. It has no action
  on files.
- **KDE's service menus** are desktop files of their own in
  `kio/servicemenus/`: `MimeType=`, `Actions=` with an `Exec=` per action,
  `X-KDE-MinNumberOfUrls` and `X-KDE-MaxNumberOfUrls`,
  `X-KDE-Protocols`, `X-KDE-Priority=TopLevel` and `X-KDE-Submenu`. Since
  Plasma 5.24 one outside a system directory runs only when executable.
  Declarative, and the menu is known without starting anything; but each
  action is an `Exec=` command line, run by Dolphin with the files'
  paths.
- **Android's share targets** (`ACTION_SEND`, `ACTION_SEND_MULTIPLE`, the
  `<intent-filter>`'s `mimeType`, Sharing Shortcuts) are declared in the
  app's manifest and handed `content://` URIs with a grant for exactly
  those items, read-only unless the sender grants writing
  (`FLAG_GRANT_READ_URI_PERMISSION`, `FLAG_GRANT_WRITE_URI_PERMISSION`);
  the system starts the app as itself.

The best of each: KDE's and Android's declaration, so that the menu is
known without starting anything and nothing an app does can hold it up;
Android's hand-over, the app started as itself and handed a grant for
exactly the items chosen; the Desktop Entry Specification's one file for
it, which every reader of entries already reads, and its rule for an
interface's keys; and 0262's model, so that there is no second mechanism.
Not taken: GNOME's code in the file manager's process, KDE's command
lines, and KDE's and Android's ordering of a menu by priority or by the
person's use.

## Decision

> **Amended 2026-12-27** (roadmap M22.262, block desktopshell): the
> component this record calls "the shell" is the desktop shell, its word
> in every current text, and its name `de.ts13.atomos.DesktopShell`, so
> that "the atomos Shell" names the adopted fish alone (D-20261223-0426).

1. **A file action is a kind of 0262's providers**, declared by the
   desktop entry's `Implements=` with `de.ts13.atomos.FileAction1`, its
   keys in the entry's group of that name. The name is a convention, not
   a D-Bus interface served: what the person does is the app's own action,
   run by `org.freedesktop.Application.ActivateAction` (0262, point 5: a
   provider adds no method for what the person does). One file action an
   app: the group is one, as the specification gives an interface one.
   Its keys (`atomos-shell-model::file_action`):

   | Key | | What |
   |---|---|---|
   | `Name` | required, translated as every `Name` of an entry | what the menu says: at most 64 characters, no control or format character -- no line's end, direction override or invisible joiner |
   | `Icon` | optional | a themed icon's name, never a path |
   | `Action` | required | the app's action that takes the files, a list of their URIs (`as`) |
   | `MimeType` | required | the types it takes, as the entry's own `MimeType` writes them (RFC 6838's names); `image/*` every picture, `application/octet-stream` every file, `inode/directory` a folder; at most 32 |
   | `Count` | required | how many files at once: `1`, `2-5`, `1-`; at most 1024 |
   | `Changes` | optional, `false` | `true` where it writes the files it is handed |

   Files or folders follow from the types; no key says local or remote,
   as every file Files shows has a path (no gvfs, M22.23). A key the
   group does not have, a key twice, or a value that is not its key's
   refuses the action whole, and the journal says why. There is no key
   for a priority, a submenu or an extra command.
2. **Only what the image installed declares** (0262, point 2, hardened
   by the coordinator's ruling of 2026-12-24): an entry whose file lies
   beneath the image's read-only `/usr`
   (`atomos-shell-interface::declaration::INSTALLED`), named without a
   `..`, of an app whose entry says `DBusActivatable=true` (0239) --
   never one in the person's own data directory, nor in one a process of
   the person's adds to the session's `XDG_DATA_DIRS`. The shell's
   providers are held to the same, through the same reader; a test hands
   its own directory in place of `/usr`. The menu is read from
   those entries alone -- the installed apps listed by GIO as the shell
   lists its providers, each declaring entry's file read off the main
   thread -- again whenever GIO says the installed apps changed: no app is
   started to make a menu, and no app can hold one up.
3. **What a menu offers, by a fixed rule** (`file_action::offer`): the
   actions that take every file chosen and their number; the action made
   for the files' own type before one for a type above it
   (`text/plain` for a program's source), before one for a whole media
   type, before one for every file -- the loosest fit among the files
   counting -- then by name, then by app; the first three in the menu,
   the rest under "More Actions". An action named as one of the menu's
   own items is withheld, and so is every action of a name two actions
   share -- compared without access keys' marks, a closing ellipsis,
   spacing and case -- so that no app takes an item's name, nor another
   app's by coming first; the journal says so once. The order never follows the person's use: a menu
   that moves its items moves them under the person's hand, and GNOME's
   HIG keeps a menu's order fixed. Files shows the actions in the first
   section after its own first one: on a selection, for the files chosen;
   on the background, for the folder shown; never in the trash or the
   background of Recent, Starred or a search.
4. **The hand-over is the person's choice** in the menu, which is the
   consent: the app is asked on the session bus to run its action with
   the URIs of exactly the files chosen, the bus starting it in its own
   unit where it does not run (0239). Each file is checked against what
   the action declared: the person must be able to read it, and to write
   it too where the action `Changes` them; a file the person may not use
   so is refused before the app is asked, and the window says that the
   action could not run. The grant for exactly those files is the
   document store's, when there is one (below). Files's menu is the
   person's own unconfined program choosing (the coordinator, archreview-
   r22 R22-4); a confined app asking to open a file elsewhere (`OpenURI`
   with "ask") is the protected chooser's (trusteddialog §2, §4.9), not
   this.
5. **Every app that shows a file** offers the same actions for the file
   it shows, through the same catalogue and offer
   (`atomos-shell-interface::file_actions`), in its main menu after the
   document's own items: the Text Editor for the file a page shows (none
   for a draft), its type guessed from its name as Files types its items;
   the viewers and players when they are ported (the coordinator's
   ruling of 2026-12-24 on the brief's "every app that shows a file").
6. **The first provider is the Console**: "Open in Console" on one
   folder, chosen or shown (`Count=1`, as GNOME Files offered it), its
   `open-folders` action opening a tab in it, as its `Open` does. M22.23's "Open in Console" is this, not Files's own.
7. **Code**: the declaration's reader and the offer are
   `atomos-shell-model::file_action`, GTK-free, fuzzed
   (`read_file_action`); the catalogue, a menu's section, the hand-over
   and the check a provider's tests hold its entry to are
   `atomos-shell-interface::file_actions`, with the offer as a menu
   withholds and the hand-over with its activation token, which Files's
   context menus and the Text Editor's main menu share; what an installed
   entry declares is read once for the shell and the apps
   (`atomos-shell-interface::declaration`); the window's action an item
   runs is the kit's `menu::FILE_ACTION`, which the test kit's menu check
   holds apart (R23.2).

## Threat model

**What are we working on?** Two boundaries: the installed entries, read
by Files (and the viewers) to make a menu; and the session bus, over
which Files hands an app the files chosen.

**What can go wrong?** (STRIDE)

| Threat | Where | What is done |
|---|---|---|
| Spoofing: a process of the person's offers an action, to be handed files | an entry in `~/.local/share/applications`, or in a directory it adds to the session's `XDG_DATA_DIRS` (`systemctl --user set-environment`) | only an entry beneath the image's read-only `/usr`, named without `..`, declares (point 2); held by the shared declaration reader for the shell's providers too |
| Spoofing: a process owns the app's name first and is handed the files | the session bus | the hole 0262 point 2 names for every provider, closed by the broker's name policy (M22.37); accepted until then |
| Tampering: a declaration made to mislead -- a name of Files's own item or of another app's action, a hidden direction override or an invisible character, a name too long to read | the entry | bounded and refused whole: no control, format or default-ignorable character (point 1); an impostor of a menu item, and both actions of one name, withheld (point 3); fuzzed |
| Repudiation: an action refused or failed unseen | Files | each refusal and failure said to the journal, the failure in a toast |
| Information disclosure: an app given more than the files chosen | the hand-over | exactly the URIs chosen, no folder beside them; a confined app's view of them is the document store's (below) |
| Denial of service: an app that never answers, a declaration of a thousand types, a selection of a million files | Files | nothing is asked to make a menu; the call is asynchronous and holds no other; at most 32 types, 64 characters, 1024 files |
| Elevation: a declaration that runs a command | the entry | no `Exec` in the group -- an unknown key refuses it -- and no command line: the action is the app's own, run by D-Bus activation in its own unit |

**What are we going to do about it?** The table's third column, each held
by a requirement: R14.3 (the declaration), R18.9 (only the image's, the
hand-over), R23.17 (the offer).

**Did we do a good job?** The reader is fuzzed and property-tested; the
hostile entries -- a name too long, a hidden character, a wrong type, a
command key, an app not reached by activation, a person's own entry --
are window and integration tests; an app that never answers holds up no
other; a file the action may not change is never handed.

What stays open is the document store's: until apps are confined (M22.3)
and see the person's files only through it (M22.43, decision 0274), an app
can read the person's files whatever it is handed. Then the grant of
point 4 is the store's, for exactly these files, read-only unless the
action `Changes` them, and the URIs handed are the documents'; the one
function that hands the files over is where that goes
(`file_actions::run`).

A name can still imitate another by letters that look alike in another
script (a Cyrillic o, U+043E, for a Latin one): a name is a translated text, in any
script, and only the image's apps declare; Unicode's confusable detection
(UTS #39) is not done.

## Alternatives

- **GNOME's extension modules, or a plug-in process per app asked on each
  menu**: code of the app's in, or answering to, the file manager on
  every menu; refused by 0311 and by "no menu waits for an app".
- **A D-Bus method of a file-action interface** (`Run(as, a{sv})`): a
  second way of running what the app's action runs (0262, point 5).
- **An `Exec=` line per action** (KDE): Files would start a command line;
  atomos starts apps only by D-Bus activation (0238).
- **Several actions an app, by groups of their own names**
  (`[de.ts13.atomos.FileAction1 compress]`): outside the specification's
  rule, and `desktop-file-validate` refuses such a group. One action an
  app keeps menus few; an app with two verbs on files is a case for the
  owner when one is asked for.
- **Ordering by the person's use**: the brief asks for "the most used
  first by a fixed rule"; the rule from the closest type is how that is
  read -- the action made for the files' own type is the one most used on
  them -- since a rule from the person's use would move items under the
  person's hand, and GNOME's HIG keeps a menu's order fixed.
- **The handed files as descriptors**: exact by the kernel, but a third
  way beside the document portal and the file chooser, which R22.14 names
  as the only ways a confined app sees the person's files.

## Consequences

- 0262's table has a row more; its shell reads its entries through the
  same declaration reader as Files.
- The port of Files drops upstream's extensions still, and offers the
  apps' declared actions instead (`docs/desktop/ports/files.md`).
- No Archive Manager and no converter is a provider: archives and the
  converter are parts of Files, no programs of their own (the owner,
  2026-12-24 ~01:45, D-20261224-0145-4; M12.32 already made Extract,
  Extract Here and Compress Files's own operations).
- Files itself declares "Convert..." as a file action, so that the
  viewers list it beside the other apps' actions; that one entry comes
  with the converter's work (M22.219, decision 0296), on the mechanism
  this decision builds.

## Rulings

- **A project leaves an app's actions out by leaving the app out** (the
  coordinator's ruling of 2026-12-24 on the brief's "the project can
  leave one out"): no key of the project file excludes one action while
  keeping its app -- no project's need is known, and the configuration
  principles add no key without one.

## Left open

- **The viewers and players**: none is ported yet; each offers the actions
  when it is (point 5).
- **The document store** (M22.3, M22.43), above.
- **What the Console shows** once chosen: the QEMU claim chooses "Open in
  Console" in Files on the desktop image with the keys, sees the menu
  offer it, and holds that the bus started the Console in its own unit;
  that its tab's shell runs in the folder waits for the Console's host
  service in the image (M22.24), without which the tab says its shell
  failed to start.
