# Porting GNOME Files 52.alpha

The porting specification of `atomos-files` and `atomos-files-model`
([the playbook](../porting.md), step 0.2), first slice: browsing (roadmap M22.23). It holds the map of upstream's files to
Rust modules, the locations and file formats the port reads and writes,
the window, its actions and keys, the settings, the command line, the tests
and the translations, and the list of upstream's bugs and weaknesses the
port fixes (**F**) or leaves to a product decision (**D**). It was written
from GNOME Files (Nautilus) main at commit `a471b1be` (2026-12-19, version
52.alpha), its issues and its tests, while the slice was built; the crates'
own documentation says what each module is now, and `ATTRIBUTION.md` beside
each manifest what it ports. Where the port departs from this plan, the
crate's documentation is right and this page is the record of what was
planned.

`src/x.c:N` refers to `a471b1be`. Issues are
`https://gitlab.gnome.org/GNOME/nautilus/-/issues/N`, merge requests
`.../merge_requests/N` (written `!N`), read 2026-12-21 (478 open).

## 1. Architecture map

### 1.1 Upstream structure

- One program, `nautilus`, of 100,468 lines of C in 120 files in `src/`,
  on GTK 4 and libadwaita, its interface in Blueprint
  (`src/resources/ui/*.blp`, 34 files, since !1922) and three menu files
  (`src/resources/menu/`). Beside it: an extension library
  (`libnautilus-extension/`), a D-Bus service for other programs
  (`org.freedesktop.FileManager1`, `org.gnome.Nautilus.FileOperations2`),
  a GNOME Shell search provider, the file chooser portal's back end
  (`nautilus-file-chooser.c`, `nautilus-portal.c`) and an autorun helper.
- Files are reached through GIO and gvfs: every location is a `GFile`, a
  folder a `NautilusDirectory` filled by `nautilus-directory-async.c`
  (4,225 lines), a file a `NautilusFile` (`src/nautilus-file.c`, 8,750
  lines) that holds what GIO said of it and decides its sort, its size and
  date strings, whether it is hidden and whether it gets a thumbnail.
- The window is three classes: `NautilusWindow` (`nautilus-window.c`,
  1,740 lines; the sidebar, the tabs, the undo menu and toasts),
  `NautilusWindowSlot` (`nautilus-window-slot.c`, 2,998; one tab: its
  location, history and search) and `NautilusFilesView`
  (`nautilus-files-view.c`, 9,262; the view's actions, menus, empty states
  and file operations), over the grid and list views
  (`nautilus-list-base.c`, `nautilus-grid-view.c`, `nautilus-list-view.c`).
- File operations are `nautilus-file-operations.c` (8,114 lines): copy,
  move, duplicate, link, trash, delete, new folder and file, extract and
  compress, as GIO jobs with conflict dialogs; their undo is
  `nautilus-file-undo-operations.c` (2,715) under a single-slot manager
  (`nautilus-file-undo-manager.c`).
- Search runs three providers together (`nautilus-search-engine.c`): the
  loaded folder (`-model.c`), the TinySPARQL indexer (`-localsearch.c`)
  and a recursive crawler (`-simple.c`, 244 lines). Starred files are
  kept in TinySPARQL (`nautilus-tag-manager.c`).
- Thumbnails are made by gnome-desktop's thumbnail factory, which runs the
  thumbnailers of `/usr/share/thumbnailers/` under bubblewrap, and read
  through glycin (`nautilus-thumbnails.c`, `nautilus-image.c`).

### 1.2 File -> Rust module map

`model` is `atomos-files-model`, `program` is `atomos-files`; a thumbnail's
picture is decoded by the decode helper `atomos-picture-loader` (decision
0247).

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| nautilus-directory-async.c (4225), nautilus-directory.c (1685), nautilus-file.c (8750) | a folder's entries, each entry's information, hidden and backup names | model `listing` (`read`, `entry`, `hidden_names`) | bounded, in the order of the names' bytes |
| nautilus-file.c (`nautilus_file_compare_for_sort`) | sorting | model `order` (`compare`), names by `atomos_matching::compare_names` (decision 0205, item 5), where upstream took GLib's `g_utf8_collate_key_for_filename` | a total order (F15) |
| nautilus-location-entry.c (783), GIO's `g_file_parse_name`, `g_filename_from_uri`, `g_filename_to_uri` | a typed location | model `location` (`read`, `uri`, `path_of_uri`), the `file` URI written and read by `atomos-uri` (decision 0366) | two F (F16) |
| nautilus-filename-validator.c (538), nautilus-filename-utilities.c (505) | a typed name judged; a name's extension | model `naming` (`judge`, `stem`, `extension_start`) | |
| nautilus-filename-utilities.c, nautilus-file-operations.c (`get_unique_target_file`) | the name of a copy and of a duplicate | model `conflict` (`keep_both`, `duplicate`) | no conflict dialog (D8) |
| nautilus-file-operations.c (8114) | copy, move, rename, new folder, delete | model `operation` (`copy`, `move_to`, `rename`, `create_folder`, `delete`) | nothing replaced (F6, F7) |
| GIO's `g_local_file_trash` (`gio/glocalfile.c`), the Trash Specification 1.0 | the trash: a file put in, listed, restored | `atomos-trash`, the desktop's one trash, written from the specification (`Trash`, `Directory`, `Info`); model `trash` (upstream's sentences, `delete`, `empty`) | each file system's trash (D4) |
| nautilus-file-undo-operations.c (2715), nautilus-file-undo-manager.c (276) | undo and redo | model `undo` (`Record`, `History`, `label`); program `history/` (ViewModel) | a bounded stack (F11) |
| nautilus-search-engine-simple.c (244), nautilus-file-utilities.c (`nautilus_iterate_directory_recursive`), nautilus-query.c (583), nautilus-search-hit.c (409) | search of a folder and below it | model `search` (`Query`, `walked`, `indexed`) over the descriptor walk, `atomos-tree-walk`; model `engine`, which asks the central search's index by `Find` | bounded (F12); one file system (D7); no relevance (D19) |
| nautilus-search-engine.c (412), -model.c, -localsearch.c | the providers run together | the central search's names index where it holds the folder, the walk where it does not (decision 0205, M22.54) | one provider a search, never both (D19) |
| nautilus-tag-manager.c (871), nautilus-starred-directory.c | starred files | model `starred` (`Starred`, `starrable`) | a file of its own (D3) |
| GIO's `g_unix_mount_guess_should_display` (`gio/gunixmounts.c`), nautilus-sidebar.c's mounts | the drives the sidebar lists | model `drives` (`shown`, `current`, `SYSTEM_KINDS`) over `atomos-mounts` | mounted file systems only |
| nautilus-mime-actions.c (2341), nautilus-program-choosing.c (308), GIO's `gio/gdesktopappinfo.c` | a file opened in its type's app | the desktop's one launcher, `atomos-activation` (`bus_name`, `object_path`, `activatable`, `for_content_type`, `ask`, written from the specifications), which the desktop shell launches by too; program `launcher.rs` (`open`) | D-Bus activation, no unit made (F4, decisions 0238 and 0239) |
| nautilus-thumbnails.c (840), nautilus-image.c (879), nautilus-file.c (`nautilus_file_should_show_thumbnail`) | which files get a thumbnail, at what size; the thumbnail made | model `thumbnail` (policy, `make`, `oriented`); program `thumbnails.rs` (queue), `icon/`; the decode helper `atomos-picture-loader` | a confined helper of atomos's own (F5) |
| (none) | every message the model returns | model `messages` | upstream's msgids |
| nautilus-application.c (1367), nautilus-main.c | the application, its options, its windows | program `application.rs` | D-Bus services dropped (§8) |
| nautilus-window.c (1740), nautilus-window-slot.c (2998), nautilus-toolbar.c (644), nautilus-files-view.c (9262), nautilus-window.blp, nautilus-toolbar.blp, nautilus-view-controls.blp, nautilus-files-view.blp, nautilus-toolbar-view-menu.ui, nautilus-files-view-context-menus.ui | the window, its header, its tabs, menus and actions | program `window/` (`mod.rs`, `imp.rs`, `actions.rs`, `work.rs`), template `data/ui/window.ui`; every widget and GObject type a folder of its own, `mod.rs` and `imp.rs` (R3.5) | tabs §3.11 |
| nautilus-window-slot.c, nautilus-files-view.c, nautilus-files-view.blp | one tab: its banners, its grid or list, its pages of no items | program `slot/`, template `data/ui/slot.ui` | |
| nautilus-window-slot.c, nautilus-directory.c, nautilus-search-engine.c | the place a tab shows, its items, history and search | program `browser/` (ViewModel, R4.2); the history is model `navigation` | |
| nautilus-view-item.c (273), nautilus-file.c | one item of a view | program `item/` | |
| nautilus-grid-cell.c (549), nautilus-grid-view.c (`setup_cell`, `bind_cell`), nautilus-grid-cell.blp | the grid's cell: its width from its icon, its layout, its place in its column | program `grid_cell/`, template `data/ui/grid_cell.ui`, made by the grid's factory in `data/ui/slot.ui` | no emblems, captions or tooltip of a name cut short yet |
| nautilus-grid-cell.c, nautilus-name-cell.c (537) | an item's picture | program `icon/` | |
| nautilus-date-utilities.c (718) | dates | program `format.rs` | no ICU (D9) |
| nautilus-sidebar.c (3818), nautilus-sidebar-row.c, nautilus-trash-monitor.c | the places sidebar | program `places.rs` on the kit's sidebar (K9, R2.3) | Home, Recent, Starred, the person's folders, Trash, drives |
| nautilus-pathbar.c (1405), nautilus-location-entry.c, nautilus-history-controls.c, nautilus-query-editor.c | crumbs, location entry, back and forward, search entry | the kit's `location::PathBar` in the content header; Back and Forward beside it | as the Archive Manager has it (M12.18) |
| nautilus-new-folder-dialog.c (119), nautilus-rename-file-popover.c (304), their `.blp` | New Folder and Rename | program `name_dialog/`, `data/ui/name_dialog.ui` (`AdwDialog`) | rename in a dialog (D2) |
| nautilus-clipboard.c (327) | `x-special/gnome-copied-files` | program `window/work.rs` (written beside a `GdkFileList`) | |
| nautilus-progress-indicator.c (499), nautilus-progress-info*.c | the operations indicator | the kit's `operations` (decision 0140) | |
| shortcuts-dialog.blp | shortcuts dialog | program `keys.rs`, the kit's `shortcuts::dialog` | |
| style.css (397) | grid and list spacing, thumbnail frame, hidden items' opacity | `data/style.css` (the grid's padding and spacing, its cell) | the rest libadwaita's own |
| data/org.gnome.nautilus.gschema.xml (249) | settings | `data/de.ts13.atomos.Files.gschema.xml`, program `settings.rs` | §4 |
| data/org.gnome.Nautilus.desktop.in.in, .metainfo.xml.in.in, data/icons/ | desktop entry, metainfo, icons | `data/de.ts13.atomos.Files.desktop.in`, `.metainfo.xml.in`, `data/icons/` | |

## 2. Locations and file formats

Files reads few formats of its own; what it reads and writes is the
person's file system and four small formats beside it.

- **Locations** (model `location`). The path bar's entry takes what
  upstream's `text_to_location` takes: `~` and `~/...` (the home folder and
  below it), an absolute path, a `file:` URI of this machine
  (`localhost` or no host), percent-decoded, its query and fragment
  dropped, a path relative to the folder shown, and `recent:`, `starred:`
  and `trash:` with or without `//` and `/` after them. Paths are made
  absolute and lexical (`.` removed, `..` taking out the component before
  it, none above the root), without asking the file system, as GIO
  resolves no link either. A location is written as a URI as
  `g_filename_to_uri` writes one.
- **A folder's entries** (model `listing`). Read with the information
  upstream asks GIO for: kind (folder, file, link and whether it leads to a
  folder, special file), size, modification time and whether it is hidden.
  A link is followed for its size, time and kind, and is itself where it
  leads nowhere. Hidden is GIO's `standard::is-hidden` or
  `standard::is-backup`, as upstream takes them together
  (`src/nautilus-file.c:2367-2375`): a leading dot, a name the folder's
  `.hidden` file lists (one name a line, bounded), or a trailing `~`. At
  most a million entries, in the order of their names' bytes.
- **The trash** (`atomos-trash`, the desktop's one trash, which the
  Trash portal and the Image Viewer's Save use too): the freedesktop.org
  Trash Specification 1.0's home trash, `$XDG_DATA_HOME/Trash`, and the
  trash of each other file system at its top directory --
  `$topdir/.Trash/$uid` where the administrator made a sticky `.Trash`,
  else `$topdir/.Trash-$uid` -- each with `files/` and `info/`; none on a
  file system that is no person's disk (by its type and options). A
  `.trashinfo` file of
  `[Trash Info]`, `Path=` (percent-encoded; absolute in the home trash,
  relative to the top directory in a top directory's) and `DeletionDate=`
  (`YYYY-MM-DDThh:mm:ss`, local time). Written in the specification's
  order: the
  information file first, under a free name in `info/` with `O_EXCL`,
  written whole and synced, then the file renamed into `files/` under the
  same name, never over what is there; a name already taken becomes
  `name (2).ext` and on. Read by a reader
  fuzzed as the others are. The Trash view lists every trash; Files'
  model deletes and empties through `operation`'s removal through no link.
- **The starred files** (model `starred`):
  `$XDG_DATA_HOME/atomos-files/starred`, one `file:` URI a line, in the
  order of the paths, bounded in lines and length, written beside itself,
  synced and renamed over the old (D3).
- **Desktop file IDs** (`atomos-activation`, decision 0239, which
  every launcher shares): the well-known name an activatable app's ID
  makes, or none, and the object path made of it, as the Desktop Entry
  and D-Bus Specifications have them (§3.5).
- **The picture protocol** (`atomos-picture`, decision 0247): a thumbnail
  is a frame fitted to its box in sRGB, asked of the decode helper through
  the picture client, its every message read totally and fuzzed
  (`read_picture_message`), its pixels in a memory file the client seals
  and holds to the frame's length (§3.6).
- **Images**: PNG and JPEG, decoded in the decode helper by `png` and by
  `atomos-jpeg` on `zune-jpeg` (decisions 0235 and 0247; D11). No C
  decoder reads an untrusted image (R22.16).

## 3. Windows and dialogs

### 3.1 The window

`AdwApplicationWindow`, 890 x 550 by its template (upstream's
`initial-size`), then where and as large as the compositor kept it,
maximised if it was (R23.13, decision 0361), never smaller than 360 x 294
(R23.7); not yet every width above it: in the window tests' headless
display the window is drawn wider than it is given from 401 to 501 and
from 601 to 641 pixels (a departure, §10's Breakpoints, M22.397). Its
content is an `AdwToastOverlay` over an `AdwOverlaySplitView` (sidebar
20 % of the width, at least 180 px), laid out as the desktop's apps of
locations are (R23.1, R23.4, R23.5):

- **the sidebar**, the kit's (K9, `AdwSidebar`'s shape, R2.3), under a
  header bar titled "Files" that holds the primary menu, with the
  operations indicator in its sidebar placement at its bottom. Two
  sections: Home, Recent, Starred, the person's own folders that exist and
  are not the home folder itself (Documents, Downloads, Music, Pictures,
  Videos, each named as its folder is), Trash; then the drives mounted
  (§3.7). The item of the place shown is selected -- the place itself, or
  the deepest drive or folder it lies in. Shown by default
  (`start-with-sidebar`), toggled by `win.show-sidebar` (F9); collapsed,
  hidden and in its page mode below 600sp, an item chosen there giving the
  content its place back;
- **its content header**: at the start the sidebar's toggle, Back,
  Forward and **New Folder** (`folder-new-symbolic`, `win.new-folder`,
  D1); in the centre the kit's path bar, whose root crumb is "Home" with
  `user-home-symbolic` below the home folder and "Operating System" with
  `drive-harddisk-symbolic` elsewhere, or the view's own name and icon in
  Recent, Starred and Trash; at the end, while the sidebar is hidden, the
  primary menu with a header indicator inside it, then the View Options and
  the view button, upstream's split button's own half: "List View"
  (`view-list-symbolic`) in the grid and "Grid View" (`view-grid-symbolic`)
  in the list;
- **an `AdwBanner`** over a place shown in part, saying what it leaves
  out, one sentence each, the model's and the catalogue's (new; F12, F14):
  a search's end -- "Showing the first 10,000 results; there are more",
  the walk's bound of 1,000,000 folders waiting, an index answer not
  whole, the index not asked, the 30 seconds -- and the folders it could
  not read ("1 folder could not be searched: “locked”"); a folder or the
  trash listed to its bound; a disk's trash not read. A search without
  results says the same on its page in place of "No Results Found", and
  one through the index that the index may have left out folders it could
  not read, which its answer does not name (M22.834);
- **the views**, a `GtkStack` of the grid (`GtkGridView`, at most 20
  columns; each cell as upstream's `NautilusGridCell` measures it, its
  96-pixel icon with 18 pixels beside it on each side, the name below in
  at most three lines; the widget that holds a cell centred in its column
  and as wide as the cell, so that the row's room is shared between the
  items at every width of the window and the room between them grows
  and shrinks with it, upstream's `bind_cell`; items fewer than a row
  stand in its first columns, as upstream's do), the list
  (`GtkColumnView`: Name, Size, Location, Modified; Location only where a
  view lists files of many folders -- Recent, Starred, Trash and a search),
  a loading page and an empty page. The grid is the default
  (`default-folder-viewer` `icon-view`, upstream's);
- **the breakpoints** (R23.7): at `max-width: 720sp` the list shows the
  name column alone, with Location, Size and Modified in a dimmed line
  under each name, as Files's narrow list has them; at `600sp` the sidebar
  collapses and hides; at `400sp` Back, Forward, New Folder and the view
  button go, their keys staying, and the View Options' button gives the
  tab button its room, folded into the primary menu (§3.11); below
  `600sp` the tab bar gives way to the tab button (R23.3). Upstream
  collapses at 682sp, moves Back,
  Forward, the view controls and the tab button into a bottom bar there,
  and hides its tab bar;
- **the View Options** (the kit's `location::ViewOptions`): the section
  "Sort" (context "menu item") of upstream's `sort_section` -- "_A-Z",
  "_Z-A" (context "Sort Criterion"), "Last _Modified", "_First Modified",
  "_Size", "_Type" (`win.sort`, `(sb)` targets as upstream's `view.sort`) --
  and "Show _Hidden Files" (`win.show-hidden-files`, Ctrl+H). Upstream's
  Icon Size row, "_Visible Columns…" and "Captions…" are not ported yet
  (zoom: §8); "Last _Trashed", "Recency" and "Relevance" go with the sorts
  of the trash, Recent and search, which the port does not have (D15);
- **search** is the path bar's (R23.4): Ctrl+F, or typing while a view has
  the focus, turns it into a search entry; it lists the files whose names
  hold every word typed, case and accents aside (D6), in the folder shown
  and below it, each with its location, batch by batch as they are found;
  Ctrl+L turns the path bar into the location entry, and `/` and `~` open it
  holding `/` and `~/`; Escape returns the crumbs. Text that names no place
  Files opens stays in the entry, marked as an error, the view on the
  current folder, and a toast says why: "“%s” locations are not supported."
  for a scheme Files does not open (`smb://`), else "Unable to handle this
  kind of location." (the model's `location::Error::text`); an empty text,
  or white space alone, is passed over in silence. Upstream says it in its
  failure dialog, under the heading "Oops! Something went wrong."
  (`nautilus_window_slot_display_view_selection_failure`, the dialog F18
  replaces); the toast departs from that form, as no new dialog enters this
  window (decision 0393; M22.847);
- **empty and failed places** (R23.6) are a status page in the view:
  "Folder is Empty", "Trash is Empty", "No Starred Files", "No Recent
  Files", "No Results Found", and for a place that could not be read
  "Unable to access “%s”" with upstream's "Unable to find the requested
  file. Please check the spelling and try again." under it (F18). A read
  that runs past a second shows "Loading…" or "Searching…" (R22.11);
- **long work** is the kit's: every copy, move, trash, restore, rename,
  new folder, undo and redo runs as an `Operation` of the application,
  shown in the indicator after a second with its progress and Cancel, and
  runs on when its window closes, the application held (decision 0140);
- **results** are toasts in the overlay, a newer one replacing the one
  shown: "“%s” moved to trash" or "%d file(s) moved to trash" with "Undo"
  (`win.undo`), "“%s” unstarred" or "%d file(s) unstarred" in Starred, a
  typed location refused by its own sentence (above), and every other
  failure as "%s: %s" -- what failed and why.

Context menus, on a secondary click, Shift+F10 or the Menu key: on a
selection -- "_Open", "Open in New T_ab" and "Open in New _Window" (where
every item selected is a folder), "Cu_t", "_Copy", "Rena_me", "_Star",
"_Unstar", "_Earlier Versions", "Restore to Current _Folder", "_Restore
From Trash" (in the trash), and last "Mo_ve to Trash" and "_Delete
Permanently", each hidden where it does not apply; what takes the files
away comes last in every menu of an item, upstream's order (Star after
Move to Trash) no exception (M22.739) -- upstream's "Open in New _Tab"
takes "a", as "Cu_t" holds "t" in the same menu and every access key is
unique within its menu (R9.5); on the background -- "New _Folder",
"_Paste", "Select _All", New Folder and Paste on only where the place
takes files (`Browser::takes_files`: a folder read, no search's hits; and
no earlier version, which the window adds; upstream offers Paste in Recent, Starred and the trash
and refuses it there with a toast, which atomos does not offer) --, and on the page that says why a place shows no items
(an empty folder, a search that found nothing, a place that cannot be
read) and on the page of a read still running the background's menu as
well, each page being that place's background (the owner, 2026-12-29: a right click in an empty folder
opened nothing; M22.739); that page takes the keyboard in the views'
place, so that their keys work in an empty folder. A place of the sidebar
and a folder of the path bar have "_Open", "Open in New T_ab" and "Open
in New _Window", and on the trash "Empty _Trash" while it holds a file.
Upstream's other items wait for their rows (§8); [the table of context
menus](../context-menus.md) holds Files's places with the rest.

Main menu: "New _Window", "New _Tab", "Show All Ta_bs" · "_Undo", "_Redo"
· then the kit's standard group, added when the window is realized:
Keyboard Shortcuts, Help, About Files (R23.2). Upstream's Preferences go
with its dialog: no setting of this slice is one a person
changes across sessions beyond the View Options (R23.10). Upstream's Undo
and Redo items name what they undo ("_Undo Move"); the port's say "_Undo"
and "_Redo" and the operation they start carries the name (D14). Help
opens this app's page of the manual installed on the machine (R23.11).

### 3.2 Actions and keys

| Action | Key | Upstream |
|---|---|---|
| app.new-window | Ctrl+N | `app.clone-window` (application.c:729-730); the window opens on the place of the active one |
| app.help | F1 | the kit's: the local manual's page (R23.11) |
| app.quit | Ctrl+Q | the kit's |
| app.shortcuts | Ctrl+? | the kit's; shortcuts-dialog.blp |
| app.about | -- | the kit's about dialog (R23.12) |
| (the primary menu) | F10 | GTK's, on the menu button marked `primary`; upstream's F10 opens the path bar's "Current Folder Menu" (window.c:1121) |
| win.close-tab | Ctrl+W | `win.close-current-view` (window.c:1114): the tab shown, and the window with its last (R23.3) |
| win.new-tab | Ctrl+T | `win.new-tab` (window.c:1112) |
| win.reopen-tab | Shift+Ctrl+T | `win.restore-tab` (window.c:1122) |
| overview.open | Shift+Ctrl+O | `win.open-tab-overview` (window.c:1113): libadwaita's overview's own action |
| (the tab view's) | Ctrl+Page Up and Down, Shift+Ctrl+Page Up and Down, Ctrl+Tab, Shift+Ctrl+Tab, Alt+1 to Alt+9, Alt+0 | `win.go-to-tab`, `win.tab-move-left`, `win.tab-move-right` (window.c:1119-1131): libadwaita's tab view's own keys (`AdwTabViewShortcuts`), without its Ctrl+Home and Ctrl+End (§3.11) |
| tab.move-to-new-window, tab.close-others, tab.close | -- | the tab menu's `win.tab-move-new-window`, `win.close-other-tabs`, `win.close-current-view` |
| win.open-in-new-tab, win.open-in-new-window | Ctrl+Return, Shift+Return (in a view) | `view.open-item-new-tab`, `view.open-item-new-window` (files-view.c:8914-8915) |
| win.undo, win.redo | Ctrl+Z, Shift+Ctrl+Z | window.c:1116-1117 |
| win.show-sidebar | F9 | `win.toggle-sidebar` (window.c:1123), which upstream enables only while the sidebar is collapsed |
| win.view::list-view, win.view::icon-view | Ctrl+1, Ctrl+2 | `slot.files-view-mode` (window-slot.c:1300-1305) |
| win.toggle-view | -- | `slot.files-view-mode-toggle`, the view button |
| win.reload | F5, Ctrl+R | `slot.reload` (window-slot.c:1314) |
| win.show-hidden-files | Ctrl+H | `view.show-hidden-files` (files-view.c:9041) |
| win.sort | -- | `view.sort`, the View Options |
| win.back, win.forward | Alt+Left, Alt+Right | `slot.back`, `slot.forward` (window-slot.c:1205-1218) |
| win.up | Alt+Up | `slot.up` (window-slot.c:1316) |
| win.home | Alt+Home | `slot.open-location` home (window-slot.c:1306-1308) |
| win.edit-location | Ctrl+L | `toolbar.edit-location` (toolbar.c:286) |
| (the location entry at `/` and at `~/`) | `/`, `~` | `toolbar.prompt-root-location`, `toolbar.prompt-home-location` (toolbar.c:287-289); the port binds neither `KP_Divide` nor `dead_tilde` yet |
| win.search | Ctrl+F | `slot.focus-search` (window-slot.c:1312) |
| win.new-folder | Shift+Ctrl+N | `view.new-folder` (files-view.c:9048) |
| win.open | Return, Ctrl+O (in a view) | `view.open-with-default-application` (files-view.c:8901, 8905) |
| win.context-menu | Shift+F10, Menu (in a view) | `view.popup-menu` (files-view.c:8899-8900) |
| win.cut, win.copy, win.paste | Ctrl+X, Ctrl+C, Ctrl+V (in a view) | `view.cut`, `view.copy`, `view.paste` (files-view.c:8917-8920) |
| win.rename | F2 (in a view) | `view.rename` (files-view.c:8898) |
| win.trash | Delete (in a view) | `view.move-to-trash` (files-view.c:8890) |
| win.select-all | Ctrl+A (in a view) | `view.select-all` (files-view.c:8908) |
| win.restore, win.star, win.unstar | -- | `view.restore-from-trash`, `view.star`, `view.unstar` |

The keys "in a view" are bound to the grid and the list alone
(`keys::VIEW_KEYS`), as upstream binds them to its view, so that a text
entry keeps its own meaning of them. Escape is the path bar's, ending its
search or its location entry. Not ported with these slices: zoom
(Ctrl+plus, Ctrl+minus, Ctrl+0), Search
Everywhere (Shift+Ctrl+F), bookmarks (Ctrl+D), Preferences (Ctrl+comma),
properties (Ctrl+I, Alt+Return), links (Ctrl+M, Shift+Ctrl+M), delete
permanently (Shift+Delete), select by pattern (Ctrl+S), invert selection
(Shift+Ctrl+I), open the item's location (Ctrl+Alt+O), quick preview (space), and the
mouse's back and forward buttons. Upstream's Open in Console (Ctrl+period)
is the Console's action on files now (section 3.9, decision 0329), and an
app's action has no key of Files's: Files binds only its own.

### 3.3 Dialogs

- **New Folder** (`AdwDialog`, "New Folder"): `AdwEntryRow` "_Folder
  Name", a revealed feedback line, "_Create" pressable only for a name
  that may be given; upstream's dialog and its validator's checks (§3.4).
- **Rename** (the same dialog, "Rename File" or "Rename Folder", the entry
  "New Filename", "_Rename"): the name shown with upstream's first
  selection -- a file's name without its extension, `.tar.gz` kept
  together, a folder's whole -- where upstream shows a popover at the item
  (D2). Rename is offered for one item, outside the trash.
- **Permanently Delete** (upstream's `confirm_delete_directly`: "Permanently
  Delete “%s”?" or "Permanently Delete %'d Selected Items?", "_Cancel" and
  a destructive "_Delete"): asked before Delete Permanently in the trash
  and before an undo of a copy, which deletes the copies. Under it, where
  upstream says "Permanently deleted items can not be restored", which is
  untrue while the folder's earlier versions (§3.10) keep an item, the
  port says what is true of each item, read off the main thread from the
  snapshots before the question shows (`versions::remains`): "It stays
  in its folder's earlier versions at least until …" where a snapshot
  keeps it as it is now -- the same object, size and modification, looked
  up where it was and, in the trash, where it lies --, the day named the
  day before the newest snapshot holding it may be removed by the
  backup's `LOCAL_KEEP_DAYS`, since the backup removes it at about the
  hour it was taken; "It stays in its folder's earlier versions only as
  it was on …, at least until …: what changed since cannot be restored."
  where a snapshot keeps only an earlier state, or it is a folder; each
  without a day where no backup removes it (none set up, or the dataset
  not included); "It cannot be restored." where none holds it; of
  several whether all stay or how many each and that the others cannot
  be restored; and that the versions could not be read where the mount
  table cannot be (block versionwording, decision 0362's amendment, and
  its review's findings 1 and 2).
- **Empty Trash?** ("All items in the Trash will be permanently deleted.
  This cannot be undone.": upstream's sentence ended by its full stop,
  then the desktop's one sentence of a final act, amended 2026-12-28,
  `atomos_desktop_vocabulary::finality`;
  "Empty _Trash"): asked by the trash's banner button, "_Empty Trash",
  and by the trash's background menu item, "Empty _Trash" -- no ellipsis
  says the question, which comes whatever the label (R23.6).
- Everything else is a toast (§3.1); upstream's conflict dialog and its
  load failure dialog are not in this slice (D8, F18).

### 3.4 Names

`naming::judge` takes the typed text without leading and trailing white
space (`nautilus_filename_strip`) and refuses it, in this order, as
`src/nautilus-filename-validator.c:120-160` does: empty (no word), a `/`
("Folder names cannot contain “/”" / "File names cannot contain “/”"),
`.` or `..` ("A folder cannot be called “.” or “..”" / "A file ..."),
longer than 255 bytes ("Folder name is too long" / "File name is too
long"); a name that passes and starts with a dot is taken with a warning
("Folders with “.” at the beginning of their name are hidden" / "Files
..."); a name another item of the folder has is refused in the words of
that item's kind ("A folder with that name already exists" / "A file
..."), judged against the items listed, never by a read of the disk, as
upstream judges it. An error marks the entry invalid for assistive
technologies as well as with the `warning` style (F21).

### 3.5 Opening a file

Return, Ctrl+O or a double click (activation) on a folder opens it in the
window; on files, each in its type's app by D-Bus activation (decision
0238; the Desktop Entry Specification, "D-Bus Activation"):

- the app is the type's default (`gio::AppInfo::default_for_type`, the GIO
  resolution upstream uses, over `mimeapps.list`) where its desktop entry
  says `DBusActivatable=true`, else the first of the type's apps that does
  (`activation::for_content_type`, the one launcher's since decision
  0266); an app reached by its command alone is not started, and Files
  says it could not open the file;
- the app is reached at the well-known name its desktop file ID makes,
  without `.desktop` (`activation::bus_name`, refusing an ID that is no
  such name), at the object path made of it (`activation::object_path`),
  and asked `org.freedesktop.Application.Open` with the file's URI and the
  window's activation token under `activation-token` and
  `desktop-startup-id`, as GIO writes it (`activation::ask`, the kit's one
  launcher, decision 0239), so that the app's window may take the focus;
- where the app does not run, the bus starts it through its own user unit,
  which its D-Bus service file names (`SystemdService=`): Files makes no
  unit and hands the app no command line, environment or working folder;
- each file opened is added to the recent files (`GtkRecentManager`), as
  upstream adds it.

Every atomos app is activatable (M22.134, decision 0239): its entry says
so, it serves its name, and the bus starts it by its own unit; an app
reached on the bus whose entry does not say so is never asked (the
window tests' breaker). Files itself is started by the bus as its unit
runs it, a `GApplication` service (`--gapplication-service`, decision 0239
as amended on 2026-12-25): for a launcher's `Open` it shows one window, at
the folder, as upstream's service does (the window tests start the program
so and count the windows it exports).

No file is ever run: an executable is opened with the app its type has, or
said to have none ("There is no app installed for “%s” files"); a
failure to open, or a type whose apps are none activatable, says "Could
Not Display “%s”". Upstream launches a binary directly
(`src/nautilus-mime-actions.c:1636-1662`) and groups the files of one app
into one launch (D5, D13, F3, F4).

### 3.6 Thumbnails

As upstream's `nautilus_file_should_show_thumbnail`: a file of a type the
decode helper decodes -- PNG and JPEG -- no larger than `thumbnail-limit`
megabytes (50, upstream's default) nor than the helper reads (256 MiB,
`MAXIMUM_IMAGE_BYTES`), while `show-image-thumbnails` is on. The
program's queue starts at most two helpers at once, off the main thread,
asks each for a thumbnail whose longest side is the Thumbnail Managing
Standard's *large*, 256 pixels, or *x-large* or *xx-large* for the largest
scale factor of the monitors, as upstream's `get_thumbnail_scale`, gives each five seconds, and skips an item no
longer shown when its turn comes. As a window goes, the helpers running
for it are ended at once and none is started for it any more
(`thumbnail::Stop`): none is left to its deadline or to the program's end.

The model's `thumbnail::make` asks the decode helper of decision 0247,
`/usr/libexec/atomos/atomos-picture-loader`, through `atomos-picture`'s
client (`Loader`): one helper for each picture, started by
`atomos-confinement`'s parent's side with exactly three descriptors -- 0
the picture, opened read-only by the client and checked to be a regular
file within the size, 1 its end of the framed channel, 2 Files's standard
error -- and ended with its answer, for decision 0350 keeps a helper to
the inputs of one origin. Before the helper reads a byte of the picture it
confines itself (limits, no new privileges and no dump, a Landlock domain
granting no path or port, and the seccomp list of its reference trace,
decision 0139), reads the picture's header and refuses a side longer than
65,535 pixels or more than 2^28 in all before its pixels are allocated. A
JPEG is decoded at the smallest scale of its inverse DCT that holds the
box, and the frame is resized by the one resampler, Lanczos3 in
premultiplied linear light, and converted into sRGB; a JPEG that breaks
its standard and a PNG cut short are refused, where GdkPixbuf showed what
it could read (decision 0235). The helper never turns pixels: Files turns
the frame by the orientation of the picture's record
(`thumbnail::oriented`), as the Image Viewer turns it. Whatever the
picture does to the decoder, it does it in a process that can open
nothing and reach nobody; Files sees a refusal, which names its kind --
a side too long, too many pixels, a damaged picture -- or a helper that
ended, and the picture keeps its type's icon.

### 3.7 Drives

The sidebar's second section lists the file systems mounted where a person
reaches them -- below `/media` (one level, or two where the second is the
person's name, as udisks mounts), below `/run/media/<person>`, or below the
home folder, never the home folder itself nor a file system of the
system's own (`drives::SYSTEM_KINDS`, GIO's `is_system_fs_type`) -- as
GIO's `g_unix_mount_guess_should_display` decides it, each named for the
last part of where it is mounted. The table is read by `atomos-mounts`
off the main thread and read again when GIO's mount monitor says it
changed. Unmounting and ejecting, drives not yet mounted, network
locations and cloud accounts are later rows (§8).

### 3.8 CSS

`data/style.css` holds the grid's padding (18 px) and the room between
its columns (6 px), and the widget each cell is held in (radius 12 px,
padding 6 px; upstream pads the cell, to the same width), from
upstream's `style.css`, scoped to the grid by its class `files-grid` as
upstream scopes them by `.nautilus-grid-view`, and the label's margin. Upstream's list
padding, thumbnail frame and checkerboard, and the hidden items' opacity
of 0.55 are not ported; the views are libadwaita's own, the path bar, the
View Options, the sidebar and the indicator the kit's.

### 3.9 Actions apps offer on files

Upstream's menus ran `NautilusMenuProvider` extensions in its own
process, asked on every menu. The port offers instead what apps declare
in their desktop entries ([decision 0329](../../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md),
`src/file_actions.rs`): the catalogue of the image's entries is read for
the process as its first window is made, each entry's file off the main
thread, and again when the installed apps change. The selection's menu offers the actions that take every file
chosen, the background's those that take the folder shown, in a section
after the menu's first (Open's, New Folder's); none in the trash, nor on
the background of Recent, Starred or a search. Three stand in the section
and the rest under "More Actions"; the order is the fixed rule of
rulebook R23.17. An action named as one of the menu's own items is
withheld, and so is every action of a name two actions share. The item runs `win.file-action` with the app's desktop file ID;
the action is looked up again for the selection at that moment, each file
checked as the action declares (R18.9), and the app asked by
`ActivateAction` with the files' URIs and the activation token. A failure
is a toast, "Could not run "%s"", and a journal line. The first provider
is the Console's "Open in Console".

### 3.10 Earlier versions

Upstream has none: GNOME Files shows no snapshot of any file system ([decision 0362](../../decisions/0362-files-reads-earlier-versions-from-the-snapshot-directory-itself.md)). The
port reads the backup's local snapshots (decision 0058, Q-454:
`atomos-YYYYMMDDTHHMMSSZ`, kept fourteen days) where ZFS shows them, in
the dataset's own `.zfs/snapshot/<name>/`, which the kernel mounts as it
is looked up (`atomos-files-model`'s `versions`, the window's
`versions_dialog`). No service of atomos's and no right beyond the
person's: the owner of the dataset's mount point alone is offered them;
each version is read by the person's own rights as the file had them
when it was kept (`faccessat` with the real IDs; one not readable is
counted, not listed); the snapshot is read-only by the file system. The
snapshot's name is read by `atomos-backup-moment`, the one grammar the
build side's backup and the target's share (CONTRIBUTING.md §5).

- **Offered**: `win.versions` in the selection's menu ("_Earlier
  Versions…", one item selected) and `win.folder-versions` in the
  background's, where the item's dataset -- by the mount ID `statx`
  answers, looked up in the mount table -- is a ZFS file system, not a
  snapshot (`@` in its source), and the person owns its mount point.
- **The dialog** (`data/ui/versions_dialog.ui`): an `AdwDialog` with a
  group per local day, newest first; a row per version, a file's titled
  by its time with its word ("Kept at 02:00"), its size and its
  modification with its word ("Changed 1 Mar 2024") as subtitle, a
  folder's titled by what activating it does ("Show Folder as It Was at
  02:00") with its item count; with "Save a Copy" and, for a file's
  version where the file is there now on the home trash's file system
  (`Trash::takes`), "Restore": buttons without access keys, which a row
  repeats and GTK would cycle between instead of pressing, each named for
  assistive technology by the version's day and time ("Restore the
  version of …"); where the trash does not take the file, the page says
  once why only a copy can be saved. The names follow what a person wants,
  as Windows's Previous Versions and Time Machine name the acts (decision
  0362's amendment of 2026-12-28): "Restore" puts the version back in
  place. Above the rows, what the backup does, read from its own files
  (`atomos_backup_moment::keeping`): how often a version is kept, from
  the settings' `every=`, and after how long it is removed
  (`LOCAL_KEEP_DAYS`, "at least": a snapshot past it goes at the
  backup's next run); or that the backup does not include the dataset, or
  that the machine has no backup -- and, where versions of before are
  there, that no new one is kept and these are not removed; then when
  the oldest was kept. A version the
  same object as the file now (inode, modification and change time) is
  not listed; a run of snapshots holding the same object is one row, at
  the newest of them, the oldest kept as since when it was so. A path
  that reached out of the snapshot through a folder that was a link then
  is no version. The dataset's root has its versions browsed alone, with
  no "Save a Copy" or "Restore", its rows saying it is only shown: there
  is no folder of the dataset's to copy it into. None: a status page
  saying why -- not a dataset, and where versions are kept then; not the
  person's; itself a version -- and what the backup keeps, as above, or
  that it has kept none yet (Q-697 decides only whether the item is
  offered where none can come).
- **Open**: a file's version opens from the dialog in its app as any
  file (`launcher::open_path`), not added to Recent; a folder's is
  browsed, the window's banner saying when it was kept -- a file opened
  there is opened as any in the window, and added to Recent. Cut, rename,
  trash, star, new folder and paste are disabled there and in the
  directory of snapshots itself, where a folder made or renamed would be a
  snapshot made or renamed (`versions::in_snapshots`); "Save a Copy in
  This _Folder" (`win.restore-version`) saves copies of the selection in
  the same place in the folder as it is now, as Save a Copy names them,
  offered while that folder is there; "_Show
  Current Folder" (`win.current-folder`) returns there, or to the nearest
  folder above it that is.
- **Save a Copy** is a copy by the kit's operation into the present
  file's folder (`versions::save_copies`): its own name where that is
  free -- the file gone -- and otherwise named by the moment it was kept
  at where a conflict's number goes, `report (2026-12-15 02-00).txt`
  (`conflict::as_of`; digits and no colon, which other systems' file
  systems refuse), then a conflict's number. **Restore** puts the present
  file in the trash, then copies the version to its name
  (`versions::replace`), one undo record (`undo::Record::Restored`)
  undone in one step: the version's copy to the trash, then the file back
  from it, a stop between the two leaving both in the trash. The
  operations' titles say the act and the moment ("Restoring “report.txt”
  as it was on …", "Saving a copy of …"). A folder's version is never put in the folder's
  place: a copy stopped half-way, at a file not the person's to read
  then, would leave half a folder there. No restore executor of the backup's is called:
  Files copies files, it never rolls a dataset back.
- **Bounds**: 4,096 snapshots and 100,000 entries of a folder read off
  the main thread; what the folder shown is to versions -- the mount
  table read, the place resolved -- once a folder, not once a selection.

Open: local snapshots are taken only where the machine's backup goes to
a hub, so a machine without one offers no versions (Q-697); a pool
dataset at a person's home is given to its person at every start
(`HOMES_MADE`, block homedataset, 2026-12-26) where its pool is not
encrypted -- an encrypted pool's dataset is mounted once the vault gives
its key, after that start's rules, and stays root's, the finding
`unbuilt-encrypted-home`, until M6.39's open item -- so its versions are
offered to her;
an encrypted home (M6.27) shows its versions only
while unlocked, which the booted case does not yet build; the apps'
confinement (M22.3) must leave the snapshot directory's automount
reachable.

### 3.11 Tabs

A window holds its places in tabs, as the Text Editor, the Console and
the Calculator hold theirs (R23.3), on libadwaita's tab view as
upstream's `nautilus-window.c` does. Each tab is a `Slot`
(`src/slot/`, template `data/ui/slot.ui`, upstream's window slot and
files view): its banners, its grid and its list, its pages of no items,
and its `Browser` -- the place, its items, its search and its history
(model `navigation`). The header, the path bar, the sidebar, the menus
and the actions follow the tab shown (`glib::BindingGroup`,
`glib::SignalGroup`); the View Options, Show Hidden Files and the view
are the window's settings and apply to every tab.

- **Opened**: New Tab (Ctrl+T, the main menu, the overview's button) at
  the place shown, beside the tab shown; "Open in New T_ab"
  (Ctrl+Return in a view, the selection's menu) a tab for each folder
  selected, behind the tab shown, which keeps the keyboard and its
  selection; "Open in New _Window" (Shift+Return) a window for each.
  Both are offered only where every item selected is a folder, as
  upstream's are. Open on several folders opens them in tabs, the first
  shown. A tab opened from the tab shown is placed after the tabs opened
  from it before (libadwaita's `add_page` with a parent), so folders
  opened together keep their order. More than five tabs and windows at
  once (`SILENT_OPEN_LIMIT`) are asked first, in upstream's words ("Are
  you sure you want to open all files?", "This will open %d separate
  tabs.").
- **Closed**: Ctrl+W and the tab's close button close the tab, and the
  window with its last (R23.3; the kit's `Program::close` is
  `win.close-tab`, R7.1); the overview open, an emptied window stays for
  a new tab. A tab closed keeps its history; Reopen Closed Tab
  (Shift+Ctrl+T) opens the last closed again,
  beside the tab shown, and shows it. The window keeps the 25 closed
  last, by the kit's one store and bound for every tabbed app
  (`atomos_desktop_kit::tabs`, the Calculator's too). A tab's history
  keeps at most 50 places before and after the place shown
  (`MOST_PLACES_WALKED`), the oldest let go.
- **Moved**: a tab dragged out of the window, or moved by the tab menu's
  "_Move to New Window", goes to a window of its own with its history;
  dragged onto another window's tabs, it joins them. Ctrl+Page Up and
  Down, Shift+Ctrl+Page Up and Down, Ctrl+Tab and Shift+Ctrl+Tab and
  Alt+1 to Alt+0 are the tab view's own keys; its Ctrl+Home and Ctrl+End,
  with Shift or without, are taken from it, as the Calculator and the
  Console take them (R23.3): they are the grid's, the list's and the
  location entry's, to the first item and the last.
- **Shown**: the tab bar above the content, its tabs titled by their
  place, a spinner while loading, the folder's path as tooltip; the
  tab bar shows only with two tabs or more, as libadwaita's does. Below
  `600sp` the tab button in the header takes its place, with two tabs or
  more as the bar, as the Calculator's, and opens the overview
  (Shift+Ctrl+O, "Show All Ta_bs" in the main menu), at every width
  below `600sp` (R23.3). Beside it the header asked 382 pixels at 360
  (measured in the window tests' headless display), so at `400sp` the
  View Options' button goes: the primary menu offers "_View Options"
  there, hidden at every other width, a command that opens the View
  Options' own menu beside the content -- their sort and Show Hidden Files
  stay settings of that menu, as R23.2 keeps settings out of the primary
  menu (the coordinator's ruling of the review, 2026-12-26: the button at
  every width, the View Options folded at the narrowest). The overview has no search and no
  menu of its own, as the Text Editor's and the Calculator's have none:
  the path bar is the window's one search (the kit's location rule), and
  an overview shows the window's primary menu or none (the kit's menu
  rule).
- **Menus**: the tab menu as R23.3 has it for every tabbed app --
  "_Move to New Window" · "Close _Other Tabs", "_Close", no word of left
  or right.

Not kept across runs: a window and its tabs are gone when Files ends,
as upstream's are; the window's size is the kit's window state
(R23.13), the one store. Reopening windows and tabs at the next start
is the kit's session module's (M22.388), with one policy for every
tabbed app.

Departures from upstream (R19.2):

| Upstream | Port | Why |
|---|---|---|
| the closed tabs kept without bound (`tab_data_queue`) | the 25 closed last | a model's memory bounded (R4.6); the kit's one bound, the Calculator's too |
| a tab's back and forward lists without bound | 50 places before and after the place shown, the oldest let go | a model's memory bounded (R4.6); Firefox's `browser.sessionhistory.max_entries` |
| "Restore Closed Tab" opens the tab without showing it | shows it | the person asked for it; as the Calculator does |
| the tab menu: "Move Tab _Left", "Move Tab _Right", "Move Tab to New _Window", "Close _Other Tabs", "_Close Tab", with New Tab and Restore | R23.3's menu | one tab menu for every app (R23.3); left and right are the keys' and dragging's |
| the tab bar at the top, the tab button in a bottom bar when narrow | the tab button in the header below 600sp, with two tabs or more; at 400sp the View Options' button folded into the primary menu to give it room | the desktop's three widths (R23.7) have no bottom bar |
| the overview's search of the tabs and its menu (New Window, Restore Closed Tab) | neither | the kit's location and menu rules, as above |
| the last tab closed closes the window, the overview open or not (`window_slot_close`) | the overview open, the window stays | the overview shows that no tab is left and opens one anew, as the Calculator's and libadwaita's demonstration do |
| a tab whose first place cannot be read is closed where others are (`on_slot_initial_load_failed`) | it stays, its page saying why | every place says why it shows nothing (R23.6), in every tab alike |
| Ctrl+Home and Ctrl+End are libadwaita's tab view's as well: upstream takes none of its keys from it | the views' and entries' alone | R23.3, as the Calculator and the Console |
| a middle click on a folder, the sidebar's and the path bar's "Open in New Tab" | the sidebar's and the path bar's "Open in New Tab" in the place's menu (M22.739); a middle click not built | the views' cells take no click of their own yet (M22.23, later slices) |

## 4. Settings

Schema `de.ts13.atomos.Files` at `/de/ts13/atomos/Files/`, `gettext-domain`
`atomos-files`, one flat schema as the Calculator's (rules §8), upstream's
summaries and descriptions kept where the key is upstream's.

| Key | Type | Default | Upstream |
|---|---|---|---|
| default-folder-viewer | enum list-view, icon-view | icon-view | `preferences`; written when the view button or Ctrl+1 / Ctrl+2 changes it, as upstream writes it (`window-slot.c:1057-1062`) |
| default-sort-order | enum name, size, type, date_modified | name | `preferences`; upstream's `date_accessed`, `date_created` and `starred` are not offered |
| default-sort-in-reverse-order | b | false | `preferences` |
| show-hidden | b | false | upstream's foreign `org.gtk.gtk4.Settings.FileChooser` `show-hidden`, shared with GTK's file chooser; here Files's own (R8.1) |
| show-image-thumbnails | b | true | `preferences`, an enum `always`, `local-only`, `never` there (default `local-only`); a switch here, since this slice shows no remote location |
| thumbnail-limit | t | 50 | `preferences`, megabytes of 1,000,000 bytes |
| start-with-sidebar | b | true | new: whether the sidebar shows, written as it is shown or hidden by hand on a wide window, never where the narrow width collapsed it |

Every View Option is written the moment it changes (R8.3). Not ported with
this slice (the keys go with the features they serve):
`always-use-location-entry`, `recursive-search`, `search-filter-time-type`,
`show-delete-permanently`, `show-create-link`,
`show-directory-item-counts`, `click-policy`, the mouse buttons' three
keys, `open-folder-on-dnd-hover`, `fts-enabled`, `date-time-format`, the
compression, icon-view and list-view schemas, `initial-size-file-chooser`,
and the per-folder sort and columns upstream keeps in GIO's `metadata::`
attributes. Upstream's `window-state` `initial-size` and `maximized` are
not ported at all: the compositor keeps every window's place and size
(R23.13, decision 0361).

## 5. The command line

Upstream's options (`src/nautilus-application.c:875-908`), kept:

| Option | Meaning |
|---|---|
| `--version` | the version, printed |
| `URI…` | each folder opened in a window of its own; `file:` URIs and paths |

One process serves every window: a second start hands its folders to the
first over the session bus (`GApplication`, `HANDLES_OPEN`). The settings
are opened before anything else, so that a missing schema is said on the
command line and the program ends. Dropped: `--new-window` (every folder
named opens a window of its own already), `--quit`, `--select`, and the
hidden `--browser`, `--geometry`, `--no-default-window` and
`--no-desktop`. The desktop entry's `Exec` is `atomos-files %U`.

The command line is declared as a tree in `atomos-arguments`' model
(`atomos-files-model`'s `command_line`, D-20261223-0659-4), with what a
start asks as a plain value of the model (`Launch`: the locations named,
as their words); the program reads by it once the desktop's own
application library takes the hand-over to the first instance
(`uiapplication1`), and until then GLib reads the command line as above.
The tree says `atomos-files [OPTION]... [LOCATION]...`, read as GNU's
`getopt_long` reads it, `--` ending the options; `--help` is written from
the tree, in English as every atomos command line's help (CLI-074). What
it changes, and why: GApplication's own options are not taken but
`--gapplication-service`, the switch every app's unit starts it with,
which every app's tree takes from its one declaration beside the help and
the version (`atomos_arguments::APP_SERVICE`, decision 0239; its name is
GLib's as long as GLib reads the words, and the own application library
changes that one declaration, uiapplication1); an option Files does not
take is refused in GNU's words with status 2, where GLib refuses it with
1; a long option is taken by an unambiguous prefix, as `getopt_long` takes
it (`--vers` is `--version`), where GLib takes whole names only; and an
empty location is refused as no path, where GLib reads it as the working
folder.

## 6. Tests

| Upstream | Port |
|---|---|
| `test/displayless/test-filename-utilities.c` (186 lines) | model `tests/naming.rs` with `tests/fixtures/naming/extensions.tsv`, every extension row; `tests/conflict.rs` with `tests/fixtures/conflict/names.tsv`, the copy and conflict names |
| `test/displayless/test-nautilus-search-engine-simple.c` (73), `test/test-utilities.c`'s `search_hierarchy` | model `tests/search.rs` with `tests/fixtures/search/hierarchy.tsv`, upstream's tree |
| `test/displayless/test-file-operations-copy-files.c` (1012), `-move-files.c` (712), `-rename.c` (170), `-trash-or-delete.c` (913) | model tests of `operation`, `trash` and `undo`, with property tests of copy, move and conflicts |
| `test/display/test-files-view.c` (1322), `test-window-slot.c` (90), `test-sidebar.c` (53), `test-thumbnails.c` (562) | program `tests/window.rs` |
| `test/displayless/test-file-operations-archive.c`, `-link.c`, `-permissions.c`, `test-bookmarks.c`, `test-scripts-monitor.c`, `test-file-metadata.c`, `test-nautilus-search-engine-localsearch.c`, `test/display/test-portal-file-chooser.c`, `test-properties.c` | with the features they test (§8) |

The port adds:

- model: a test file per topic -- `listing` (every kind of entry, links
  as GIO follows them, the three hidden rules, bounds, cancel, every
  error, the same listing in any order of creation), `order` (names in
  the desktop's one order of names with the names upstream sorts last,
  `atomos_matching::compare_file_names`, decision 0205 item 5, each
  name's key made once; every sort key; the laws of a total order),
  `location` (each row GLib 2.84 answers for the same input, read
  through python-gi on Debian 13, the port's departures said), `launch`
  (bus names and object paths as the specifications make them),
  `naming`, `search` (the walk against the deleted walk's recorded
  results, links, hidden entries, file systems, every bound, the index's
  names shown and hidden as a walk's), `starred`, `drives` (mount tables as
  the kernel writes them), `thumbnail` (the policy, every error said, the
  eight EXIF orientations and their composition), `messages` (every message listed once, as upstream
  wrote it), `versions` (the decision table -- unchanged, changed,
  deleted, renamed, not readable then, not readable now, thinned while
  listed -- and a state model of saving, snapshotting, thinning, restoring
  and replacing); property tests where a law exists;
- fuzz targets: `read_location`, `read_starred` and
  `scan_hidden_names` (`fuzz/targets/`), each with its corpus; the decode
  helper's own (`decode_picture_png`, `decode_picture_jpeg`,
  `read_picture_message`) are the helper's;
- the decode helper's `tests/thumbnails.rs` (thumbnails made end to end
  through `thumbnail::make`: each EXIF orientation shown as the picture is
  shown, the frame the Image Viewer asks for in the same box turned alike,
  and each kind of refusal said with the caller going on); its
  confinement's tests and breakers are the helper's own (rules R22.52);
- program: the window tests (`tests/window.rs`, `harness = false`, on a
  headless display) -- the places walked, the views, the search, every
  operation run and undone, the trash, the starred files, files opened
  in an app of the test's own on its private bus by `Open`, the actions
  apps offer on files (`tests/window/file_actions.rs`: offered for each
  menu's selection, an impostor withheld, handed with exactly the files
  chosen, a file the action may not change never handed), earlier
  versions (`tests/window/versions.rs`: offered only on a dataset of the
  person's, listed with what the backup keeps, saved as a copy named by
  its moment, restored and the restore undone in one step, Restore
  withheld from a folder and from a file the trash does not take and why
  said, a folder's version browsed and copies of its files saved, the
  question before deleting for good, the dialog's tree in English and
  German), the
  thumbnails -- made through the decode helper's protocol by its
  stand-in, the test program itself started under the helper's name
  (`atomos_desktop_testkit::decode_helper`) --, the settings, the
  translations and the command line; reference pictures and accessibility trees under
  `tests/golden/<topic>/` -- and the translations test.

## 7. Translations

- Upstream's domain `nautilus`: 124 catalogues in `po/`, 124 languages in
  `po/LINGUAS`.
- The port's domain is `atomos-files`, its 124 catalogues imported from
  upstream. Its template is made by `tests/translations.rs` from the
  interface definitions, the program's `messages.rs`, the model's
  messages, the kit's messages, the desktop entry, the metainfo and the
  schema; each catalogue takes upstream's translations by context and
  identifier (R9.4).
- Messages that go with what is not ported -- bookmarks, the
  network view, properties, batch rename, compression and extraction,
  the conflict dialog, Preferences, search filters, the D-Bus services,
  the portal, the extensions -- are not in the template.
- The messages new in the port -- among them "_Restore From Trash",
  "_Star" and "_Unstar" with access keys of their own, the search's
  incomplete banner, the column title "Location" and the kit's messages --
  are translated in every language of `po/LINGUAS`, as R9.5 says, which
  the translations test holds.

## 8. What is dropped, and why

Deferred to later parts of roadmap row M22.23, or to the rows named:

| Not in this slice | Where it goes |
|---|---|
| Disk usage (baobab), a view of Files | M22.321 ([decision 0296](../../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), 2026-12-24) |
| The read-only parts of Disks: drives, partitions, SMART | not Files': the Disks app, M22.323 to M22.327 (decision 0296) |
| Archives opened as folders, Extract, Compress | the desktop-unification rows (M12.32) |
| Writing an image to a drive; burning CD, DVD and Blu-ray; a bootable stick from a Windows ISO | M12.38, M12.42, M12.43 |
| Zoom (the Icon Size row, Ctrl+plus and Ctrl+minus) | M22.23, later slices |
| Bookmarks, Other Locations and the network view, cloud accounts | M22.23, later slices |
| Unmount, eject, drives not yet mounted | M22.23, through the media service's interface, the same methods Disks calls (M22.323); they stay Files' (decision 0296); whether the service's back end is udisks or atomos's own mounter is open with the owner (Q-637 against D-20261223-1107) |
| The conflict dialog: Replace, Merge, Skip, apply to all | M22.23, later slices (D8) |
| The thumbnail disk cache (`$XDG_CACHE_HOME/thumbnails/`) | M22.23, later slices (D11) |
| glycin's loaders for formats beyond PNG and JPEG | with M22.27 (D11) |
| Quick preview on the space bar, in its own sandboxed process | M22.23, later slices |
| Relative date words ("Today", "Yesterday", "3 days ago") through ICU | M22.23, later slices (D9) |

Dropped:

| Dropped | Why |
|---|---|
| gvfs and its back ends (SMB, SFTP, MTP, Google Drive) | the row: no gvfs network back ends |
| The indexer (TinySPARQL, localsearch): full-text search, Search Everywhere, the search filter popover, Recent by the indexer | the central search (decision 0205) is atomos's index: Files asks its names index, `atomos-search serve`, by its `Find` (M22.54); full-text search waits for its contents index (M22.51); Search Everywhere, the filter popover and Recent by an indexer are not ported |
| Tags beyond the star | the row: no tags |
| Extensions (`libnautilus-extension`, Python, scripts) | the row: no extensions; an app runs no plug-in (§3); in their place the actions apps declare in their desktop entries (section 3.9, decision 0329), with no code of theirs in Files |
| Open in Console's key, Ctrl+period (`view.current-directory-console`) | Open in Console is the Console's action on files (section 3.9, decision 0329), offered by the menus; a key of Files's would bind Files to one app's action, which an image may leave out with its app, and Files binds only its own (the coordinator's ruling, 2026-12-24) |
| `org.freedesktop.FileManager1`, `org.gnome.Nautilus.FileOperations2` | R14.2's GDBus amendment is pending. The Text Editor opened folders through `ShowFolders` and `ShowItems`, which nothing served; since 2026-12-29 (M22.739) it opens them with the app that opens folders, through GTK's file launcher, a file's folder without the file marked. Still owed, and a gap a person meets in a large folder: **Files opens a folder with a file selected, asked over Files's own interface** (the coordinator, 2026-12-29), so that the Text Editor's "Open in Files" on a file marks it -- no `--select` now (§5). Since 2026-12-30 (block openfolder) every app shows a folder or an item by the kit's `file_manager` (GTK's `open_containing_folder` refused by `ci/owners.tsv`); the callers that would mark an item: the Text Editor's folder pane (a file's row), its document properties (Open Folder) and the Archive Manager's properties (the archive); the folders the Console's Show in Files and the Archive Manager's Show the Files open need no mark. Files serves the interface by D-20261229-2306-3, built by the brief placenames |
| The file chooser portal's back end | the desktop's portal is another row's |
| The Shell search provider (`src/nautilus-shell-search-provider.c`) | since 2026-12-24 (searchserve) the desktop shell's one provider of file names, `org.gnome.Shell.SearchProvider2`, is the person's search service, `atomos-search serve` (M22.48), declared by a hidden desktop entry of its own, so that the desktop shell shows one section of files, not two; it hands opening to Files with `org.freedesktop.Application.ActivateAction` at `de.ts13.atomos.Files`: a result to the action `open-file` (a `file:` URI, read strictly -- of no host and nothing to resolve, its percent-encoding whatever the service writes, of a file beneath the home folder --, a folder opened in Files, any other file in its type's app by D-Bus activation; `src/launcher.rs`), `LaunchSearch` to the action `search` (the terms joined by a space, a window of the home folder searching for them) |
| The autorun helper (`nautilus-autorun-software`) | runs programs from media |
| Running a program by activation, "Run as a Program" | F3, D13 |
| `--quit`, `--select`, `--new-window`, the hidden options | §5 |
| The Mallard help (`docs/`), the Devel icon, the screenshots | the manual's page replaces the help (R23.11) |

## 9. Improvement list

Legend: **F** = fixed without asking (a bug; no visible design change),
**D** = a person would see it; upstream's behaviour is kept, or the port's
named, until it is decided -- each a decision for the owner. Numbers in
brackets are upstream issues.

### 9.1 Security

1. **F** Emptying the trash followed links an attacker could plant: a
   crafted removable medium made upstream delete files elsewhere
   (CVE-2026-111802, fixed by !2179 on removable devices). Port: `Trash`,
   `files/` and `info/` are opened through no link, and every name in them
   is reached, read and removed from its folder's descriptor, a folder
   emptied name by name, through no link (`trash::empty`,
   `delete`), which the window's Empty Trash and Delete Permanently run.
2. **F** A copy follows what a name became meanwhile: every name of a copy
   or move is reached from its folder's open descriptor through no link,
   so a link swapped in during a copy is copied as a link, never what it
   names; the set-user-ID, set-group-ID and sticky bits, owners and
   extended attributes are not kept.
3. **F** Activating an executable binary runs it, its working folder the
   folder shown (`src/nautilus-mime-actions.c:1636-1662`, `LAUNCH`) [#443]:
   no file is ever run; an executable is opened with the app its type has,
   or said to have none (D13).
4. **F** An app is started as a child of Files with Files's environment
   (`g_app_info_launch`, `src/nautilus-program-choosing.c:198-230`): each
   app is asked to open the file by D-Bus activation and started by the
   bus through its own unit, no process of Files's, handed nothing of
   Files's environment but the activation token (§3.5, decision 0238).
5. **F** Thumbnails decode an image in the file manager's reach: upstream
   runs gnome-desktop's thumbnailers under bubblewrap and reads their
   output through glycin, its can-thumbnail check blocking on the main
   thread (#4017). Port: one decode helper per picture, handed the picture
   as a descriptor, confined before it reads a byte (§3.6); its answer
   bounded before it is read and its reader fuzzed; a helper past its five
   seconds is ended.
6. **F** A name appearing between the check and the act is replaced:
   upstream's validator judges the loaded model and GIO renames after a
   look. Port: a rename is `renameat2(2)` with `RENAME_NOREPLACE`, a new
   folder `mkdirat(2)`, a copy's name given by a rename that replaces
   nothing, so what appears meanwhile is never replaced (F7).

### 9.2 Correctness

7. **F** A copy cancelled, failed or cut off by a power loss leaves half a
   file under its final name, and a folder fills while it is copied: each
   file or folder named in a copy is written under a hidden name in the
   folder it goes to (`.atomos-files-<token>-<n>.partial`) and given its
   own name only once it is whole and on the disk -- one `syncfs(2)` a
   batch, each file's own `fsync(2)` on FUSE, the folder's names synced
   after. A cancel or an error removes the hidden copies; the data is
   copied by `copy_file_range(2)` in chunks of 8 MiB, the cancel flag read
   between them.
8. **F** A move across file systems removes the source before the copy is
   safe: the source is removed only once the copy has its name and that
   name is on the disk; a folder is never copied or moved into itself.
   Only what was copied is removed, each entry checked to be the one read:
   what came, changed or was replaced after its copy stays, as do the
   pipes, sockets and devices a copy passes over, and a folder holding any
   of them is kept (upstream deletes each file after its copy, and a
   folder only once empty).
9. **F** Undoing a move puts every file into the first file's folder
   [#828] (`src/nautilus-file-undo-operations.c:668-678`): each file goes
   back to the folder it came from, under its name there where that is
   free.
10. **F** Undoing a trash looks the trash through for an entry of the path
    deleted within two seconds of the time noted [#3086]
    (`src/nautilus-file-undo-operations.c:1752-1812`), and moves onto an
    existing file silently: the entry put in the trash is recorded and
    restored by itself, never over what is at its place; its information
    file is read again first, and an entry whose name the trash has given
    to another file since -- another place, another deletion date -- is
    refused, never restored in its stead.
11. **F** One operation can be undone [#2005]: a stack of the last 32
    (`undo::DEPTH`), a new record clearing what could be redone. An undo or
    redo stopped part way hands what it did to the other side, to be redone
    or undone; cancelled, it keeps what it did not reach, to be tried
    again; failed, it drops it, as upstream drops an undo that failed, so
    that one that can never succeed does not bar every older one. Undoing
    a new folder that holds files since asks first, as undoing a copy
    does.
12. **F** A search has no bound on its results and no end [#4141, #3452]:
    at most 10,000 hits, 30 seconds, and a bound on the folders it holds
    to walk next; a search cut short says so in a banner, where upstream
    gave no sign. **Amended 2026-12-29** (filesonsearch): the bound of 64
    folders deep is gone -- the index holds names at any depth, and a
    walk's depth is bounded by `PATH_MAX`, to which the walk holds every
    path it opens, as the kernel holds a path it resolves; the index's
    answer is bounded at 10,000 names too, and one cut short says so as
    the walk's does. **Amended 2027-01-01** (searchsaid; clarity round 57,
    root S): the search's outcome, one for the walk and the index
    (`search::Outcome` of the model), says how many it found, what ended
    it or cut it short, told apart, and the folders beneath it that could
    not be read, each in its own sentence; "No Results Found" only for a
    search Files knows searched everything: one through the index that
    found nothing says that the index may have left out folders it could
    not read, until its answer names them (M22.834).
13. **F** Toggling hidden files reloads every folder and flashes the empty
    page [#164, #3758] (`src/nautilus-files-view.c:2478-2492`): hidden is
    a filter of the view's model, applied without a read.
14. **F** A folder's listing depends on the order the kernel lists it in,
    and is unbounded: a million entries at most, in the order of their
    names' bytes, so that what is returned is the same on every machine.
    **Amended 2027-01-01** (searchsaid; assurance round 16, finding 4): a
    folder listed to its bound says so in the banner over it, with the
    bound and which entries are listed -- those first by their names'
    bytes, not the view's order -- and so does the trash, listed to
    100,000 items.
15. **F** Sorting is not a total order: equal entries fall in any order
    [#4004]. Port: equal entries by name, two names that read alike by
    their bytes; folders first in every key, as GTK 4's default has it
    (!2164).
16. **F** (found in the port's location reader) A lone `~` typed in the
    entry names a folder `~` below the current one, where GIO's own
    `g_file_parse_name` takes it for home: it names home. Two leading
    slashes, which GLib keeps, are one: on Linux they are the root, and two
    spellings of one folder would be two locations.
17. **F** Every read of a folder, the trash, Recent, Starred or a search
    runs off the main thread (R12.4) and listens to the flag the next
    place, query or reload raises (R12.3); a result for a place no longer
    shown is dropped [#3067, #3374]. A folder shown is watched and read
    again 250 ms after its changes settle (R22.4) [#4029]; the read
    replaces every item, and each tab chooses its selection again by the
    files' paths, as upstream keeps its file objects selected: a file saved,
    copied in or restored beside the selection never takes it, the files an
    operation placed are selected once they are listed, and a tab sent to
    another place starts with nothing selected.
18. **F** A place that cannot be read is a modal dialog, then a jump to
    another place, and the view says "Folder is Empty" [#3528, #3831]
    (`src/nautilus-window-slot.c:1675-1785`): the view stays on the place
    and its status page says it could not be reached.
19. **F** Opening and searching keep a person waiting in silence: a read
    past a second shows "Loading…" or "Searching…", and what a search
    found so far is listed batch by batch, 64 hits a batch.
20. **F** Starring is lost where the indexer is not running or its
    database is rebuilt: starred files are a small file of Files's own,
    which follows a file moved or renamed, as upstream's tag manager does
    (D3).

### 9.3 Interface

21. **F** The validator's state persists after the dialog closes and its
    error is shown by colour alone [#3960, #4374]: the dialog is made anew
    each time, and an error marks the entry `AccessibleInvalidState` as
    well as with the `warning` style.
22. **F** Upstream's grid shows a search's hits without where they are
    [#3292]: the list's Location column and the narrow list's line under
    each name show the folder of each item in a search, Recent, Starred
    and the trash.
23. **F** Every icon button carries a tooltip and an accessible label
    (rules §11).
24. **F** Progress is upstream's own indicator, toasts and dialogs: the
    kit's operations indicator, the same in every app (R23.5, decision
    0140).
25. **F** A star stays where its file was renamed or moved from: Files
    carries it with the file, through undo and redo too
    (`nautilus_tag_manager_update_moved_uris`); only what lies below the
    home folder is offered a star.
26. **F** A `.hidden` that is a pipe, or a link, holds a listing or
    follows the link: it is opened without following a link and without
    waiting, and read only where it is a regular file (a departure from
    GIO, which follows the link).
27. **F** Emptying the trash removes the information file of a file another
    program is putting in it at that moment: each file goes with its own
    information file only; an emptying stopped short leaves what was put
    in the trash undoable.

### 9.4 For a decision

Each keeps upstream's behaviour, or is what the port does now, until it is
decided.

| # | Item | Upstream | Port now | Recommendation |
|---|---|---|---|---|
| D1 | New Folder button | at the header's end, shown only in the file chooser (`nautilus-toolbar.blp:106-112`) | at the content header's start (R23.1's creation actions), hidden below 400sp | keep the port's |
| D2 | Rename | a popover at the item, its entry 30 to 50 characters wide [#46, #2962] | an `AdwDialog` shared with New Folder: GTK's list views give no item's place to point a popover at | keep the dialog |
| D3 | Where starred files are kept | TinySPARQL | `$XDG_DATA_HOME/atomos-files/starred`, one URI a line | keep the file; no indexer |
| D4 | A file on another file system than the home trash | its own file system's `.Trash-$uid`, or "can't be put in the trash. Do you want to delete it immediately?" | its own file system's `.Trash/$uid` or `.Trash-$uid` (`atomos-trash`, 2026-12-26); on a file system of the system's own, refused with a reason of its own | built; never an offer to delete at once |
| D5 | Several files of one app | one launch with all files (`%F`/`%U`), grouped per app (`src/nautilus-mime-actions.c:1514-1626`); more than five asks "Are you sure you want to open all files?" | one `Open` a file | group per app as upstream, one `Open` with every file of the app; ask above five |
| D6 | Accents in search | case folded, accents not: a plain "e" finds an "e" with an acute accent, but not the other way round [#2264]; NFD's canonical order made `\u{e8}` miss a name where a mark of a lower class follows it | both sides folded by the desktop's one folding (`atomos_matching::folded`, decision 0205), each character on its own: case and accents aside either way round, and a name holds its text folded whatever follows it; words parted at any white space, the ideographic space too, where upstream parts them at the ASCII space alone (2026-12-22) | decided by decision 0205 |
| D7 | Search across file systems | in its default mode, enters any folder not on a remote file system | the walk enters no folder on another mount (`statx`'s mount identifier, by the descriptor walk): a search of a folder outside the home does not walk a disk mounted below it; within the home the index answers, which holds the person's granted datasets beside the home's own mount and no other (decision 0205, 6.) | keep the port's |
| D8 | A name taken where a file is copied or moved | the conflict dialog: Replace (the default since !2147), Merge, Skip, Rename [#603] | keeps both, the newcomer named `name (2).ext`; nothing replaced | the dialog in a later slice, Keep Both its default |
| D9 | Dates | ICU's relative words ("Today", "Yesterday", "3 days ago") and `date-time-format` | GLib's locale formats: the time today, day and month this year, the date before | ICU's words in a later slice |
| D10 | A folder's Size | its item count ("%'u items") | empty; a size sort orders folders by name | the count in a later slice |
| D11 | Thumbnails | every type a thumbnailer serves, cached in `$XDG_CACHE_HOME/thumbnails/` at a size by the monitors' scale | PNG and JPEG, at the monitors' scale's size, made again each time a folder is shown | the disk cache and glycin's formats (M22.27) |
| D12 | Typing in a view | starts a search (!2176) [#1157 asks type-ahead] | the same | keep; type-ahead is #1157's open question |
| D13 | Executables | text opens in its app, a binary is run, "Run as a Program" runs in a terminal | nothing is run | never run by activation; an explicit Run with its folder shown, if ever |
| D14 | The Undo and Redo items | name what they undo ("_Undo Move 3 items") | "_Undo", "_Redo"; the operation is named in the indicator | name them, as upstream |
| D15 | The sorts of the trash, Recent and search | by date trashed, recency and relevance, forced | the View Options' sort, as in a folder | upstream's forced sorts |
| D16 | The sidebar's person's folders | Home, Recent, Starred, (Desktop), Network, Trash, then bookmarks, which hold the person's folders | Home, Recent, Starred, the person's folders as fixed items, Trash, then drives | bookmarks, a later row of the port |
| D17 | Undoing a copy | deletes the copies for good after "Permanently Delete…?" [#4219] | asks as upstream asks, then deletes them for good; declined, the copy stays to be undone | kept |
| D18 | Restoring from the trash | undoable ("_Undo Restore From Trash") [#2526 asks a toast] | not recorded in the history | record it, with a toast naming where it went |
| D19 | Where a search's names come from | the loaded folder, the indexer and the crawler together, their hits merged and ranked by relevance | the central search's names index where it holds the folder -- beneath the home, not held closed -- asked by `Find` with Show Hidden Files' state, the index's names listed and the folders it holds closed beneath the folder (`.git`, `node_modules`, a tagged cache) walked, on the folder's own mount; a kept index answers at once, what changed since the last session found once the walk at the start has swapped in; the descriptor walk (`atomos-tree-walk`) where the index does not hold the folder, on the search's worker thread alone; the service not reached: the search ends saying that nothing was searched, and the journal says why (`files-index-not-asked`), no walk in its place; no relevance, as the views never sorted by it (D15); what is hidden -- a dot name, a backup's `~`, a `.hidden` list's name -- is Files' own filter of what either finds | decided (filesonsearch, archreview-r24 R24-5, clarity r36 A36-3) |

### 9.5 Against the rulebook's later rules

| Rule | State |
|---|---|
| R16.3, R22.9 budgets | not measured yet: to be measured against GNOME Files as the Calculator's were |
| R20.3, R22.12 fluidity | no fluidity harness exists yet |
| R22.14, R22.15 sandbox | the decode helper that makes a thumbnail is confined by decision 0139's layers; Files itself waits for M22.3 |

## 10. Interaction review

The window held to the rulebook's §23 and to upstream main's layout at
`a471b1be`, as built in this slice. The test kit's checks
(`menu::violations`, `keys::violations`, `layout::fits`,
`operations::violations`, `location::violations`, `sidebar::violations`)
are the window tests' to hold.

| Topic | Now | Against §23 |
|---|---|---|
| Header bar | the content's header: start, the sidebar's toggle, Back, Forward and New Folder; centre, the kit's path bar; end, from the outside in, the primary menu and the operations indicator (both only while the sidebar is hidden), the View Options and the view button. The sidebar's header holds "Files" and the primary menu, its bottom the indicator | kept (R23.1). **Departure** from upstream: New Folder is shown, at the start (D1); upstream's "Search Current Folder" toggle is the path bar's search |
| Sidebar | the kit's K9 sidebar: Home, Recent, Starred, the person's folders, Trash; then the drives mounted; the place shown selected; collapsed and in its page mode below 600sp | kept (R2.3, R23.1, R23.7). **Departure**: the person's folders as fixed items (D16), and no bookmarks yet |
| Primary menu | New Window, New Tab, Show All Tabs · Undo, Redo · at the narrowest width alone View Options, a command opening their menu · the kit's Keyboard Shortcuts, Help, About Files: three groups, eight items, four groups and nine at the narrowest, every item with an access key, no Quit, no setting | kept (R23.2). **Departure**: no Preferences (nothing to set yet, R23.10) |
| Keys | one table (`src/keys.rs`) of the kit's type, the kit's common keys in it, F10 GTK's; the view's keys bound to the views alone | kept (R7.3, R23.9). **Departure**: F10 opens the primary menu, where upstream's opens the Current Folder Menu |
| Breakpoints | `720sp` the list's columns fold into a line under the name; `600sp` the sidebar collapses; `400sp` Back, Forward, New Folder and the view button go, their keys staying, and the View Options' button into the primary menu; 360 x 294 the smallest size | kept (R23.7) at 360 x 294 and at the breakpoints. **Departure** (measured 2026-12-24, block filesgrid, in the window tests' headless display): the window takes no width from 401 to 501 pixels, where the content's header asks 502 (the path bar's 96, the header's seven 34-pixel buttons, four of which -- Back, Forward, New Folder and the view button -- the compact breakpoint hides only at 400sp and below, the window's controls, 108 there, and the room between and around them; on the desktop, where a close button alone shows, about 401 to 429 by the same sum, not measured), nor from 601 to 641, where the sidebar beside the content asks 642; libadwaita draws it wider than it is given and warns. And two warnings of the same kind at widths it takes: the kit's sidebar, hidden, is measured at width 0 ("Trying to measure AtomosKitSidebar / GtkRevealer for width of 0") as the window narrows from 890 to 360, and a toast's label narrower than it needs (width 324, beside the Copy and Move operations). M22.397 mends the two spans and both warnings and widens the grid's width sweep (`tests/window/grid.rs`) to every width. Upstream's single breakpoint at 682sp and its bottom action bar are the desktop's three widths |
| Search | the path bar's: Ctrl+F or typing in a view; Escape returns the crumbs; a banner saying what a search left out, in its own sentence a state; "No Results Found" where it searched everything and found nothing, else the page says what it left out | kept (R23.4, R23.6) |
| View options | the kit's View Options: upstream's six sorts and Show Hidden Files; the view button beside them, upstream's split button's own half | kept (R23.4). Zoom, Visible Columns and Captions wait for their slice |
| Long work | every operation a kit `Operation`, in the indicator with its progress and Cancel, running on when its window closes; trash said in a toast with Undo | kept (R23.5, decision 0140). Not built: upstream's "Open Folder" toast after a copy or move |
| Empty state | a status page per place: folder, trash, Starred, Recent, search, and a place that could not be read | kept (R23.6) |
| Help | F1 and the menu's Help open `desktop/files` of the manual installed on the machine | kept (R23.11) |
| About | the kit's dialog: GNOME Files 52.alpha, "© 1999–2026 The Files Authors", The GNOME Project as its developers, as its about dialog lists them (`src/nautilus-window.c:1680-1720`), GPL-3.0-or-later; no library of its own beside the desktop's, its thumbnails' pictures decoded by the decode helper (decisions 0235 and 0247) | kept (R23.12) |
| Preferences | none in this slice | kept (R23.10) |
| Window state | the window's place and size the compositor's (decision 0361); whether the sidebar shows written as it is changed by hand on a wide window | kept (R23.13, R8.3) |
| Tabs | a window's places in tabs (§3.11): Ctrl+T, Shift+Ctrl+T, Ctrl+W the tab and the window with its last, Ctrl+Page Up and Down, Alt+1 to Alt+9; below 600sp the tab button, with two tabs or more, and the overview; the tab menu Move to New Window · Close Other Tabs, Close | kept (R23.3, R7.1). Not kept across runs, as upstream's are not (M22.388) |
