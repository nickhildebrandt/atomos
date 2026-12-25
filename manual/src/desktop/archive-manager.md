---
type: reference
area: desktop
offscreen: [The formats, From a terminal]
---

# Archive Manager

Archive Manager opens archives, shows what they hold, extracts their files,
and makes and changes archives. It is File Roller 44.8, GNOME's app for
archives, rewritten in Rust. Where File Roller ran other programs for each
format, Archive Manager reads and writes every format it knows itself, so
it serves the same formats on every machine.

{{#picture archive-manager-archive}}

Like every app of the desktop, Archive Manager takes its light or dark
style from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture archive-manager-dark}}

## The formats

| Format | Extensions | What Archive Manager does |
| --- | --- | --- |
| tar | `.tar` | Reads and writes |
| tar, compressed with gzip, bzip2, xz, LZMA or Zstandard | `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.tar.lzma`, `.tzma`, `.tar.zst`, `.tzst` | Reads and writes |
| ZIP, and the comic books made of it | `.zip`, `.cbz` | Reads and writes |
| EPUB books, Android packages and Java archives, which are ZIP files | `.epub`, `.apk`, `.jar`, `.ear`, `.war` | Reads and extracts, and does not change them |
| One compressed file | `.gz`, `.bz2`, `.xz`, `.lzma`, `.zst` | Reads and writes |

An archive is recognised by its content, not by its name, so a ZIP file
named `.dat` opens as the ZIP it is. Archive Manager does not serve 7z,
RAR, ISO images, cpio, Debian and RPM packages or other formats, nor
encrypted archives or archives split into volumes.

## The window

With no archive open, the window shows **Open** and **New Archive**, and a
header bar with the main menu.

{{#picture archive-manager-empty}}

With an archive open, the window has two parts, as a file manager has:

- The **sidebar** on the left shows the archive's folders as a tree. Its
  header holds the main menu, and its bottom shows the work in progress
  (see [Long work](#long-work-and-closing-the-window)).
- The **list** on the right shows the files of the folder you are in. Over
  it, the header bar holds, from the left, the button that shows or hides
  the sidebar, **Back** and **Forward**, **Extract** and the add button. In
  its middle is the **path bar**, which names the folder you are in, from
  the archive's name down; each of its parts opens that folder, and the
  **Search** button follows it. At the header bar's right end are the
  **View Options** and, while the sidebar is hidden, the main menu and the
  work in progress, which then have no other place.

A narrow window rearranges itself, so that the same window works beside
another one or on a phone's screen:

- Narrower than about 720 pixels, the list shows the names alone, and the
  size, type and date of each file in a line under its name, after the
  folder it is in where the list shows files of several folders.
- Narrower than about 600 pixels, the sidebar hides and opens over the
  list when you ask for it, and **Back** and **Forward** leave the header
  bar; Alt+Left and Alt+Right still go back and forward.
- Narrower than about 400 pixels, **Extract** shows its icon alone, and
  the add button and the sidebar's button leave the header bar; Ctrl++
  still adds files, and F9 or **Show Sidebar** in the View Options shows
  the sidebar.

{{#picture archive-manager-narrowest}}

The widths are counted in units that grow with the text size you set, so
that large text moves them.

## Open an archive

Press **Open** or Ctrl+O, choose the archive, and its contents appear as
folders, which you open as in a file manager. A window shows one archive:
opening another while one is shown opens a new window. Alt+Up goes up a
folder, and Alt+Home to the archive's top. Ctrl+L turns the path bar into
a text field, where you type the folder to go to, such as `docs/guide`;
Escape returns the path bar. The sidebar shows the same folders as a
tree; F9 shows or hides it.

To look at one file, open it from the list: Archive Manager extracts it
into a folder of its own and opens it with the app the system has for its
type, or, with **Open With**, in another app. A change you make to that
copy does not go back into the archive: extract the file, change it, and add it
again.

**Properties**, or Alt+Enter, shows the archive's location, type, sizes,
compression ratio and number of files. **Test Integrity** reads every file
of the archive through to its end and says the first error it finds, or
that it found none.

{{#picture archive-manager-properties}}

## Search an archive

Press Ctrl+F, or start typing while the list has the focus, and the path
bar becomes a search field. The list then shows the files whose names
contain what you type, in the folder you are in and every folder below it,
whatever the case of the letters, each with the folder it is in. In the
view of all files, the search covers the whole archive. Escape ends the
search and returns the path bar and the folder.

{{#picture archive-manager-search}}

The search is the path bar's because both answer the same question, where
a file is: a file manager searches the same way, so an archive is searched
as a folder is.

## Choose what the list shows

The **View Options** button, at the right of the header bar, holds how the
list shows the archive:

- **Sort by Name**, **Size**, **Type** or **Modification Date**, and
  **Reversed Order**. Clicking a column's heading sorts too. Folders always
  come first.
- **View All Files**, or Ctrl+1, lists every file of the archive with the
  folder it is in. **View as a Folder**, or Ctrl+2, shows one folder at a
  time.
- **Show Hidden Files**, or Ctrl+H, lists the files and folders whose
  names start with a dot. It is on at first: whatever an archive holds is
  what gets extracted, so Archive Manager shows all of it. Turned off, the
  list, the sidebar and the search leave those names out.
- **Show Sidebar**, or F9, shows the archive's folders beside the list.

{{#picture archive-manager-all-files}}

Archive Manager remembers these choices, and shows the next archive the
same way.

Hidden files are hidden because of a convention of Linux and the other
Unix systems: a name that starts with a dot, such as `.git` or `.config`,
marks a file that programs keep for themselves, such as a version
history, settings or caches, not a file a person made. An archive of a
home folder or of a project holds many of them. A file manager hides them
by the same rule, so an archive's folder shows what the same folder shows
on the disk. Hidden is not left out: a hidden file is still in the
archive, **Properties** counts it, and extracting all files, or a folder
that holds it, extracts it too.

## Extract files

Press **Extract**, or Ctrl+E. The dialog chooses:

- The destination, at first the folder the archive is in.
- What is extracted: all files, the files selected in the list, or the
  files whose names match a pattern.
- **Keep directory structure**, which keeps each file in its folders, or
  puts every file straight into the destination.
- **Do not overwrite newer files**, which keeps a file in the destination
  that is newer than the archive's.

{{#picture archive-manager-extract}}

Where a file of the same name is in the destination already, Archive
Manager asks before it writes anything, and offers **Skip**, **Replace**,
**Replace All** and **Replace Nothing**. When it is done, a message at the
bottom of the window says so, and its **Show the Files** button opens the
destination.

Each file is written under a hidden name in its folder, beginning with
`.atomos-extract-`, and takes its own name only once all of it is written.
An extraction that fails, that you stop, or that ends with the computer's
power never leaves a cut-off file under a name that looks complete; a file
it replaces stays as it was until the new one is whole and on the disk,
and takes its place in one step. A hidden file that a stopped Archive
Manager could not remove is removed the next time it starts.

## Make and change an archive

Press **New Archive**, or Ctrl+N, and give its name, its type by its
extension and its folder. Then add files with **Add Files** or Ctrl++, or
folders with **Add Folders**, from the add button in the header bar.

{{#picture archive-manager-new-archive}}

Where Archive Manager can change the archive, you can also:

- Rename a file or a folder with **Rename** or F2.
- Delete files with **Delete** or the Delete key: all, the selected ones,
  or those matching a pattern.
- Save it under another name with **Save As**, or Shift+Ctrl+S; the
  extension you type chooses the type, so this also converts an archive
  from one format to another. A message at the bottom of the window says
  when the new archive is written, and its **Open the Archive** button
  opens it.

{{#picture archive-manager-rename}}

{{#picture archive-manager-delete}}

A change writes a new archive beside the old one, under a hidden name
beginning with `.atomos-archive-`, and puts it in the old one's place only
once all of it is written and on the disk. A change that fails, that you
stop, or that ends with the computer's power leaves the archive as it was,
never half-written.

## Long work and closing the window

Work on a large archive takes time: opening it, testing it, extracting,
adding, deleting, renaming, saving. Every app of the atomos Desktop shows
such work in one place, the **operations indicator**:

- With the sidebar shown, the indicator is at the sidebar's bottom and
  lists the first three operations by name, with a small pie that fills
  as each goes on. With the sidebar hidden, or with no archive open, it is
  a button with one pie of all the work, in the header bar beside the main
  menu.
- The pie of all the work counts each operation by its size, so that a
  large extraction weighs more than a small one beside it.
- Press it to see every operation, with what it is doing now and a
  **Cancel** button each. A file being written when you cancel is removed,
  and an archive being changed stays as it was.
- An operation appears once it has run for a second, so that short work
  never flickers past, and stays three seconds after it ends, saying
  whether it finished or was cancelled, or why it failed.

{{#picture archive-manager-operations}}

The window never freezes while work runs: you can scroll, look around and
open the menus, and the commands that act on the archive wait until its
work has ended. Nothing the work does brings the window to the front.

Closing a window does not undo what you asked it to do. Work that writes
your files (extracting, adding, deleting, renaming, saving under another
name) goes on to its end after the window is closed: you asked for those
files, and stopping half way would throw away the time spent and leave
nothing usable, as a change stopped half way leaves the archive as it was.
Work that only serves what the window shows (opening and reading an
archive, testing it, opening a file from it) stops with the window,
because nobody is left to see its result. This is how a file manager
treats copying, too.

Closing the last window of Archive Manager while work that writes runs
asks first, as every app of the atomos Desktop does. The question lists
that work with its progress and offers three answers:

- **Keep Running**, the default: the window closes and the work goes on
  to its end.
- **Cancel Operations**: all the work stops, and the window closes.
- **Back**, or Escape: the window stays open.

{{#picture archive-manager-closing-question}}

If the work ends while the question is shown, there is nothing left to
ask, and the window closes -- unless new work that writes started in the
meantime, which the question then names. With another Archive Manager
window open, or with only work that reads running, the window closes
without asking; work that only reads, such as listing an archive, stops
once no Archive Manager window is left, as nobody is left to see it.

While any work runs, Archive Manager keeps running even with no window
open. While work that writes runs, it asks the session to hold off its
end and the machine's sleep, the standard way every GTK app asks: where
the session does, logging off or shutting down says that operations are
running, and the machine does not suspend by itself, so that no change is
cut short unawares. The atomos Desktop's own session does not hold such
requests yet; until it does, they hold nothing. Closing a laptop's lid
still suspends it. When the last of the work that writes ends while no
window of Archive Manager is open, one notification says so: for one
operation, its name and how it ended, a failure in words; for several,
how many ended.

Quitting is not closing. Ctrl+Q closes every window, asking first over
the last one as closing does; work that only reads is cancelled.

## How it keeps extraction safe

An archive is data from anyone, and the names in it are chosen by whoever
made it. A name such as `../../.bashrc`, or a symbolic link in the archive
followed by a file stored under it, would write outside the folder you
chose: this is directory traversal, the cause of a long line of security
flaws in archive tools, File Roller's among them. Archive Manager is built
so that no name can do it:

- A name that climbs out of the archive, with a `..` in it, is refused
  when the archive is read, never extracted, and a bar over the list says
  how many names were refused. A leading `/` is dropped, as tar drops it.
- Extraction opens every folder on the way to a file one at a time, from
  the destination, through the kernel's `openat2` with
  `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`. No symbolic link is
  followed, neither one the archive made a moment ago nor one that was in
  the destination before, so nothing is written outside the destination.
  Symbolic links are made after every file, and a hard link only to a file
  the same extraction made.
- A file is never extracted with the set-user-ID, set-group-ID or sticky
  bits, and your umask applies; owners are not restored.
- The sizes the archive declares are compared with the free space before
  anything is written, a file that holds more than its header says is cut
  at the header's size, and the number of files, the length of names, the
  depth of folders and the memory a decompressor takes are bounded.
- A file that is a symbolic link is not opened from the list: Archive
  Manager says to extract it to see where it points, because opening it
  would open whatever file it names.

{{#picture archive-manager-refused}}

One caveat remains. A symbolic link the archive holds is made as it is,
even where it points outside the destination: Archive Manager never
follows it, but another program that opens it later does. Look at what
links an archive from an unknown source holds before you use what it
extracted.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+N | Makes a new archive |
| Ctrl+O | Opens an archive |
| Ctrl+E | Extracts files from the archive |
| Ctrl++ | Adds files to the archive |
| Shift+Ctrl+S | Saves the archive under another name |
| Alt+Enter | Shows the archive's properties |
| F2 | Renames a file or a folder in the archive |
| F9 | Shows or hides the sidebar |
| Ctrl+1 | Lists every file |
| Ctrl+2 | Shows one folder at a time |
| Ctrl+R | Reads the archive again |
| Ctrl+H | Shows or hides hidden files |
| Ctrl+L | Lets you type the folder to go to |
| Alt+Left | Goes back |
| Alt+Right | Goes forward |
| Alt+Up | Goes up a folder |
| Alt+Home | Goes to the archive's top |
| Ctrl+F | Searches the folder and the folders below it |
| Ctrl+A | Selects every file |
| Shift+Ctrl+A | Selects none |
| Delete | Deletes the selected files from the archive |
| Escape | Ends the search, or the typing of a folder |

{{#picture archive-manager-shortcuts}}

Archive Manager has no Preferences: it remembers the choices of its
dialogs and its views by itself.

## From a terminal

`atomos-archive-manager` takes File Roller's options, for scripts and file
managers:

| Option | What it does |
| --- | --- |
| `--add-to=ARCHIVE` | Adds the files to the archive, made where missing, and ends |
| `--add` | Adds the files, asking for the archive's name, and ends |
| `--extract-to=FOLDER` | Extracts the archives into the folder and ends |
| `--extract` | Extracts the archives, asking for the destination, and ends |
| `--extract-here` | Extracts each archive beside itself, into a new folder named after it where it holds more than one item at its top, and ends |
| `--default-dir=FOLDER` | The folder `--add` and `--extract` start in |
| `--force` | Makes the destination folder without asking |
| `--notify` | Sends a notification when the work is done |
