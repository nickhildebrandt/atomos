---
type: reference
area: desktop
---

# Archive Manager

Archive Manager opens archives, shows what they hold, extracts their files,
and makes and changes archives. It is File Roller 44.8, GNOME's app for
archives, rewritten in Rust. Where File Roller ran other programs for each
format, Archive Manager reads and writes every format it knows itself, so
it serves the same formats on every machine.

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

## Open an archive

Press **Open** or Ctrl+O, choose the archive, and its contents appear as
folders, which you open as in a file manager. The location bar over the
list goes back, forward, up and to the archive's top, and Ctrl+L puts the
focus in it to type a path. **View All Files**, or Ctrl+1, lists every file
with the folder it is in; **View as a Folder**, or Ctrl+2, shows one folder
at a time. **Sidebar**, or F9, shows the archive's folders as a tree beside
the list. Ctrl+F shows a search bar that filters the list by name.

To look at one file, open it from the list: Archive Manager extracts it
into a folder of its own and opens it with the app the system has for its
type, or, with **Open With**, in another app. A change you make to that
copy does not go back into the archive: extract the file, change it, and add it
again.

**Properties**, or Alt+Enter, shows the archive's location, type, sizes,
compression ratio and number of files. **Test Integrity** reads every file
of the archive through to its end and says the first error it finds, or
that it found none.

## Extract files

Press **Extract**, or Ctrl+E. The dialog chooses:

- The destination, at first the folder the archive is in.
- What is extracted: all files, the files selected in the list, or the
  files whose names match a pattern.
- **Keep directory structure**, which keeps each file in its folders, or
  puts every file straight into the destination.
- **Do not overwrite newer files**, which keeps a file in the destination
  that is newer than the archive's.

Where a file of the same name is in the destination already, Archive
Manager asks before it writes anything, and offers **Skip**, **Replace**,
**Replace All** and **Replace Nothing**. When it is done, **Show the
Files** opens the destination.

## Make and change an archive

Press **New Archive**, or Ctrl+N, and give its name, its type by its
extension and its folder. Then add files with **Add Files** or Ctrl++, or
folders with **Add Folders**, from the add button in the header bar.

Where Archive Manager can change the archive, you can also:

- Rename a file or a folder with **Rename** or F2.
- Delete files with **Delete** or the Delete key: all, the selected ones,
  or those matching a pattern.
- Save it under another name with **Save As**, or Shift+Ctrl+S; the
  extension you type chooses the type, so this also converts an archive
  from one format to another.

A change writes a new archive beside the old one and puts it in the old
one's place only once all of it is written and on the disk. A change that
fails or that you stop leaves the archive as it was, never half-written.

Work on a large archive runs with a progress bar, and **Cancel**, or Escape,
ends it. A file being written when you stop is removed.

## How it keeps extraction safe

An archive is data from anyone, and the names in it are chosen by whoever
made it. A name such as `../../.bashrc`, or a symbolic link in the archive
followed by a file stored under it, would write outside the folder you
chose: this is directory traversal, the cause of a long line of security
flaws in archive tools, File Roller's among them. Archive Manager is built
so that no name can do it:

- A name that climbs out of the archive, with a `..` in it, is refused
  when the archive is read, never extracted, and a bar over the list says
  which names were refused. A leading `/` is dropped, as tar drops it.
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
| Ctrl+L | Puts the focus in the location |
| Alt+Left | Goes back |
| Alt+Right | Goes forward |
| Alt+Up | Goes up a folder |
| Alt+Home | Goes to the archive's top |
| Ctrl+F | Filters the list by name |
| Ctrl+A | Selects every file |
| Shift+Ctrl+A | Selects none |
| Delete | Deletes the selected files from the archive |
| Escape | Stops the work in progress |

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
