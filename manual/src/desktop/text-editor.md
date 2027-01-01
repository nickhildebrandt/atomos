---
type: reference
area: desktop
offscreen: [Settings that come with the file, Keys, What it does not do yet, From a terminal]
awaiting:
  Print: M22.44
---

# Text Editor

Text Editor edits plain text: notes, configuration files and program
code, with each document in a tab of its own. It highlights the syntax of
code, finds and replaces, and keeps your unsaved changes safe from one
start to the next. It is GNOME Text Editor 51.0, rewritten in Rust.

{{#picture text-editor-window}}

## Open and make documents

- **New document**, Ctrl+T, opens an empty document in a new tab.
- The open button at the left of the header bar lists the documents you
  opened lately, newest first, with a search field, which Ctrl+K opens;
  **Browse**, or Ctrl+O, chooses any file. A file already open is shown
  in its tab rather than opened twice.
- **New Window**, Ctrl+N, opens another window. A tab moves to a window of
  its own with Shift+Ctrl+N, or by its menu.

Each tab shows the document's name, and a mark where it has unsaved
changes. In a narrow window the tabs give way to a button that counts
them and shows them all as a grid. Ctrl+Page Down and Ctrl+Page Up go to the next and the previous
tab, Alt+1 to Alt+9 go to a tab by its number, and Shift+Ctrl+Page Down and
Shift+Ctrl+Page Up move the tab. Ctrl+W closes the tab, and Shift+Ctrl+T
opens the tab closed last again.

{{#picture text-editor-tabs}}

{{#picture text-editor-tab-button}}

## Save, and what is kept

Ctrl+S saves the document; a new document asks where. **Save As**, or
Shift+Ctrl+S, saves it under another name. **Discard Changes** in the main
menu reads the file again, without your changes.

Unsaved text is kept automatically until you save or delete it: Text
Editor keeps every document with unsaved changes as a draft, written
within two seconds of every change, also while you go on typing, in
`~/.local/state/atomos/text-editor/drafts`, readable by you alone. If a
draft cannot be written -- the disk is full, say -- a bar over the text
says so, and Text Editor tries again until it can. If you have no place to
keep drafts in -- no home folder, say -- Text Editor still starts, and the
same bar says that the changes are not kept, and why. A restored draft's
bar says when it was last changed, and the properties of a draft say
**Not saved yet**. With **Save Automatically** on in Preferences, a
document that has a file is also saved to it two seconds after you stop
typing, and when you leave its window, as long as you could save it
yourself without the administrator's password and no bar over the text or
question about it waits for your answer; after a save that failed, it
saves itself again once you have saved it yourself. With **Restore
Session** on in Preferences, as it is at first, quitting keeps the open
windows and documents, drafts included, and the next start shows them as
you left them; with it off, the drafts are kept all the same and listed
under **Open**. Closing a tab or a window with unsaved changes asks
whether to save them; closing the last window keeps it open, and says
why, if Text Editor cannot write down what it keeps.

A draft whose document is not open is listed in the **Open** popover.
Its row says when it was last changed. Removing it there, **Delete
Draft**, asks first and says that its text is lost; **Remove From List**
only takes a file off the list. **Clear History**
removes the recent files from the list and keeps the drafts.

{{#picture text-editor-save-changes}}

When another program changes a file you have open, a bar over the text
says so and offers to read it again. Save then writes nothing over the
other program's change: the bar says that your changes were not saved and
offers **Save a Copy**, which keeps them under a name you choose, and
**Save As** to the file's own name writes them over the change. Text
Editor tells such a change by the file's time, its size and which file on
the disk it is, so two changes still escape it: a program that writes the
file again in its place, keeping its size and setting its time back, and a
change made in the moment between Text Editor's look at the file and its
save. A document restored from its draft is compared with the file as you
last opened or saved it, so a change made while Text Editor was closed is
said the same way.

## Find and replace

Ctrl+F opens the search bar, and Ctrl+H the bar with the replacement
field. The search field says how many matches there are; Ctrl+G and Enter
go to the next, Shift+Ctrl+G and Shift+Enter to the previous, and Escape
closes the bar. Its options match case, match whole words only, or read
the search as a regular expression. Ctrl+I goes to a line by its number.

{{#picture text-editor-search}}

## The document's properties

**Document Properties** in the header bar, or Alt+Return, opens a panel
beside the text with the file's name and location, and settings of this
document alone:

- **Document Type**, which chooses the syntax highlighting.
- **Reopen With Encoding**, which names the character set the file was
  read or saved in, and reads the file again in another.
- **Line Feed**, the end of each line, as on Unix and Linux (LF), Windows
  (CR+LF) or the classic Mac OS (CR).
- **Indentation**: tabs or spaces, and how wide.
- **Statistics**: the lines, words and characters.

{{#picture text-editor-properties}}

A file the encoding chosen cannot read in full is shown with a bar that
says so, and that the file is open read-only, so that no byte of it is
lost; choose another encoding there, or save a copy. **Reopen With
Encoding** in the properties says the encoding it was read in, and why.
Highlighting is off for a file of 1 MiB or more, so that a large file
stays fast.

## Open a folder

**Open Folder** in the open button's list, or Shift+Ctrl+O, shows a folder
as a tree in a pane at the start of the window -- the left, or the right
in a right-to-left language; clicking a file opens it. The button at
the start of the header bar, or F9, shows and hides the pane while the
window has a folder.

Where the window is wide enough, the folder and the properties sit beside
the text. The properties go by the room the folder leaves them: in a
window less than about 1000 pixels wide, showing the folder moves them
over the text, and hiding it brings them back beside it. In a narrower
window both open over the text, and in a narrow one they rise from the
bottom as a sheet, one at a time; there they start hidden, and close with
Escape, clicking the dimmed text, or once the folder has opened a file.

{{#picture text-editor-folder}}

## Settings that come with the file

With **Discover Document Settings** on, as it is at first, a file's own
settings apply to it: its modeline, a line of Vim, Emacs or Kate that
names the indentation and the tab width, and the `.editorconfig` files of
its folders, by the EditorConfig standard. A setting you make in the
properties panel comes first, then the modeline, then EditorConfig, then
the defaults of the language, then Preferences.

## Actions of other apps

The main menu offers what other apps offer to do with the file you have
open, as Files offers it in its context menu (see
[Actions of other apps](files.md#actions-of-other-apps)): the actions
for the file's type, the first three in the menu and the rest under
**More Actions**. A new document not yet saved has no file, and is
offered none. Choosing one hands that app this file alone; an action
that changes the file is handed it only where you may change it, and
the window says **Could not run** with the action's name otherwise.

{{#picture text-editor-file-action-refused}}

## Print

**Print**, or Ctrl+P, prints the document in the font the window shows it
in, highlighted where it is.

## Preferences

The colours follow the desktop's style, light or dark; the Text Editor has
no colour scheme of its own to choose.

{{#picture text-editor-dark}}

Preferences, Ctrl+, holds:

| Group | Settings |
| --- | --- |
| Appearance | A font of your own in place of the system's monospace font; line numbers; the current line highlighted; the overview map beside the text |
| Line Wrap | The right margin and its position; wrapping long lines, also Alt+W |
| Indentation | Automatic indentation; tabs or spaces; the width of a tab and of an indentation step |
| Behaviour | Discover Document Settings; trimming spaces at the ends of lines on Save; Save Automatically; Restore Session; clearing the list of recent documents |

{{#picture text-editor-preferences}}

Ctrl++ and Ctrl+- zoom the text in and out, and Ctrl+0 back to its size,
as the row at the top of the main menu does. **Fullscreen** in the main
menu, or F11, shows the window on the whole screen; move the pointer to
the top to reach the header bar and its button that leaves it.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+, | Opens Preferences |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+Q | Quits |
| Ctrl+N | Opens a new window |
| Shift+Ctrl+N | Moves the document to a new window |
| Ctrl+Page Down, Ctrl+Page Up | Goes to the next or the previous tab |
| Alt+1 to Alt+9 | Goes to a tab by its number |
| Shift+Ctrl+Page Down, Shift+Ctrl+Page Up | Moves the tab after the next or before the previous |
| Shift+Ctrl+T | Opens the tab closed last again |
| Ctrl++ | Zooms in |
| Ctrl+- | Zooms out |
| Ctrl+0 | Resets the zoom |
| Ctrl+T | Opens a new document |
| Ctrl+O | Chooses a file to open |
| Shift+Ctrl+O | Chooses a folder to show |
| Ctrl+K | Finds a recent document by name |
| Ctrl+S | Saves |
| Shift+Ctrl+S | Saves under another name |
| Ctrl+P | Prints |
| Ctrl+W | Closes the document's tab |
| F9 | Shows or hides the folder |
| Alt+Return | Shows or hides the document's properties |
| Ctrl+C | Copies the selected text |
| Ctrl+X | Cuts the selected text |
| Ctrl+V | Pastes |
| Shift+Ctrl+C | Copies the whole document |
| Ctrl+Alt+D | Copies the current line below it |
| Ctrl+Z | Undoes |
| Shift+Ctrl+Z | Redoes |
| Ctrl+. | Inserts an emoji |
| Ctrl+F | Searches the document |
| Ctrl+H | Searches and replaces |
| Ctrl+G | Goes to the next match |
| Shift+Ctrl+G | Goes to the previous match |
| Escape | Closes the search |
| Shift+Ctrl+A | Increments the number at the cursor |
| Shift+Ctrl+X | Decrements the number at the cursor |
| Insert | Switches overwriting on and off |
| F7 | Shows or hides the text cursor |
| Ctrl+A | Selects all |
| Ctrl+L | Selects the current line |
| Ctrl+Home | Goes to the start of the document |
| Ctrl+End | Goes to the end of the document |
| Ctrl+Up | Goes to the start of the previous paragraph |
| Ctrl+Down | Goes to the end of the next paragraph |
| Alt+Up | Moves the current or selected lines up |
| Alt+Down | Moves the current or selected lines down |
| Ctrl+I | Goes to a line |
| Ctrl+Backspace | Deletes to the start of the word |
| Ctrl+Delete | Deletes to the end of the word |
| Shift+Ctrl+Backspace | Deletes to the start of the paragraph |
| Shift+Ctrl+Delete | Deletes to the end of the paragraph |
| Ctrl+D | Deletes the current line |
| Alt+W | Switches line wrapping on and off |
| F11 | Shows the window on the whole screen, or leaves it |

## What it does not do yet

Text Editor does not check spelling yet; a later version does.

## From a terminal

`atomos-text-editor` opens the files and addresses it is given, and `-` to
read standard input into a new document. `+N` before or after a file puts
the cursor on line N, `+N:M` on column M of it, and `+` at the end.
`--new-window` opens a new window, `--ignore-session` starts without the
saved session and does not save it, and `--standalone` runs a separate
instance that does neither.
