---
type: reference
area: desktop
---

# Sound Recorder

Sound Recorder records sound from the microphone and plays the recordings
back. It keeps a list of them, which you can rename, export and delete.
It is a Rust port of GNOME Sound Recorder as its project continues it,
under the name Vocalis.

## Record

Press **Record** in the header bar, or Ctrl+R. The window shows the sound
as it comes in, as a waveform, and the time recorded so far. Space pauses
the recording and continues it, S stops it, and Delete asks whether to
throw it away. While a recording runs, the machine does not suspend.

A stopped recording is added to the list under the name `Recording 1`, or
the next number that is free, and its row opens for you to name it. Type
the name and confirm it; until you do, the row stays open for naming.

Sound Recorder records from the input the system's sound settings choose;
it has no choice of microphone of its own. A recording that fails, such as
one with no microphone, says so at the bottom of the window.

## Play a recording

Select a recording in the list to open its row. Space plays it and pauses
it, B goes back ten seconds and N forward ten seconds. The waveform shows
where the playback is: drag on it to move there, or give it the focus and
move with the arrow keys, five seconds at a time, and with Home and End.

## Rename, export and delete

- **Rename**, or F2, names a recording again. A name that cannot be a
  file's, empty or holding a `/`, is refused with the reason, and so is a
  name another recording has.
- **Export**, or Ctrl+S, saves a copy where you choose. The file dialog
  offers the recording's name with its format's extension, such as `.opus`
  or `.flac`.
- **Delete**, or the Delete key, removes a recording. A notification at
  the bottom of the window offers **Undo** for a while; each undoes its
  own deletion, and the recording returns to its place in the list.

Sound Recorder keeps the recordings in your own data folder,
`~/.local/share/de.ts13.atomos.SoundRecorder`, as files named as the
recordings are, without an extension. Closing the window while a
recording runs ends the recording first and keeps it.

## Choose the format

Preferences sets the format new recordings are made in, and the channels:

| Format | What it is |
| --- | --- |
| Opus | Opus in an Ogg file: small, for speech and music; the format at first |
| Vorbis | Vorbis in an Ogg file: an older compressed format |
| FLAC | Lossless: every sample as recorded, in larger files |
| MP3 | MPEG-1 Layer III: compressed, played almost everywhere |

The channels are **Stereo**, at first, or **Mono**. A change applies to
the next recording; recordings already made keep their format.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+, | Opens Preferences |
| Ctrl+? | Lists the keys |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+R | Starts a recording |
| S | Stops the recording |
| Space | Pauses or continues the recording; plays or pauses the open recording |
| Delete | Throws away the recording in progress, after asking; deletes the open recording |
| B | Goes back ten seconds |
| N | Goes forward ten seconds |
| F2 | Renames the open recording |
| Ctrl+S | Exports the open recording |
