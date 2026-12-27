---
type: reference
area: desktop
---

# Sound Recorder

Sound Recorder records sound from a microphone and plays the recordings
back. It keeps a list of them, which you can search, rename, export and
delete. It is a Rust port of GNOME Sound Recorder as its project continues
it, under the name Vocalis.

## Record

Press **Record** in the header bar, or Ctrl+R. The window shows the sound
as it comes in, as a waveform, and the time recorded so far. Space pauses
the recording and continues it; while it is paused, the time blinks. S
stops it, and Delete throws it away: a notification at the bottom of the
window offers **Undo** for a while, which keeps it after all. While a
recording runs, paused or not, Sound Recorder asks the session, the
standard way every GTK app asks, to hold off the machine's sleep and the
session's end: where the session does, the machine does not suspend by
itself, and logging off or shutting down says that a recording is in
progress. The atomos Desktop's own session does not hold such requests
yet; until it does, they hold nothing.

A stopped recording is added to the list under the name `Recording 1`, or
the next number that is free, and its row opens for you to name it. Type
the name and press Enter, or Escape to keep the number. While you type, the
recording can already be played and deleted.

Where no microphone is connected, **Record** is greyed out, and a banner
under the header bar says that no microphone is connected. The same
reason shows when you point at **Record**. A machine with no sound service
running cannot find a microphone at all, and the banner says that instead;
once the sound service runs, close the Sound Recorder and open it again.
The same holds where the sound service was restarted while the Sound
Recorder was open: its microphones are those of before the restart, and a
recording can fail, until every Sound Recorder window is closed and the
Sound Recorder is opened again.
Plug in a microphone and **Record** is enabled again, with no restart.

A recording that fails says so at the bottom of the window.

## Play a recording

Select a recording in the list to open its row. Space plays it and pauses
it, B goes back ten seconds and N forward ten seconds. While it plays, the
time reached shows beside its length. The waveform shows where the
playback is: drag on it to move there, or give it the focus and move with
the arrow keys, five seconds at a time, and with Home and End. While a
recording plays, Sound Recorder asks in the same way for the screen to
stay on and the machine awake; closing the window stops the playback
without asking.

## Find a recording

Start typing anywhere in the window, press Ctrl+F, or press the
magnifying glass in the header bar. The list shows the recordings whose
name holds what you typed, in any case; **No Results Found** means that
none does. Escape closes the search and shows every recording again. In a
narrow window the magnifying glass is hidden; typing and Ctrl+F still
search. Starting a recording closes the search, so the new recording
shows in the list, ready to be named.

## Rename, export and delete

- **Rename**, or F2, names a recording again. A name that cannot be a
  file's, empty or holding a `/`, is refused with the reason, and so is a
  name another recording has.
- **Export**, or Ctrl+S, saves a copy where you choose, under the
  recording's filename.
- **Delete**, or the Delete key, removes a recording to the trash. A
  notification at the bottom of the window offers **Undo** for a while;
  each undoes its own deletion, and the recording returns to its place in
  the list.

Closing the window while a recording runs ends the recording first and
keeps it.

## Where the recordings are

The recordings are files in the folder **Recordings** of your music folder,
usually `~/Music/Recordings`, where the file manager and every music player
find them. Each file has its format's extension, such as `.opus` or
`.flac`, which the list does not show. The list shows the sound files
the folder holds as the window opens, and those moved into it while it is
open; other files and folders are not listed.

To keep them elsewhere, open Preferences and choose another folder under
**Location**; **Reset to Default** returns to the music folder. The list
then shows the new folder. Recordings already made stay where they are,
and so does a recording made while the folder changes.

## Choose the microphone

Preferences lists the microphones under **Microphone**. **System Default**
records from the input the system's sound settings choose, and follows
them when they change. A microphone chosen by name is kept as your choice
while it is unplugged, shown as "not connected": a recording then uses the
system's default and says so, and the next one after you plug it in again
uses it. **Input Level** shows how loud the chosen microphone hears you,
while Preferences is open, and only then.

## Choose the format and quality

**Preferred Format** and **Quality** start at **Automatic
(recommended)**, which leaves the choice to Sound Recorder, which then
records Opus at Standard. Under each setting, and beside each choice in its list, one
sentence says what the choice does, followed by the size a minute of
sound takes in it and the work it gives the processor. The steps and
sentences are the same as Camera's.

| Format | What it is |
| --- | --- |
| Opus | Opus in an Ogg file (`.opus`): the best sound for its size, for speech and music |
| FLAC | Lossless: every sample as recorded, in larger files (`.flac`) |
| Vorbis | Vorbis in an Ogg file (`.ogg`): an older free format |
| MP3 | MPEG-1 Layer III (`.mp3`): plays on every device, old ones too |

**Quality** sets how much a compressed format keeps:

| Quality | Opus | Vorbis | MP3 | For |
| --- | --- | --- | --- | --- |
| Smallest | 32 kbit/s | quality 2 | V7 | a voice: the smallest files |
| Standard | 96 kbit/s | quality 5 | V4 | speech and music |
| Best | 160 kbit/s | quality 8 | V0 | music: the largest files |

FLAC keeps every sample at any quality, so the row cannot be changed for
it.

A finished recording says its exact length, in every format, so players
show it and can jump anywhere in it. A recording cut off -- Sound Recorder stopped by the
system, or the computer losing power -- keeps the sound it had written
and plays, but its length may show as unknown until a program rewrites
the file.

**Audio Channel** is **Automatic** at first: two channels for a stereo
microphone, one of exactly two channels, and one channel for every other
microphone. A laptop's array of three or four microphones records one
voice, so it records in mono. **Mono** and **Stereo** choose
one way for every microphone. A change applies to the next recording;
recordings already made keep their format.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+, | Opens Preferences |
| Ctrl+? | Lists the keys |
| Ctrl+F | Searches the recordings |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+R | Starts a recording |
| S | Stops the recording |
| Space | Pauses or continues the recording; plays or pauses the open recording |
| Delete | Throws away the recording in progress; deletes the open recording |
| B | Goes back ten seconds |
| N | Goes forward ten seconds |
| F2 | Renames the open recording |
| Ctrl+S | Exports the open recording |
