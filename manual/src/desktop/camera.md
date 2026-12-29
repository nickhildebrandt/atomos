---
type: reference
area: desktop
offscreen: [How the picture reaches the screen, Keys, What is not there yet]
---

# Camera

Camera takes pictures and videos with the cameras of your computer: a
camera built into the screen, one on the back of a convertible device, or
one plugged in by USB. It is a Rust port of GNOME Camera.

{{#picture camera-viewfinder}}

## Allow the camera

The camera is yours to allow
([Camera, microphone, location and the screen](index.md#camera-microphone-location-and-the-screen)).
Camera never opens a camera device itself: it asks the system's camera
portal, and receives only the cameras, nothing else of your sound and
video. The question that asks you whether Camera may use the camera comes
with atomos's protected dialog, which is not built yet; until it is, the
camera is refused, and the window says **Missing Camera Permission**. Where no camera is
connected, the window says **No Camera Found**, and shows the camera as
soon as you plug one in.

{{#picture camera-refused}}

{{#picture camera-absent}}

## Take a picture

The window shows what the camera sees. Choose the picture mode with the
camera, the first of the mode buttons, or press P, and take a picture with
the round button under them, T or Space. The window flashes, the shutter sounds,
and the picture is saved in the folder **Camera** of your pictures folder,
usually `~/Pictures/Camera`, as a file named after the moment it was taken,
such as `Photo from 2026-12-21 09-05-59.123456.jpeg`. A picture never
replaces another file. The picture taken then shows in the small picture
at the bottom left.

{{#picture camera-last-capture}}

Pictures are JPEG files, small and read everywhere; PNG, which loses
nothing of the picture but takes several times the space, can be chosen in
the preferences.

## Countdown

The timer button at the top left sets a countdown of 3 or 10 seconds
before a picture is taken or a video starts, time to step into the
picture. The seconds left show over the picture; press the round button
again to cancel. While it counts, the camera and the mode stay as they
are, so that what is taken is what you framed.

{{#picture camera-narrowest}}

## Record a video

Choose the video mode with the second of the mode buttons, or press R,
and start the recording with the round button, T or Space. The time
recorded shows over the picture, and the round button becomes a stop
button; press it again to stop. The video is saved in the folder
**Camera** of your videos folder, usually `~/Videos/Camera`. A video
carries no title of its own yet, so players show its file's name.

{{#picture camera-recording}}

Unless you choose a format in the preferences, Camera records a video
with the best encoder your computer has, and on the graphics processor
wherever it can, which spends far less power than
the processor:

- Where your system takes formats under patent fees -- the choice of
  whoever builds it, shown as `proprietary: true` in its project -- and
  the graphics processor encodes H.264, videos are MP4 files of H.264
  video and AAC sound, which every phone, computer and television plays.
- Where your system takes them and the graphics processor encodes no
  H.264 but encodes AV1 or VP9, videos are WebM files of that video and
  Opus sound, encoded by the graphics processor.
- Otherwise, videos are WebM files of VP9 video and Opus sound, formats
  free of patent fees, encoded by the processor. A system without those
  formats has no encoder on the graphics processor at all, since its
  drivers come with them.

Camera chooses only a format your computer can also play, where it can
record one. A system that takes nothing under patent fees records VP9,
and has no player for it yet: copy such a video to another device to
watch it. The system's log names the format as each video starts, for example `a video: H.264 and AAC in MP4, encoded by
vah264lpenc on the graphics processor`. Read it with
`journalctl --user -b | grep "a video:"`.

The sound comes from the system's default microphone, or the one chosen in
the preferences; turn **Record Audio** off there for videos without sound.
Where the chosen microphone is not connected when a video starts, the video
records from the default microphone instead, and a note at the bottom of
the window says so.

Closing the window while a video records ends the recording first and keeps
the video. While a video records, the computer does not go to sleep and
the session does not end; while the camera shows, the screen stays on.

While the window is minimised or hidden, the camera is turned off, its
light goes out and no code is read; it is turned on again when the window
returns. A countdown is cancelled then; a video being recorded goes on
until you stop it. Holding T or Space down presses the shutter once.

## Switch cameras

Where two cameras are connected, the button at the bottom right switches to
the other one; where there are more, the button there opens a menu that
names them all. Camera opens the camera you used last the next time it
starts; the first time, it opens the camera facing you. A camera that is
mounted turned, as some convertible devices' are, is shown and recorded
upright.

{{#picture camera-back-camera}}

{{#picture camera-cameras}}

## Scan a QR code

Choose the third mode, the QR code; the round button and the timer button
are gone, since nothing is taken in this mode. Hold a code in front of the
camera: once it is read, a panel rises from the bottom, **Code Detected**,
and shows what it says. The copy button beside it copies it as it is, such
as the details of a Wi-Fi network. A
Wi-Fi network's code holds its password, and a code for a sign-in app
(`otpauth:`) holds the key that makes its one-time codes, so Camera
copies these marked as secret: they paste as any text but are never kept
in a clipboard history ([Copying a secret](shell.md#copying-a-secret)). The button that opens a link is offered
only for a web address (`http` or `https`), and opens it in your browser
only when you press it: nothing a code says is ever opened by itself,
since anyone can print a code. A web address with letters outside plain
English is offered to copy only, since such letters can imitate another
site's name.

The text is read in the character set the code names, and in Latin-1, the
standard's own, where it names none; a code whose text is not in its
character set is not shown, and the system journal says why, once for
each kind of reason while the camera runs. Characters that would hide or
reorder the text -- controls, invisible formatting characters, line and
paragraph separators, private and unassigned characters -- are shown as
a replacement mark; the copy keeps the text as it is. A code that is one
part of a message spread over several codes says which part it is, and
of how many.

{{#picture camera-code}}

## The last capture

The small picture at the bottom left is the last picture or video taken.
Pressing it, or Ctrl+G, hands it to the app the system opens its kind of
file with. The atomos Desktop's Image Viewer and Video Player are not
there yet, and no other app opens a file this way yet, so for now the
window says **Could not open the last capture**; your pictures and videos
are in the **Camera** folders of your pictures and videos folders.

{{#picture camera-last-capture-unopened}}

## Preferences

Open the preferences from the main menu, or with Ctrl+,.

- **Shutter Sound**: the sound of a picture taken.
- **Composition Guidelines**, or C: lines that divide the picture into
  thirds, to place what matters where the lines cross.
- **Mirror Viewfinder**: a camera facing you is shown as a mirror shows
  you, which makes moving in front of it natural. Pictures and videos are
  always saved as the camera sees, as others see you.
- **Resolution** and **Frame Rate**: every mode the camera offers, for
  each camera, until the window is closed. **Automatic (recommended)**,
  where Camera starts, chooses the largest picture the camera delivers
  smoothly. A choice the camera no longer offers falls back to Automatic.
  **Frame Rate** offers the rates of the resolution chosen, and stays
  Automatic until one is.
- **Picture Format** and **Picture Quality**: a picture is saved as
  JPEG, which opens everywhere, or as PNG, which loses no detail and makes
  much larger files; a JPEG at one of five quality steps, from Smallest to
  Best. Automatic saves at Best.
- **Video Format**: the formats your computer both records and plays,
  such as H.264, which plays everywhere, or AV1, a modern free format
  that older devices cannot play. Where the chosen format fails to start,
  Camera records in the next one it can.
- **Video Quality** and **Sound Quality**: five steps each, from Smallest
  to Best. **Standard**, which Automatic records, suits most videos; a
  higher step keeps finer detail and makes larger files.
- **Record Audio** and **Microphone**: as described in the preceding
  sections.

Every choice starts with **Automatic (recommended)**, which leaves it to
Camera. Under each setting, and beside each choice in its list, one
sentence says what the choice does, followed by the size a minute of
video or a picture takes in it and whether the graphics card or the
processor does the work. The sizes are estimates for the camera's
resolution and frame rate.

{{#picture camera-preferences}}

## How the picture reaches the screen

A camera hands its pictures to the system's PipeWire service, which hands
them on to Camera. Wherever the hardware allows, the picture is never
copied on the way: the camera's own buffer goes to the graphics processor,
which draws it in the window, turned and mirrored as it draws. Camera
chooses this way by asking each step what it can do, for every kind of
camera alike -- one plugged in by USB, or a sensor built into a laptop:

```text
camera buffer --> PipeWire --> Camera --> GTK --> graphics processor --> screen
   (DMA-BUF)                  untouched   draws, turns, mirrors
```

- A camera that sends JPEG pictures, as most USB cameras do at high
  resolutions, is decoded by the graphics processor where it can decode
  JPEG, and by the processor otherwise; if the graphics processor's
  decoder fails on a camera, the processor takes over for it.
- A picture in a format the window cannot take is converted by the
  graphics processor where it can, and by the processor only where it
  cannot. That costs power and time, and is the last resort.

Camera writes the way it took into the system's log once the first
picture is shown, with the reason where it is not the best one, for
example `the viewfinder's frames: YUY2 from the camera as DMA-BUFs,
handed to GTK as DMA-BUF YUYV, not copied by the processor`. Read it with
`journalctl --user -b | grep "viewfinder's frames"`. The line also says
when the processor draws the whole window: where GTK draws with its
software renderer, or where the window system takes no buffers of the
graphics processor's. On a graphics driver that cannot read the camera's
format itself, GTK still copies the picture once on the processor;
started with `GDK_DEBUG=dmabuf`, GTK says so.

Not yet there: the window system of atomos Desktop takes no buffers of the
graphics processor's yet, so for now the processor draws Camera's window,
and the log says so. Once the window system takes them, the camera's
picture stays on the graphics processor all the way to the screen.

## When something goes wrong

A picture or video that cannot be saved, such as one whose folder cannot be
made, is reported at the bottom of the window. A camera that stops working
shows **Could not play camera stream**; plug it in again or choose another
camera. That includes a camera that stops sending pictures without an
error: once it has sent none for five seconds, or for the time of 25 of its
pictures where that is longer, the window says so rather than showing a
picture that stands still, and a video being recorded is finished and saved
with the pictures it took. Where the system has no camera portal at all,
the window says **No Camera Portal**: no program can use a camera there,
and the window shows the camera as soon as the system starts one. Where
the portal is there and fails, the window says
**The camera portal failed**; where the Camera runs outside a desktop
session, with no session bus to reach a portal on, it says
**The camera portal could not be reached: there is no session bus**.

{{#picture camera-failed}}

{{#picture camera-unserved}}

## Keys

| Key | Does |
|---|---|
| T or Space | Take a picture, or start or stop a video; after you moved to a button with Tab, Space presses that button |
| P | The picture mode |
| R | The video mode |
| C | Show or hide the composition guidelines |
| Ctrl+G | Open the last capture |
| Ctrl+, | The preferences |
| F10 | The main menu |
| Ctrl+? | The keyboard shortcuts |
| Shift+Ctrl+P | Finds a command by its name |
| F1 | This page |
| Ctrl+W | Close the window |
| Ctrl+Q | Quit |

## What is not there yet

The top bar does not yet show that a camera is in use. That is the
system's to show, not the program's, from the cameras' streams
themselves, so that no program can use a camera unnoticed. Camera asks
for the camera through the system's portal; asking for the microphone the
same way comes with the system's common permissions.
