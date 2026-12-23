---
type: reference
area: desktop
---

# Camera

Camera takes pictures and videos with the cameras of your computer: a
camera built into the screen, one on the back of a convertible device, or
one plugged in by USB. It is a Rust port of GNOME Camera.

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

## Take a picture

The window shows what the camera sees. A camera facing you is shown as a
mirror shows you; the picture taken is not mirrored, as others see you.
Choose the picture mode with the camera button at the bottom left, or
press P, and take a picture with the round button in the middle, or T.
The window flashes, and the picture is saved in the folder **Camera** of
your pictures folder, usually `~/Pictures/Camera`, as a JPEG file named
after the moment it was taken, such as `Photo from 2026-12-21
09-05-59.123456.jpeg`. A picture never replaces another file.

## Record a video

Choose the video mode with the second button at the bottom left, or press
R, and start the recording with the round button, or T. The time recorded
shows over the picture, and the round button becomes a stop button; press
it, or T, to stop. The video is saved in the folder **Camera** of your
videos folder, usually `~/Videos/Camera`, with the sound of the system's
default microphone. Videos are WebM files of VP9 video and Opus sound,
formats free of patent fees that every common player plays; the file's
name is also the video's title.

Closing the window while a video records ends the recording first and keeps
the video.

## Switch cameras

Where more than one camera is connected, the button at the bottom right
shows the next one. Camera opens the camera you used last the next time it
starts; the first time, it opens the camera facing you. A camera that is
mounted turned, as some convertible devices' are, is shown and recorded
upright.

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
camera. Where the system's camera portal does not answer, the window says
so; then no program can use the camera.

## Keys

| Key | Does |
|---|---|
| T | Take a picture, or start or stop a video |
| P | The picture mode |
| R | The video mode |
| F10 | The main menu |
| Ctrl+? | The keyboard shortcuts |
| F1 | This page |
| Ctrl+W | Close the window |
| Ctrl+Q | Quit |

## What is not there yet

The gallery of the pictures and videos taken, the countdown, the shutter
sound, the composition guidelines, scanning codes and the preferences come
in a later version. Until then, open the pictures and videos with Files.

The top bar does not yet show that a camera is in use. That is the
system's to show, not the program's, from the cameras' streams
themselves, so that no program can use a camera unnoticed.
