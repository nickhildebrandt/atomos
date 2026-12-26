---
type: reference
area: desktop
---

# Image Viewer

Image Viewer shows JPEG and PNG pictures. It is a Rust port of
GNOME's Image Viewer, Loupe. It opens a picture from Files, from a
launcher, from the file chooser or dropped on its window, and steps
through the other pictures of the same folder.

## Open a picture

Open a picture in Files, or start Image Viewer and press **Open Files**,
or Ctrl+O, and choose one. You can also drag a picture from Files onto the
window. The window's title is the name of the picture's file.

Image Viewer never decodes a picture in its own process. A small helper
program reads the file in a confinement of its own, with no access to any
other file, the network or your session, and hands back only its pixels
and the few facts the viewer needs, which the viewer checks. A damaged or
hostile picture can therefore not reach your other files through the
viewer. Where the helper cannot read a file, the window says why: that its
format is not supported, that it is damaged, that it is too large, or that
it could not be read.

A picture is shown upright, as the camera that took it recorded: a photo
taken with the phone on its side is turned the way the file asks.

## Move through a folder

The arrow buttons at the sides of the picture, and the Left and Right
keys, show the previous and the next picture of the folder, in the order
Files lists them by name: `photo2` comes before `photo10`. Home shows the
first picture and End the last. At the first and the last picture, the
button on that side is hidden: the list does not wrap around.

## Zoom and move

A picture opens as large as it fits in the window, but never larger than
its own size. The buttons at the foot of the picture zoom out and in; the
number between them is the zoom, and pressing it zooms in a step from the
fit, or back to the fit. The mouse wheel zooms about the pointer, and so
do Ctrl with a touchpad's scroll and a pinch with two fingers; a double
tap on a touchscreen zooms in where you tap, and back. Drag the picture,
scroll on a touchpad, or hold Ctrl or Shift with the mouse wheel, to move
it when it is larger than the window.

Image Viewer first shows a picture at the size of your screen, so that it
appears at once; when you zoom past that, it reads the whole picture and
shows every pixel.

## Turn a picture

**Rotate Left** and **Rotate Right** in the main menu, or Ctrl+Shift+R and
Ctrl+R, turn the picture by a quarter. The turn is only how the picture is
shown: the file is not changed.

## Copy a picture

Ctrl+C copies the whole picture to the clipboard, to paste it into another
app.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+O | Opens pictures |
| Ctrl+C | Copies the picture |
| Right | Shows the next picture |
| Left | Shows the previous picture |
| Home | Shows the first picture |
| End | Shows the last picture |
| Ctrl+R | Turns the picture clockwise |
| Ctrl+Shift+R | Turns the picture counterclockwise |
| Plus or Ctrl+Plus | Zooms in |
| Minus or Ctrl+Minus | Zooms out |
| 0 or Ctrl+0 | Fits the picture into the window |
| 1 or Ctrl+1 | Zooms to 100 % |
| 2 or Ctrl+2 | Zooms to 200 % |
| F11 | Shows the picture on the whole screen, or leaves it |
| Escape | Leaves the whole screen |
