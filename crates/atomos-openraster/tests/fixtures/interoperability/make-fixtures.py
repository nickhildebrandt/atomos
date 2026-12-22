# SPDX-License-Identifier: Apache-2.0
#
# MyPaint's half of the interoperability fixtures, run by make-fixtures.sh
# inside a throwaway Debian 13 with MyPaint 2.0.1, through MyPaint's own
# document model and OpenRaster writer (its lib/ package, without its
# window):
#
#   make-fixtures.py paint OUT          a layered painting, written by MyPaint
#   make-fixtures.py resave IN OUT      IN opened by MyPaint and saved again
import sys

sys.path.insert(0, "/usr/lib/mypaint")

import gi  # noqa: E402

gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib  # noqa: E402

import lib.document  # noqa: E402
import lib.layer  # noqa: E402
import lib.mypaintlib  # noqa: E402


def pixbuf(width, height, colour):
    """A pixbuf of WIDTH by HEIGHT, each pixel COLOUR(x, y) as RGBA bytes."""
    data = bytearray()
    for y in range(height):
        for x in range(width):
            data += bytes(colour(x, y))
    return GdkPixbuf.Pixbuf.new_from_bytes(
        GLib.Bytes.new(bytes(data)), GdkPixbuf.Colorspace.RGB, True, 8, width, height, width * 4
    )


def painting(name, width, height, colour, x=0, y=0, opacity=1.0,
             mode=lib.mypaintlib.CombineNormal, visible=True):
    """A painting layer NAME of a pixbuf placed at X, Y."""
    layer = lib.layer.PaintingLayer(name=name)
    layer.load_surface_from_pixbuf(pixbuf(width, height, colour), x, y)
    layer.opacity = opacity
    layer.mode = mode
    layer.visible = visible
    return layer


def paint(out):
    """The painting tests/interoperability.rs reads, in MyPaint's form."""
    document = lib.document.Document()
    root = document.layer_stack
    group = lib.layer.LayerStack(name="Caf\u00e9 group")
    group.opacity = 0.75
    group.append(painting("Screen", 16, 8, lambda x, y: (0, 255, 0, 128), x=40, y=30,
                          mode=lib.mypaintlib.CombineScreen))
    group.append(painting("Hidden", 8, 8, lambda x, y: (0, 0, 255, 255), x=4, y=4, visible=False))
    root.append(painting("Multiply", 20, 20, lambda x, y: (255, 200, 0, 255), x=10, y=-5,
                         opacity=0.5, mode=lib.mypaintlib.CombineMultiply))
    root.append(group)
    root.append(painting("Gradient", 64, 48, lambda x, y: (x * 4, y * 5, 128, 255)))
    document.set_frame((0, 0, 64, 48))
    document.set_frame_enabled(True)
    document.save(out)


def resave(path, out):
    """PATH opened by MyPaint and saved as OUT."""
    document = lib.document.Document()
    document.load(path)
    document.save(out)


if sys.argv[1] == "paint":
    paint(sys.argv[2])
else:
    resave(sys.argv[2], sys.argv[3])
