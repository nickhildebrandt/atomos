// SPDX-License-Identifier: Apache-2.0

//! The renderer's three programs, in GLSL ES 1.00: a rectangle of an output
//! drawn from a texture -- of pixels uploaded or a client's buffer imported,
//! or of an image only the driver can sample (`samplerExternalOES`) -- and
//! one filled with a colour. Each places its rectangle in the output's
//! pixels, from the top left, and turns it over for a target whose rows GL
//! stores top first (`flip` is -1 there).

/// The vertex shader every program shares: `corner` is a corner of the unit
/// square; the rectangle and the texture's part are uniforms.
pub(crate) const VERTEX: &str = "\
#version 100
attribute vec2 corner;
uniform vec2 output_size;
uniform vec4 destination;
uniform vec4 source;
uniform float flip;
varying vec2 coordinate;
void main() {
    vec2 unit = (destination.xy + corner * destination.zw) / output_size;
    gl_Position = vec4(unit.x * 2.0 - 1.0, flip * (1.0 - unit.y * 2.0), 0.0, 1.0);
    coordinate = source.xy + corner * source.zw;
}
";

/// The fragment shader that samples a texture: red and blue exchanged where
/// the client's bytes are blue first, alpha made one where its fourth byte
/// is unused, and the whole multiplied by the drawing's alpha, since the
/// pixels are premultiplied.
pub(crate) const TEXTURED: &str = "\
#version 100
precision mediump float;
uniform sampler2D image;
uniform float alpha;
uniform float blue_first;
uniform float opaque;
varying vec2 coordinate;
void main() {
    vec4 texel = texture2D(image, coordinate);
    texel = mix(texel, texel.bgra, blue_first);
    texel.a = mix(texel.a, 1.0, opaque);
    gl_FragColor = texel * alpha;
}
";

/// The fragment shader that samples an external image
/// (`GL_OES_EGL_image_external`): a client's buffer in a layout only the
/// driver knows -- YUV, or a format the GPU samples only so -- which the
/// driver turns into premultiplied RGBA as it samples it; the whole
/// multiplied by the drawing's alpha.
pub(crate) const EXTERNAL: &str = "\
#version 100
#extension GL_OES_EGL_image_external : require
precision mediump float;
uniform samplerExternalOES image;
uniform float alpha;
varying vec2 coordinate;
void main() {
    gl_FragColor = texture2D(image, coordinate) * alpha;
}
";

/// The fragment shader that fills with one colour.
pub(crate) const SOLID: &str = "\
#version 100
precision mediump float;
uniform vec4 colour;
void main() {
    gl_FragColor = colour;
}
";
