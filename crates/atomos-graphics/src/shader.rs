// SPDX-License-Identifier: Apache-2.0

//! The renderer's four programs, in GLSL ES 1.00: a rectangle of an output
//! drawn from a texture -- of pixels uploaded or a client's buffer imported,
//! or of an image only the driver can sample (`samplerExternalOES`) --, one
//! filled with a colour, and a frame drawn onto a panel's primaries. Each places its rectangle in the output's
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

/// The fragment shader that draws a frame of sRGB onto a panel's primaries
/// (decision 0430), where its CRTC has no colour pipeline: sRGB's transfer
/// taken off each sample (IEC 61966-2-1), `matrix` applied in linear
/// light, the transfer put back, every pixel opaque. Each colour outside
/// the panel's gamut is clipped channel by channel, as a CRTC's pipeline
/// clamps it. At the precision the fragment shader has at its highest.
pub(crate) const MAPPED: &str = "\
#version 100
#ifdef GL_FRAGMENT_PRECISION_HIGH
precision highp float;
#else
precision mediump float;
#endif
uniform sampler2D image;
uniform mat3 matrix;
varying vec2 coordinate;
vec3 decoded(vec3 encoded) {
    vec3 low = encoded / 12.92;
    vec3 high = pow((encoded + 0.055) / 1.055, vec3(2.4));
    return mix(low, high, step(vec3(0.04045), encoded));
}
vec3 encoded(vec3 linear) {
    vec3 low = linear * 12.92;
    vec3 high = 1.055 * pow(linear, vec3(1.0 / 2.4)) - 0.055;
    return mix(low, high, step(vec3(0.0031308), linear));
}
void main() {
    vec3 linear = matrix * decoded(texture2D(image, coordinate).rgb);
    gl_FragColor = vec4(encoded(clamp(linear, 0.0, 1.0)), 1.0);
}
";
