# Specification: colour

The requirements of atomos's one owner of colour transforms,
`atomos-colour` (roadmap M22.637; [decision
0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)),
where they are its own arithmetic rather than its ICC engine's: Y'CbCr
converted to R'G'B' and back by the code points of ITU-T H.273 (V4,
07/2024) -- the matrix coefficients, the range and where the chroma lies --
for the renderers' programs, which take their coefficients from it, and
for the processor's conversion of a frame's planes, which the converter
on a machine without a graphics card is made by and the tests of the
card's conversion take as their oracle; and the bounds a profile a picture
carries is held to before the engine reads it. Each requirement once, with a stable identifier that
is never reused (decision 0259). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-COLOUR-<n>`. A
fault shows a picture in wrong colours, visibly, and a frame's samples
come from a decoder of a file anybody may send, read inside its caller's
confinement: the integrity level is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-COLOUR-1 | atomos-colour shall convert Y'CbCr code values to R'G'B' and back by H.273's equations 27-38 and 45-50 for the matrix coefficients 0, 1, 4, 5, 6, 7 and 9, in limited and full range, at every depth from 8 to 16 bits, rounding half away from zero and clipping into the depth, so that every code decoded and encoded again is itself. | M22.637; [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); ITU-T H.273 (V4) clause 8.3 | in force | functional.correctness | major | test: partition, boundary, property, differential |
| REQ-COLOUR-2 | If a conversion is asked for a number H.273 reserves, for matrix coefficients other than 0, 1, 2, 4, 5, 6, 7 and 9, or for a depth outside 8 to 16 bits, then atomos-colour shall refuse it, naming the reserved number as reserved, the code point and its name, or the depth. | M22.637; ITU-T H.273 (V4) tables 4 and 8 | in force | functional.correctness | major | test: partition, boundary |
| REQ-COLOUR-3 | Where a picture's matrix coefficients are unspecified, atomos-colour shall take BT.601's for a picture lower than 720 rows and BT.709's for one of 720 rows or more, as Firefox and Chromium take them, and shall refuse to convert by unspecified coefficients unresolved. | M22.637 | in force | compatibility.interoperability | major | test: boundary, partition |
| REQ-COLOUR-4 | atomos-colour shall give the coefficients of a code point, range and depth as one affine map each way, the one its own conversion applies, for every renderer's programs to take. | M22.637; [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) | in force | functional.correctness | major | test: partition |
| REQ-COLOUR-5 | When a frame's planes are converted on the processor, atomos-colour shall upsample 4:2:0 and 4:2:2 chroma bilinearly from where H.273's table 8 places its samples, an edge's sample repeated past the edge, convert by the coefficients and transform into the caller's profile, and shall refuse samples narrower than the depth, the identity's planes subsampled, a transform not of RGB into RGB and a plane that does not hold its rows, naming which. | M22.637; ITU-T H.273 (V4) clause 8.7 | in force | functional.correctness | major | test: partition, boundary, property, metamorphic |
| REQ-COLOUR-12 | When a profile is read, atomos-colour shall hold, before the ICC engine reads a byte of it, the profile's tag table to at most 100 entries, each tag signature named once, each tag's offset and size inside the profile, and the values its tags declare -- curves' points, tables' entries and lattices' points, text's characters, a tag named by two entries counted twice -- to at most four for each of the profile's bytes, and shall refuse a table past any of these, naming the byte its entry lies at and the tag by its signature from a closed set, one of no known signature as unknown, never a byte of the profile. | M22.843; ICC.1:2022 clause 7.3 | in force | security.resistance | major | test: boundary, property |
| REQ-COLOUR-13 | When a picture carries an ICC profile, the decode helper shall gather it -- a PNG's `iCCP` inflated, a JPEG's `APP2` pieces joined -- to at most atomos-colour's bound of a profile's bytes, and, where the profile is longer or its tag table is refused, shall drop it, show the picture in sRGB and say in its answer which part it dropped and why, and the program shall say it once for the picture. | M22.843; ICC.1:2022 annex B.4 | in force | security.resistance | major | test: boundary, scenario |
