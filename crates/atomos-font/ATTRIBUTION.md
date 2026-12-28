# Attribution

This crate's code is atomos's own, under Apache-2.0. The three typefaces it
compiles in are another project's, and are named here with where they come
from and the licence they keep (CONTRIBUTING.md §11: a file under another
licence than its crate's names it in the crate's attribution).

## The Liberation fonts

`data/liberation/LiberationSans-Regular.ttf`,
`data/liberation/LiberationSans-Bold.ttf` and
`data/liberation/LiberationMono-Regular.ttf` are the files of the
Liberation project's release 2.1.5
(<https://github.com/liberationfonts/liberation-fonts>), taken unchanged,
byte for byte, from its tarball `liberation-fonts-ttf-2.1.5.tar.gz`
(SHA-256
`7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0`), each
pinned by its own SHA-256 (`Face::digest`, held by the test
`each_face_is_the_release_s_file_and_names_its_family_and_weight`).
`data/liberation/LICENSE` is the same release's licence file, word for
word: the copyright notices

    Digitized data copyright (c) 2010 Google Corporation
    	with Reserved Font Arimo, Tinos and Cousine.
    Copyright (c) 2012 Red Hat, Inc.
    	with Reserved Font Name Liberation.

and the SIL Open Font License, Version 1.1 (SPDX `OFL-1.1`), whole.

The licence binds the font files alone and lets them be bundled with any
program (its condition 2); it asks nothing of the code beside them, which
is why the crate's own licence stays Apache-2.0. Its text travels with
every copy: `Face::licence` gives it, and a page that embeds a face carries
it in its notices.

A face cut to a page's characters (`subset::cut`) is a Modified Version
under the licence, which may not use a Reserved Font Name (condition 3):
each subset is renamed by `Face::renamed`, "atomos Document Sans" and
"atomos Document Mono", and stays under the SIL Open Font License, Version
1.1 (condition 5).
