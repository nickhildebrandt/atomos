# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libadwaita | git+https://gitlab.gnome.org/GNOME/libadwaita | 1.7.6 | - | LGPL-2.1-or-later |

This crate states the look of **libadwaita 1.7.6**
(<https://gitlab.gnome.org/GNOME/libadwaita>) as typed values: the
colours of its light and dark styles, its accent colours and their
standalone forms, its opacities and state layers, its radii, focus ring,
shadows and type scale, and its style classes as a type. Its stylesheets
-- `base.css`, `defaults-light.css` and `defaults-dark.css`, read from the
library's resources by the measurement 0425 -- were read for those values;
no line of them is translated, and the crate parses no stylesheet. The
tests carry an extract of the recorded values in `tests/fixtures/libadwaita/`,
which a differential test holds the crate's values to.

## Licence

libadwaita is licensed LGPL-2.1-or-later (`COPYING`). This crate, which
derives from its look, takes it under the LGPL's option to apply the GPL
as GPL-3.0-or-later, the licence of the user interface library's crates
that derive from GNOME
([decision 0393](../../docs/decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
point 5); the text is in `LICENSES/GPL-3.0-or-later.txt`.
