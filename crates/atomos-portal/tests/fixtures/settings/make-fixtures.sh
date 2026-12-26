#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The Settings portal's fixtures (§5d rule 32): the test schemas compiled
# into schemas/gschemas.compiled, as GLib reads them, and the person's and
# the site's settings compiled into the dconf databases user and site, as
# dconf's service and `dconf update` write them. The portal's oracle test
# reads them with gsettings and holds the portal's reading to it; no test
# compiles them, so they are made here and not by the golden function.
set -eu
cd "$(dirname "$0")"
/usr/bin/glib-compile-schemas --strict schemas
/usr/bin/dconf compile user.db user
/usr/bin/dconf compile site.db site
/usr/bin/dconf compile changed.db changed
