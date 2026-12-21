#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compiles the Settings' schema (data/de.ts13.atomos.SystemSettings.gschema.xml)
# into gschemas.compiled beside this script, the file GLib reads from
# GSETTINGS_SCHEMA_DIR in the UI tests (§5d rule 32); the desktop's clock
# format is the system's own schema, which the tests see as every app's
# do. The oracle test compiles it again and holds the committed file to the
# result.
set -eu
cd "$(dirname "$0")"
/usr/bin/glib-compile-schemas --strict --targetdir . ../../../data
