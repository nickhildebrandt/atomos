#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Compiles the schema beside this script into gschemas.compiled, the file
# GLib reads from GSETTINGS_SCHEMA_DIR (§5d rule 32). The kit's oracle test
# compiles it again and holds the committed file to the result.
set -eu
cd "$(dirname "$0")"
/usr/bin/glib-compile-schemas --strict .
