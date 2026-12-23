#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compiles the Text Editor's own data, as de.ts13.atomos.TextEditor.gresource.xml
# lists it, into text-editor.gresource beside this script (decision 0109). A
# developer's step, run when a listed file changes and never by a build: the
# program embeds the committed file with include_bytes!, and the oracle test
# compiles it again and holds the committed file to the result. Each language
# definition is first validated against GtkSourceView's own RELAX NG schema,
# which GLib's compiler does not read. xml-stripblanks runs xmllint, named here
# so that a missing one fails.
set -eu
cd "$(dirname "$0")"
/usr/bin/xmllint --noout \
    --relaxng /usr/share/gtksourceview-5/language-specs/language2.rng \
    language-specs/*.lang
XMLLINT=/usr/bin/xmllint /usr/bin/glib-compile-resources --sourcedir . \
    --target text-editor.gresource de.ts13.atomos.TextEditor.gresource.xml
