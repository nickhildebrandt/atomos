#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
for u in https://download.blender.org/demo/movies/ToS/ https://download.blender.org/peach/bigbuckbunny_movies/ https://download.blender.org/durian/movies/ https://download.blender.org/demo/movies/; do
  echo "== $u"; curl -fsSL "$u" | grep -oE 'href="[^"?/]+"' | head -40 | tr '\n' ' '; echo
done
