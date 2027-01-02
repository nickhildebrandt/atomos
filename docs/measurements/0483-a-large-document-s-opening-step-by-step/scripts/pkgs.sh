# SPDX-License-Identifier: Apache-2.0
dpkg -l gnome-text-editor libspelling-1-2 libeditorconfig0 libenchant-2-2 libgtksourceview-5-0 libadwaita-1-0 weston dbus-daemon 2>&1 | grep -E "^ii|^un|no packages" ; apt-cache depends gnome-text-editor 2>&1 | head -40; apt-cache policy gnome-text-editor | head -5
