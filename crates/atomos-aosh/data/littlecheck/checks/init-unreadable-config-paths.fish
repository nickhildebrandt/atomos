# RUN: fish=%fish %fish %s
# REQUIRES: %fish -c 'not __fish_is_cygwin'

mkdir cache-home config-home data-home
chmod 000 cache-home config-home data-home
XDG_CACHE_HOME=$PWD/cache-home \
    XDG_CONFIG_HOME=$PWD/config-home \
    XDG_DATA_HOME=$PWD/data-home \
    $fish -c true
# CHECKERR: error: can not save history
# CHECKERR: warning-path: Unable to locate data directory derived from $XDG_DATA_HOME: '{{.*}}/data-home/aosh'.
# CHECKERR: warning-path: The error was 'Permission denied (os error 13)'.
# CHECKERR: warning-path: Please set $XDG_DATA_HOME to a directory where you have write access.

# CHECKERR: error: can not save universal variables or functions
# CHECKERR: warning-path: Unable to locate config directory derived from $XDG_CONFIG_HOME: '{{.*}}/config-home/aosh'.
# CHECKERR: warning-path: The error was 'Permission denied (os error 13)'.
# CHECKERR: warning-path: Please set $XDG_CONFIG_HOME to a directory where you have write access.

# CHECKERR: error: can not save caching data
# CHECKERR: warning-path: Unable to locate cache directory derived from $XDG_CACHE_HOME: '{{.*}}/cache-home/aosh'.
# CHECKERR: warning-path: The error was 'Permission denied (os error 13)'.
# CHECKERR: warning-path: Please set $XDG_CACHE_HOME to a directory where you have write access.
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the Shell's
# places are its own -- aosh beneath $XDG_DATA_HOME, $XDG_CONFIG_HOME and
# $XDG_CACHE_HOME -- where fish's are
# fish's (the coordinator's ruling 7 of 2026-12-29), as the checks above
# now hold them (GPLv2 2(a) notice).
