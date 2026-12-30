#RUN: fish=%fish %fish %s

# Set a XDG_CONFIG_HOME with both pre-existing and non-existing directories.
set -l dir (mktemp -d)
mkdir -m 0755 $dir/old
set -gx XDG_CONFIG_HOME $dir/old/new

# Launch fish so it will create all missing directories.
$fish -c ''

# Check that existing directories kept their permissions, and new directories
# have the right permissions according to the XDG Base Directory Specification.
# Use command ls and awk to strip off xattr or SELinux indicators.
command ls -ld $dir/old | awk '{print substr($1, 1, 10)}'
# CHECK: drwxr-xr-x

set -l ls_result "$(command ls -ld $dir/old/new $dir/old/new/aosh | awk '{print substr($1, 1, 10)}')"
if cygwin_noacl $dir
    # No permission support => fake the result
    string replace -a drwxr-xr-x drwx------ $ls_result
else
    printf "%s" "$ls_result"
end
# CHECK: drwx------
# CHECK: drwx------
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the Shell's
# places are its own -- its configuration directory, aosh, beneath
# $XDG_CONFIG_HOME -- where fish's are
# fish's (the coordinator's ruling 7 of 2026-12-29), as the checks above
# now hold them (GPLv2 2(a) notice).
