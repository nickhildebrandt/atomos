# RUN: %fish -d config | grep -v ^Debug.enabled.for.category
# REQUIRES: %fish -d config -c '' 2>| grep 'Running out of build directory'

# CHECKERR: config: executable path: {{.*}}/aosh
# CHECKERR: config: Running out of build directory, using paths relative to $CARGO_MANIFEST_DIR ({{.*}})

# NOTE: When our executable is located outside the workspace, this is "/etc".
# CHECKERR: config: paths.sysconf: {{.+}}/etc

# CHECKERR: config: paths.bin: {{.*}}

# NOTE: When our executable is located outside the build directory, these are different.
# CHECKERR: config: paths.data: {{.*}}/share
# CHECKERR: config: paths.man: {{.*/cargo/fish-docs/man|\|not found\|}}
# CHECKERR: config: paths.doc: {{.*/cargo/fish-docs/html|\|not found\|}}

# CHECKERR: config: sourcing {{.+}}/share/config.fish
# CHECKERR: config: sourcing {{.+}}/etc/config.fish
# CHECKERR: config: not sourcing {{.*}}/xdg_config_home/aosh/config.fish (not readable or does not exist)

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the program says
# its name, aosh, where fish's says fish, as the checks above now hold it
# (the coordinator's ruling 7 of 2026-12-29) (GPLv2 2(a) notice).
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the Shell's
# configuration is read from its own place, aosh, where fish's is read from
# fish (the coordinator's ruling 7 of 2026-12-29) (GPLv2 2(a) notice).
# And on 2026-12-29: the language's own configuration, share/config.fish, is
# read from the Shell's data directory, where fish's was embedded in the
# program and read without a word, and so is said among the files sourced
# (GPLv2 2(a) notice).
