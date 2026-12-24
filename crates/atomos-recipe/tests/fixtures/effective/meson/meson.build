# A project with a feature of each kind of default, for the record meson
# keeps of the options a build took (atomos-recipe's tests/effective.rs):
# configured under -Dauto_features=disabled, no feature is decided by what
# the build host holds. No language, so that no compiler is asked.
project('effective', version: '1.0', meson_version: '>=1.1')

# A dependency no build host has: under auto it is looked for, and its
# absence would decide; disabled, it is not looked for; enabled, the
# configuration fails without it.
dependency('atomos-absent-library', required: get_option('absent'))
