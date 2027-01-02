# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the file
# it writes names the Shell's own configuration and no web configuration,
# manual page or release notes, which are not taken, and its message names
# the program, aosh (GPLv2 2(a) notice).
# localization: skip(private)
function __fish_theme_freeze
    set -l data_source $argv[1]
    set -l theme_data $argv[2..]
    set -l relative_path conf.d/fish_frozen_theme.fish
    __fish_backup_config_files $relative_path

    set -l help_section interactive#syntax-highlighting
    status get-file help_sections | string match -q $help_section
    or echo "aosh: internal error: missing help section '$help_section'"

    mkdir -p -- $__fish_config_dir/conf.d
    printf >$__fish_config_dir/$relative_path %s\n \
        $(test $data_source = __fish_theme_migrate &&
            echo "\
# This file was created by aosh, to migrate theme variables from
# universal to global scope, as fish 4.3 did.") \
        "\
# To customize your theme, delete this file and see
#     help $help_section
# for appropriate commands to add to ~/.config/aosh/config.fish instead." \
        "" \
        'set --global '$theme_data
end
