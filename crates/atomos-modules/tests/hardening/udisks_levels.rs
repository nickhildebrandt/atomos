// SPDX-License-Identifier: Apache-2.0

//! udisks's levels of mount options as udisks reads them, for the hardening
//! tests of what is laid for udisks: its built-in level, word for word, and
//! how a level is read, merged and asked (UDF, mounted read-only through
//! udisks).

/// udisks 2.10.1's built-in options, `data/builtin_mount_options.conf` of
/// its source as Debian 13 builds it, word for word: the level the file
/// laid here overrides.
pub(super) const UDISKS_BUILT_IN: &str = "\
[defaults]
allow=exec,noexec,nodev,nosuid,atime,noatime,nodiratime,relatime,strictatime,lazytime,ro,rw,sync,dirsync,noload,acl,nosymfollow

vfat_defaults=uid=$UID,gid=$GID,shortname=mixed,utf8=1,showexec,flush
vfat_allow=uid=$UID,gid=$GID,flush,utf8,shortname,umask,dmask,fmask,codepage,iocharset,usefree,showexec

exfat_defaults=uid=$UID,gid=$GID,iocharset=utf8,errors=remount-ro
exfat_allow=uid=$UID,gid=$GID,dmask,errors,fmask,iocharset,namecase,umask

ntfs:ntfs_defaults=uid=$UID,gid=$GID,windows_names
ntfs:ntfs_allow=uid=$UID,gid=$GID,umask,dmask,fmask,locale,norecover,ignore_case,windows_names,compression,nocompression,big_writes

ntfs:ntfs3_defaults=uid=$UID,gid=$GID
ntfs:ntfs3_allow=uid=$UID,gid=$GID,umask,dmask,fmask,iocharset,discard,nodiscard,sparse,nosparse,hidden,nohidden,sys_immutable,nosys_immutable,showmeta,noshowmeta,prealloc,noprealloc,hide_dot_files,nohide_dot_files,windows_names,nocase,case

ntfs_drivers=ntfs3,ntfs

iso9660_defaults=uid=$UID,gid=$GID,iocharset=utf8,mode=0400,dmode=0500
iso9660_allow=uid=$UID,gid=$GID,norock,nojoliet,iocharset,mode,dmode

udf_defaults=uid=$UID,gid=$GID,iocharset=utf8
udf_allow=uid=$UID,gid=$GID,iocharset,utf8,umask,mode,dmode,unhide,undelete

hfsplus_defaults=uid=$UID,gid=$GID,nls=utf8
hfsplus_allow=uid=$UID,gid=$GID,creator,type,umask,session,part,decompose,nodecompose,force,nls

btrfs_allow=compress,compress-force,datacow,nodatacow,datasum,nodatasum,autodefrag,noautodefrag,degraded,device,discard,nodiscard,subvol,subvolid,space_cache

f2fs_allow=discard,nodiscard,compress_algorithm,compress_log_size,compress_extension,alloc_mode

xfs_allow=discard,nodiscard,inode32,largeio,wsync

reiserfs_allow=hashed_relocation,no_unhashed_relocation,noborder,notail

ext2_defaults=errors=remount-ro
ext2_allow=errors=remount-ro

ext3_defaults=errors=remount-ro
ext3_allow=errors=remount-ro

ext4_defaults=errors=remount-ro
ext4_allow=errors=remount-ro
";

/// One level of udisks's options, its `[defaults]` group: each filesystem's
/// key -- `udf`, `ntfs:ntfs3`, or `defaults` for every filesystem's -- with
/// its `allow` and its `defaults` where the level says them.
#[derive(Debug, Default)]
pub(super) struct Level {
    pub(super) allow: std::collections::BTreeMap<String, Vec<String>>,
    pub(super) defaults: std::collections::BTreeMap<String, Vec<String>>,
}

/// A level as udisks reads it (`udiskslinuxmountoptions.c`, 2.10.1): an INI
/// file of `[defaults]` alone here, a key `allow` or `defaults` for every
/// filesystem and `<filesystem>_allow` or `<filesystem>_defaults` for one;
/// `_drivers` names drivers and no option. A key said twice, which udisks
/// warns of and takes the last of, fails here.
pub(super) fn level(text: &str) -> Level {
    let mut level = Level::default();
    let mut groups = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(group) = line.strip_prefix('[') {
            groups.push(group.trim_end_matches(']').to_owned());
            continue;
        }
        let (key, value) = line.split_once('=').expect("a key and its value");
        let options: Vec<String> = value
            .split(',')
            .filter(|option| !option.is_empty())
            .map(str::to_owned)
            .collect();
        let (set, filesystem) = if let Some(filesystem) = key.strip_suffix("_allow") {
            (&mut level.allow, filesystem)
        } else if let Some(filesystem) = key.strip_suffix("_defaults") {
            (&mut level.defaults, filesystem)
        } else if key == "allow" {
            (&mut level.allow, "defaults")
        } else if key == "defaults" {
            (&mut level.defaults, "defaults")
        } else {
            assert!(key.ends_with("_drivers"), "a key udisks ignores: {key}");
            continue;
        };
        assert!(
            set.insert(filesystem.to_owned(), options).is_none(),
            "{key} said twice"
        );
    }
    assert_eq!(groups, ["defaults"], "one group, udisks's common one");
    level
}

/// What udisks lets a filesystem's mount have and gives it unasked, with the
/// file laid here over its own: each set of a level replaces the one below
/// it, and then every filesystem's sets are merged into this one's, in that
/// order (`compute_mount_options_for_fs_type`).
pub(super) fn computed(
    laid: &Level,
    built_in: &Level,
    filesystem: &str,
) -> (Vec<String>, Vec<String>) {
    let set = |of: fn(&Level) -> &std::collections::BTreeMap<String, Vec<String>>, key: &str| {
        of(laid)
            .get(key)
            .or_else(|| of(built_in).get(key))
            .cloned()
            .unwrap_or_default()
    };
    let merged = |of: fn(&Level) -> &std::collections::BTreeMap<String, Vec<String>>| {
        let mut options = set(of, filesystem);
        for option in set(of, "defaults") {
            if !options.contains(&option) {
                options.push(option);
            }
        }
        options
    };
    (
        merged(|level| &level.allow),
        merged(|level| &level.defaults),
    )
}

/// Whether udisks lets a mount have `option` (`is_mount_option_allowed`):
/// the very `name=value` allowed, a value the caller's own where `name=$UID`
/// or `name=$GID` is, or the name allowed with any value.
pub(super) fn allowed(allow: &[String], option: &str) -> bool {
    let name = option.split_once('=').map_or(option, |(name, _)| name);
    allow.iter().any(|allowed| {
        allowed == option
            || allowed == name
            || allowed == &format!("{name}=")
            || allowed == &format!("{name}=$UID")
            || allowed == &format!("{name}=$GID")
    })
}

/// A machine whose configuration installs udisks.
pub(super) const WITH_UDISKS: &str = "packages:\n  - udisks2\n";
