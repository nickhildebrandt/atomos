dnl A run-check, as autoconf writes one, against the probe library
dnl (probe.c): configured with LIBS=-lprobe, its directory in LDFLAGS and
dnl LD_LIBRARY_PATH. config-ran.log: the directory as any other;
dnl config.log: the directory bind-mounted noexec, as a `link` input is
dnl laid, in a user and mount namespace (unshare -Urm) -- the loader
dnl refuses to map the library and the check answers no.
dnl atomos-build3, 2026-12-24, autoconf 2.72, GCC 14.
AC_INIT([runcheck], [1.0])
AC_PROG_CC
AC_MSG_CHECKING([whether the probe library runs])
AC_RUN_IFELSE([AC_LANG_PROGRAM([[int probe(void);]], [[return probe();]])],
  [AC_MSG_RESULT([yes]); AC_DEFINE([PROBE_RUNS], [1], [the probe library runs])],
  [AC_MSG_RESULT([no])])
AC_OUTPUT
