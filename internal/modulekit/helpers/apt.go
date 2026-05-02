package helpers

import (
	"errors"

	"atomos/internal/modulekit"
)

// AptUpdate runs `apt-get update` inside the chroot. The caller is
// responsible for not running it once per package install; modules should
// call it at most once per pipeline step.
func AptUpdate(ctx modulekit.Context) error {
	return ctx.Exec().RunFakeroot([]string{"apt-get", "update"}, modulekit.RunOptions{
		Env: defaultAptEnv(),
	})
}

// AptInstall installs packages with `apt-get install`. Recommends are
// disabled by default. The call is wrapped in fakeroot because postinst
// scripts of some packages chown to non-root uids, which fails under our
// single-uid namespace.
func AptInstall(ctx modulekit.Context, packages []string, recommends bool) error {
	if len(packages) == 0 {
		return errors.New("apt: no packages requested")
	}
	args := []string{"apt-get", "install", "-y"}
	if !recommends {
		args = append(args, "--no-install-recommends")
	}
	args = append(args, "--")
	args = append(args, packages...)
	return ctx.Exec().RunFakeroot(args, modulekit.RunOptions{Env: defaultAptEnv()})
}

// AptEnsureInstalled installs packages only if at least one of them is
// missing. Packages are detected via `dpkg-query -W` exit codes.
func AptEnsureInstalled(ctx modulekit.Context, packages ...string) error {
	missing := []string{}
	for _, p := range packages {
		err := ctx.Exec().Run([]string{"dpkg-query", "-W", p}, modulekit.RunOptions{})
		if err != nil {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return AptInstall(ctx, missing, false)
}

func defaultAptEnv() map[string]string {
	return map[string]string{
		"DEBIAN_FRONTEND": "noninteractive",
		"LC_ALL":          "C.UTF-8",
		"LANG":            "C.UTF-8",
		"PATH":            "/usr/sbin:/usr/bin:/sbin:/bin",
	}
}
