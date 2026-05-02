package helpers

import "atomos/internal/modulekit"

// DpkgReconfigure runs dpkg-reconfigure on a package non-interactively.
func DpkgReconfigure(ctx modulekit.Context, pkg string) error {
	return ctx.Exec().RunFakeroot(
		[]string{"dpkg-reconfigure", "-f", "noninteractive", pkg},
		modulekit.RunOptions{Env: defaultAptEnv()},
	)
}
