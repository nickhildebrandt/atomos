package users

import (
	"errors"
	"testing"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmpty(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
}

func TestValidate_RootInUsers(t *testing.T) {
	err := (&Config{Users: []User{{Name: "root"}}}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "rootPassword")
}

func TestValidate_DuplicateGroup(t *testing.T) {
	err := (&Config{Groups: []Group{{Name: "g"}, {Name: "g"}}}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate")
}

func TestValidate_DuplicateUser(t *testing.T) {
	err := (&Config{Users: []User{{Name: "u"}, {Name: "u"}}}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate")
}

func TestValidate_OK(t *testing.T) {
	cfg := &Config{
		Groups: []Group{{Name: "wheel"}, {Name: "video", GID: 44}},
		Users: []User{
			{Name: "alice", Groups: []string{"wheel", "video"}, Password: "plain"},
			{Name: "bob"},
		},
		RootPassword: "$6$salt$hash",
	}
	require.NoError(t, cfg.Validate())
}

func TestRun_CreatesGroupsBeforeUsers(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("getent", func(_ []string, _ modulekit.RunOptions) error {
		return errors.New("not found") // user does not yet exist
	})
	require.NoError(t, Module{}.Run(c, &Config{
		Groups: []Group{{Name: "wheel"}},
		Users:  []User{{Name: "alice"}},
	}))
	calls := c.Exe.Calls()
	var groupIdx, userIdx int = -1, -1
	for i, call := range calls {
		switch call.Argv[0] {
		case "groupadd":
			groupIdx = i
		case "useradd":
			userIdx = i
		}
	}
	require.NotEqual(t, -1, groupIdx)
	require.NotEqual(t, -1, userIdx)
	require.Less(t, groupIdx, userIdx, "groupadd must run before useradd")
}

func TestRun_CreatesUserWithDefaults(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("getent", func(_ []string, _ modulekit.RunOptions) error {
		return errors.New("not found") // user does not exist
	})
	require.NoError(t, Module{}.Run(c, &Config{Users: []User{{Name: "alice"}}}))

	call, ok := c.Exe.Find("useradd")
	require.True(t, ok)
	require.Contains(t, call.Argv, "-m", "should create home by default")
	require.Contains(t, call.Argv, "-s", "shell flag must be set")
	idx := indexOf(call.Argv, "-s")
	require.Equal(t, "/bin/bash", call.Argv[idx+1])
	require.Contains(t, call.Argv, "alice", "username appears as last arg")
}

func TestRun_ModifiesExistingUser(t *testing.T) {
	c := mockctx.New(t)
	// getent succeeds → user exists → use usermod
	require.NoError(t, Module{}.Run(c, &Config{
		Users: []User{{Name: "alice", Shell: "/bin/zsh", Groups: []string{"wheel"}}},
	}))
	call, ok := c.Exe.Find("usermod")
	require.True(t, ok, "calls: %s", c.Exe.String())
	require.Contains(t, call.Argv, "-aG", "should append groups, not replace")
	require.Contains(t, call.Argv, "wheel")
	require.Contains(t, call.Argv, "/bin/zsh")
}

func TestRun_RootPasswordViaChpasswd(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{RootPassword: "secret"}))
	call, ok := c.Exe.Find("chpasswd")
	require.True(t, ok)
	require.NotContains(t, call.Argv, "-e", "plaintext should not get -e")
	require.NotNil(t, call.Opts.Stdin)
}

func TestRun_RootPasswordPreHashed(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{RootPassword: "$6$salt$hashvalue"}))
	call, ok := c.Exe.Find("chpasswd")
	require.True(t, ok)
	require.Contains(t, call.Argv, "-e", "pre-hashed must use -e")
}

func TestIsPreHashed(t *testing.T) {
	require.True(t, isPreHashed("$6$salt$hash"))
	require.True(t, isPreHashed("$y$j9T$abc$xyz"))
	require.False(t, isPreHashed("plaintext"))
	require.False(t, isPreHashed(""))
	require.False(t, isPreHashed("$1$only-two-dollars"))
	require.False(t, isPreHashed("$6$salt with space$hash"))
}

func TestUserExists(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("getent", func(_ []string, _ modulekit.RunOptions) error { return nil })
	require.True(t, userExists(c, "alice"))

	c2 := mockctx.New(t)
	c2.Exe.On("getent", func(_ []string, _ modulekit.RunOptions) error {
		return errors.New("not found")
	})
	require.False(t, userExists(c2, "missing"))
}

func TestModule_ID(t *testing.T) {
	require.Equal(t, "users", Module{}.ID())
}

func indexOf(haystack []string, needle string) int {
	for i, s := range haystack {
		if s == needle {
			return i
		}
	}
	return -1
}
