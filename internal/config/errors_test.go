package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMissingRequiredModulesError_Message(t *testing.T) {
	err := &MissingRequiredModulesError{
		Missing: []string{"kernel-install", "hostname"},
	}
	msg := err.Error()
	require.Contains(t, msg, "kernel-install")
	require.Contains(t, msg, "hostname")
	require.Contains(t, msg, "must declare its hostname")
	require.Contains(t, msg, "atomos build")
}

func TestMissingRequiredModulesError_UnknownModule(t *testing.T) {
	err := &MissingRequiredModulesError{Missing: []string{"never-heard-of"}}
	require.Contains(t, err.Error(), "no reason recorded")
}

func TestValidationError_Single(t *testing.T) {
	v := &ValidationError{Issues: []string{"only one"}}
	msg := v.Error()
	require.True(t, strings.HasPrefix(msg, "config validation failed:"))
	require.Contains(t, msg, "only one")
}

func TestValidationError_Multi(t *testing.T) {
	v := &ValidationError{Issues: []string{"first", "second"}}
	msg := v.Error()
	require.Contains(t, msg, "2 issues")
	require.Contains(t, msg, "first")
	require.Contains(t, msg, "second")
}

func TestValidationError_NoneReturnsNil(t *testing.T) {
	v := &ValidationError{}
	require.Nil(t, v.errOrNil())
}
