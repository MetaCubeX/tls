package tls

import (
	"os"
	"testing"
)

func setGODEBUG(t *testing.T, setting string) {
	t.Helper()
	if env := os.Getenv("GODEBUG"); env != "" {
		setting = env + "," + setting
	}
	t.Setenv("GODEBUG", setting)
}
