package tls

import (
	"os"
	"strings"
)

// godebugSetting reads explicit TLS settings from the environment. As in
// internal/godebug, the last occurrence of a key takes precedence.
type godebugSetting string

func (s godebugSetting) Value() string {
	for env := os.Getenv("GODEBUG"); env != ""; {
		i := strings.LastIndexByte(env, ',')
		name, value, ok := strings.Cut(env[i+1:], "=")
		if ok && name == string(s) {
			return value
		}
		if i < 0 {
			break
		}
		env = env[:i]
	}
	return ""
}
