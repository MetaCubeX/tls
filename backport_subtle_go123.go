//go:build !go1.24

package tls

// Go versions before 1.24 do not expose hardware DIT controls.
func withDataIndependentTiming(f func()) { f() }
