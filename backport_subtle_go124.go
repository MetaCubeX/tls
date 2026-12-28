//go:build go1.24

package tls

import "crypto/subtle"

func withDataIndependentTiming(f func()) { subtle.WithDataIndependentTiming(f) }
