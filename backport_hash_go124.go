//go:build !go1.25

package tls

import "hash"

// Standard hashes on these versions use the binary marshaling fallback.
type hashCloner interface {
	hash.Hash
	Clone() (hashCloner, error)
}
