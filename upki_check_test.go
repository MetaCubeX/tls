// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/cryptobyte"
	"github.com/metacubex/x509"
)

const (
	upkiCheckTestLeafSerial         int64         = 42
	upkiCheckTestIssuerSerial       int64         = 100
	upkiCheckTestOtherIssuerSerial  int64         = 101
	upkiCheckTestSCTTime            upkiTimestamp = 1000
	upkiCheckTestCoverageLow        upkiTimestamp = 0
	upkiCheckTestCoverageHigh       upkiTimestamp = 2000
	upkiCheckTestNarrowCoverageLow  upkiTimestamp = 500
	upkiCheckTestNarrowCoverageHigh upkiTimestamp = 1500
)

// TestUPKICheck exercises the complete lookup path from certificate inputs through
// index selection, filter parsing, and the final aggregate result.
func TestUPKICheck(t *testing.T) {
	t.Parallel()

	coveredLog := upkiFilledLogID(0x11)
	issuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestIssuerSerial))
	otherIssuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestOtherIssuerSerial))
	issuerHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	otherHash := sha256.Sum256(otherIssuer.RawSubjectPublicKeyInfo)
	coverage := []upkiTestCoverage{{
		logID: coveredLog, low: upkiCheckTestNarrowCoverageLow, high: upkiCheckTestNarrowCoverageHigh,
	}}
	index := upkiEncodeTestIndex([]upkiTestIndexFilter{{
		filename: "test.filter",
		coverage: []upkiTestIndexCoverage{{
			logID: coveredLog, low: upkiCheckTestNarrowCoverageLow, high: upkiCheckTestNarrowCoverageHigh,
		}},
	}})
	sct := upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{logID: coveredLog, timestamp: upkiCheckTestSCTTime}))
	uncoveredSCT := upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{logID: upkiFilledLogID(0x77), timestamp: upkiCheckTestSCTTime}))
	malformedSCT := pkix.Extension{Id: upkiEmbeddedSCTOID, Value: []byte{0x04, 0x05, 0}}

	// Each case ends upkiCheck at a different point: a conclusive answer from a
	// filter (revoked or not revoked), an inconclusive result before any
	// filter is consulted (no covering filter, the issuer not enrolled, or no
	// SCTs at all), or an error from a malformed SCT extension.
	tests := []struct {
		name    string
		leaf    *x509.Certificate
		issuer  *x509.Certificate
		index   []byte
		filter  []byte
		want    upkiResult
		wantErr bool
	}{
		{
			name:   "revoked",
			leaf:   upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct),
			issuer: issuer,
			index:  index,
			filter: upkiEncodeTestFilter(coverage, []upkiTestBlock{{issuer: issuerHash, inverted: 1}}, 0),
			want:   upkiRevoked,
		},
		{
			name:   "not revoked",
			leaf:   upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct),
			issuer: issuer,
			index:  index,
			filter: upkiEncodeTestFilter(coverage, []upkiTestBlock{{issuer: issuerHash}}, 0),
			want:   upkiNotRevoked,
		},
		{
			name:   "SCT not covered",
			leaf:   upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &uncoveredSCT),
			issuer: issuer,
			index:  index,
			filter: upkiEncodeTestFilter(coverage, []upkiTestBlock{{issuer: issuerHash, inverted: 1}}, 0),
			want:   upkiNotCovered,
		},
		{
			name:   "issuer not enrolled",
			leaf:   upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct),
			issuer: issuer,
			index:  index,
			filter: upkiEncodeTestFilter(coverage, []upkiTestBlock{{issuer: otherHash, inverted: 1}}, 0),
			want:   upkiNotCovered,
		},
		{
			name:   "no SCTs",
			leaf:   upkiNewTestCertificate(t, big.NewInt(upkiCheckTestLeafSerial)),
			issuer: issuer,
			index:  []byte("not read"),
			want:   upkiNotCovered,
		},
		{
			name:    "malformed SCTs",
			leaf:    upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &malformedSCT),
			issuer:  issuer,
			index:   index,
			filter:  upkiEncodeTestFilter(coverage, []upkiTestBlock{{issuer: issuerHash}}, 0),
			want:    upkiNotCovered,
			wantErr: true,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			filters := map[string][]byte{}
			if test.filter != nil {
				filters["test.filter"] = test.filter
			}
			dir, indexFile := upkiWriteTestCache(t, test.index, filters)
			got, err := upkiCheck(dir, indexFile, [][]*x509.Certificate{{test.leaf, test.issuer}})
			if (err != nil) != test.wantErr {
				t.Fatalf("Check error = %v, wantErr %v", err, test.wantErr)
			}
			if got != test.want {
				t.Errorf("Check = %v, want %v", got, test.want)
			}
		})
	}
}

// TestUPKICheckAggregatesFilters verifies that inconclusive and good answers do
// not hide a later revocation, while a revocation stops further file reads.
func TestUPKICheckAggregatesFilters(t *testing.T) {
	t.Parallel()

	logA, logB := upkiFilledLogID(0x11), upkiFilledLogID(0x22)
	issuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestIssuerSerial))
	otherIssuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestOtherIssuerSerial))
	issuerHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	otherHash := sha256.Sum256(otherIssuer.RawSubjectPublicKeyInfo)
	coverageA := upkiTestCoverage{logID: logA, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	coverageB := upkiTestCoverage{logID: logB, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	indexCoverageA := upkiTestIndexCoverage{logID: logA, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	indexCoverageB := upkiTestIndexCoverage{logID: logB, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	scts := upkiTestSCTExtension(t,
		upkiSerializedSCT(upkiSCT{logID: logA, timestamp: upkiCheckTestSCTTime}),
		upkiSerializedSCT(upkiSCT{logID: logB, timestamp: upkiCheckTestSCTTime}))
	leaf := upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &scts)

	filter := func(coverage upkiTestCoverage, issuer upkiIssuerSPKIHash, inverted uint8) []byte {

		return upkiEncodeTestFilter([]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: issuer, inverted: inverted}}, 0)
	}
	tests := []struct {
		name    string
		index   []upkiTestIndexFilter
		filters map[string][]byte
		want    upkiResult
	}{
		{
			name: "continues past not enrolled",
			index: []upkiTestIndexFilter{
				{filename: "first.filter", coverage: []upkiTestIndexCoverage{indexCoverageA}},
				{filename: "second.filter", coverage: []upkiTestIndexCoverage{indexCoverageB}},
			},
			filters: map[string][]byte{
				"first.filter":  filter(coverageA, otherHash, 1),
				"second.filter": filter(coverageB, issuerHash, 1),
			},
			want: upkiRevoked,
		},
		{
			name: "revocation wins after good result",
			index: []upkiTestIndexFilter{
				{filename: "first.filter", coverage: []upkiTestIndexCoverage{indexCoverageA}},
				{filename: "second.filter", coverage: []upkiTestIndexCoverage{indexCoverageB}},
			},
			filters: map[string][]byte{
				"first.filter":  filter(coverageA, issuerHash, 0),
				"second.filter": filter(coverageB, issuerHash, 1),
			},
			want: upkiRevoked,
		},
		{
			name: "revocation short circuits",
			index: []upkiTestIndexFilter{
				{filename: "first.filter", coverage: []upkiTestIndexCoverage{indexCoverageA}},
				{filename: "missing.filter", coverage: []upkiTestIndexCoverage{indexCoverageB}},
			},
			filters: map[string][]byte{"first.filter": filter(coverageA, issuerHash, 1)},
			want:    upkiRevoked,
		},
		{
			name: "all filters not enrolled",
			index: []upkiTestIndexFilter{
				{filename: "first.filter", coverage: []upkiTestIndexCoverage{indexCoverageA}},
				{filename: "second.filter", coverage: []upkiTestIndexCoverage{indexCoverageB}},
			},
			filters: map[string][]byte{
				"first.filter":  filter(coverageA, otherHash, 1),
				"second.filter": filter(coverageB, otherHash, 1),
			},
			want: upkiNotCovered,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir, indexFile := upkiWriteTestCache(t, upkiEncodeTestIndex(test.index), test.filters)
			got, err := upkiCheck(dir, indexFile, [][]*x509.Certificate{{leaf, issuer}})
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got != test.want {
				t.Errorf("Check = %v, want %v", got, test.want)
			}
		})
	}
}

// TestUPKICheckInconsistentIndex covers the integrity rule for disagreement
// between index coverage and a selected filter's own coverage metadata.
// TestUPKICheckInconsistentIndex covers filters whose own coverage disagrees with
// the index entry that selected them. Such a filter cannot answer, so the
// result is upkiNotCovered rather than an error, and another selected filter can
// still answer.
func TestUPKICheckInconsistentIndex(t *testing.T) {
	t.Parallel()

	log := upkiFilledLogID(0x11)
	issuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestIssuerSerial))
	otherIssuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestOtherIssuerSerial))
	issuerHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	otherHash := sha256.Sum256(otherIssuer.RawSubjectPublicKeyInfo)
	sct := upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{logID: log, timestamp: upkiCheckTestSCTTime}))
	leaf := upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct)
	indexCoverage := upkiTestIndexCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	disagreeingCoverage := upkiTestCoverage{logID: upkiFilledLogID(0x22), low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	covered := upkiTestCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}

	tests := []struct {
		name    string
		index   []upkiTestIndexFilter
		filters map[string][]byte
	}{
		{
			name:  "every selected filter disagrees",
			index: []upkiTestIndexFilter{{filename: "bad.filter", coverage: []upkiTestIndexCoverage{indexCoverage}}},
			filters: map[string][]byte{"bad.filter": upkiEncodeTestFilter(
				[]upkiTestCoverage{disagreeingCoverage}, []upkiTestBlock{{issuer: issuerHash}}, 0)},
		},
		{
			name: "not enrolled filter confirms coverage",
			index: []upkiTestIndexFilter{
				{filename: "bad.filter", coverage: []upkiTestIndexCoverage{indexCoverage}},
				{filename: "covered.filter", coverage: []upkiTestIndexCoverage{indexCoverage}},
			},
			filters: map[string][]byte{
				"bad.filter": upkiEncodeTestFilter(
					[]upkiTestCoverage{disagreeingCoverage}, []upkiTestBlock{{issuer: issuerHash}}, 0),
				"covered.filter": upkiEncodeTestFilter(
					[]upkiTestCoverage{covered}, []upkiTestBlock{{issuer: otherHash}}, 0),
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir, indexFile := upkiWriteTestCache(t, upkiEncodeTestIndex(test.index), test.filters)
			got, err := upkiCheck(dir, indexFile, [][]*x509.Certificate{{leaf, issuer}})
			if err != nil || got != upkiNotCovered {
				t.Fatalf("Check = %v, %v, want NotCovered, nil", got, err)
			}
		})
	}
}

// TestUPKICheckAggregatesChains verifies that every distinct issuer key among the
// verified paths is considered: revocation on any path wins, while one
// conclusive good path is sufficient when the remaining paths cannot answer.
//
// Chains returned by x509 verification all have an issuer that verified the
// leaf's signature, so they share one issuer key. Distinct lookup keys arise
// only when intermediates encode that key with different SPKI bytes. Two
// issuer certificates with different keys stand in for that case here.
func TestUPKICheckAggregatesChains(t *testing.T) {
	t.Parallel()

	log := upkiFilledLogID(0x11)
	issuerA := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestIssuerSerial))
	issuerB := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestOtherIssuerSerial))
	hashA := sha256.Sum256(issuerA.RawSubjectPublicKeyInfo)
	hashB := sha256.Sum256(issuerB.RawSubjectPublicKeyInfo)
	coverage := upkiTestCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	indexCoverage := upkiTestIndexCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	sct := upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{logID: log, timestamp: upkiCheckTestSCTTime}))
	leaf := upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct)

	tests := []struct {
		name    string
		filters map[string][]byte
		chains  [][]*x509.Certificate
		want    upkiResult
	}{
		{
			name: "revocation on alternate chain wins",
			filters: map[string][]byte{
				"good.filter":    upkiEncodeTestFilter([]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: hashA}}, 0),
				"revoked.filter": upkiEncodeTestFilter([]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: hashB, inverted: 1}}, 0),
			},
			chains: [][]*x509.Certificate{{leaf, issuerA}, {leaf, issuerB}},
			want:   upkiRevoked,
		},
		{
			name: "good chain and uncovered alternate",
			filters: map[string][]byte{
				"good.filter":    upkiEncodeTestFilter([]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: hashA}}, 0),
				"revoked.filter": upkiEncodeTestFilter([]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: upkiIssuerSPKIHash{0xff}, inverted: 1}}, 0),
			},
			chains: [][]*x509.Certificate{{leaf, issuerA}, {leaf, issuerB}, {leaf}},
			want:   upkiNotRevoked,
		},
	}
	index := upkiEncodeTestIndex([]upkiTestIndexFilter{
		{filename: "good.filter", coverage: []upkiTestIndexCoverage{indexCoverage}},
		{filename: "revoked.filter", coverage: []upkiTestIndexCoverage{indexCoverage}},
	})
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir, indexFile := upkiWriteTestCache(t, index, test.filters)
			got, err := upkiCheck(dir, indexFile, test.chains)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Errorf("Check = %v, want %v", got, test.want)
			}
		})
	}
}

// TestUPKICheckReopensIndex simulates the cache publication protocol around a
// held index descriptor and verifies successful, bounded, and missing-data
// retry outcomes.
func TestUPKICheckReopensIndex(t *testing.T) {
	t.Parallel()

	log := upkiFilledLogID(0x11)
	issuer := upkiNewTestCertificate(t, big.NewInt(upkiCheckTestIssuerSerial))
	issuerHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	coverage := upkiTestCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	indexCoverage := upkiTestIndexCoverage{logID: log, low: upkiCheckTestCoverageLow, high: upkiCheckTestCoverageHigh}
	sct := upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{logID: log, timestamp: upkiCheckTestSCTTime}))
	leaf := upkiNewTestCertificateWithExtension(t, big.NewInt(upkiCheckTestLeafSerial), &sct)
	chain := [][]*x509.Certificate{{leaf, issuer}}
	indexNaming := func(filename string) []byte {

		return upkiEncodeTestIndex([]upkiTestIndexFilter{{filename: filename, coverage: []upkiTestIndexCoverage{indexCoverage}}})
	}

	t.Run("superseded index", func(t *testing.T) {
		t.Parallel()
		dir, oldIndex := upkiWriteTestCache(t, indexNaming("old.filter"), nil)
		if err := os.WriteFile(filepath.Join(dir, "new.filter"), upkiEncodeTestFilter(
			[]upkiTestCoverage{coverage}, []upkiTestBlock{{issuer: issuerHash, inverted: 1}}, 0), 0o644); err != nil {
			t.Fatal(err)
		}
		upkiReplaceTestIndex(t, dir, indexNaming("new.filter"))
		got, err := upkiCheck(dir, oldIndex, chain)
		if err != nil || got != upkiRevoked {
			t.Fatalf("Check = %v, %v, want Revoked, nil", got, err)
		}
	})

	t.Run("retries bounded", func(t *testing.T) {
		t.Parallel()
		// The index names a filter file that never appears, so every reopen
		// finds the same index and the same missing file. upkiCheck must give up
		// after upkiMaxIndexReopens and report the missing file instead of
		// retrying forever.
		dir, indexFile := upkiWriteTestCache(t, indexNaming("missing.filter"), nil)
		got, err := upkiCheck(dir, indexFile, chain)
		if !errors.Is(err, os.ErrNotExist) || got != upkiNotCovered {
			t.Fatalf("Check = %v, %v, want NotCovered and os.ErrNotExist", got, err)
		}
	})

	t.Run("index removed before retry", func(t *testing.T) {
		t.Parallel()
		dir, indexFile := upkiWriteTestCache(t, indexNaming("missing.filter"), nil)
		if err := os.Remove(filepath.Join(dir, upkiIndexFilename)); err != nil {
			t.Fatal(err)
		}
		got, err := upkiCheck(dir, indexFile, chain)
		if !errors.Is(err, upkiErrNoData) || got != upkiNotCovered {
			t.Fatalf("Check = %v, %v, want NotCovered and ErrNoData", got, err)
		}
	})
}

func TestUPKICheckErrors(t *testing.T) {
	t.Parallel()

	dir, indexFile := upkiWriteTestCache(t, nil, nil)
	if got, err := upkiCheck(dir, indexFile, nil); err == nil || got != upkiNotCovered {
		t.Fatalf("Check(nil) = %v, %v, want NotCovered and an error", got, err)
	}

	indexFile, err := os.Open(filepath.Join(dir, upkiIndexFilename))
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		Extensions:        []pkix.Extension{upkiTestSCTExtension(t, upkiSerializedSCT(upkiSCT{}))},
		RawTBSCertificate: []byte{0xde, 0xad},
	}
	if got, err := upkiCheck(dir, indexFile, [][]*x509.Certificate{{leaf, upkiNewTestCertificate(t, big.NewInt(1))}}); !errors.Is(err, upkiErrMalformedTBSCertificate) || got != upkiNotCovered {
		t.Fatalf("Check(malformed serial) = %v, %v", got, err)
	}
}

func TestUPKICheckClosesIndex(t *testing.T) {
	t.Parallel()

	dir, indexFile := upkiWriteTestCache(t, []byte("not read"), nil)
	leaf := upkiNewTestCertificate(t, big.NewInt(1))
	if _, err := upkiCheck(dir, indexFile, [][]*x509.Certificate{{leaf, leaf}}); err != nil {
		t.Fatal(err)
	}
	if err := indexFile.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("second index Close error = %v, want os.ErrClosed", err)
	}
}

func TestUPKIExtractSCTs(t *testing.T) {
	t.Parallel()

	sctA := upkiSCT{logID: upkiFilledLogID(0x11), timestamp: 1700000000000}
	sctB := upkiSCT{logID: upkiFilledLogID(0x22), timestamp: 1700000123456}
	tests := []struct {
		name string
		cert *x509.Certificate
		want []upkiSCT
	}{
		{
			name: "absent",
			cert: &x509.Certificate{},
		},
		{
			name: "multiple",
			cert: upkiCertificateWithSCTExtension(t, upkiSerializedSCT(sctA), upkiSerializedSCT(sctB)),
			want: []upkiSCT{sctA, sctB},
		},
		{
			// An SCT whose version byte is not 0 (v1) is skipped without
			// parsing its body, so everything after the version is arbitrary.
			name: "unknown version ignored",
			cert: upkiCertificateWithSCTExtension(t,
				upkiSerializedSCT(sctA),
				append([]byte{1}, []byte("arbitrary")...),
				upkiSerializedSCT(sctB)),
			want: []upkiSCT{sctA, sctB},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := upkiExtractSCTs(test.cert)
			if err != nil {
				t.Fatalf("ExtractSCTs: %v", err)
			}
			if !slicesEqual(got, test.want) {
				t.Fatalf("ExtractSCTs = %v, want %v", got, test.want)
			}
		})
	}
}

func TestUPKIExtractSCTsMalformed(t *testing.T) {
	t.Parallel()

	valid := upkiSCTExtensionValue(t, upkiSerializedSCT(upkiSCT{}))
	// The extension value nests four length-delimited layers: an ASN.1
	// OCTET STRING, a uint16-prefixed SCT list, a uint16-prefixed
	// serialized SCT, and inside it the fixed fields (version, 32-byte log
	// ID, 8-byte timestamp) followed by uint16-prefixed CT extensions. Each
	// case truncates or pads one layer.
	tests := []struct {
		name  string
		value []byte
	}{
		{
			// OCTET STRING tag 0x04 claiming 5 content bytes, with one.
			name:  "outer wrapper truncated",
			value: []byte{0x04, 0x05, 0x00},
		},
		{
			// A byte after the end of the OCTET STRING.
			name:  "outer wrapper trailing data",
			value: append(bytes.Clone(valid), 0),
		},
		{
			// SCT list length 5 (0x0005), with one byte following.
			name:  "SCT list truncated",
			value: upkiASN1OctetString(t, []byte{0, 5, 0}),
		},
		{
			// SCT list length 3 holding a serialized SCT length of 5
			// (0x0005) with one byte following.
			name:  "serialized SCT length truncated",
			value: upkiASN1OctetString(t, []byte{0, 3, 0, 5, 0}),
		},
		{
			// A zero-length serialized SCT, so no version byte.
			name:  "version missing",
			value: upkiSCTExtensionValue(t, nil),
		},
		{
			// Version 0 (v1) followed by one byte of the 32-byte log ID.
			name:  "log ID truncated",
			value: upkiSCTExtensionValue(t, []byte{0, 1}),
		},
		{
			// Version and log ID, with no timestamp.
			name:  "timestamp truncated",
			value: upkiSCTExtensionValue(t, append([]byte{0}, make([]byte, 32)...)),
		},
		{
			// Version, log ID and timestamp, with no CT extensions length.
			name:  "extensions truncated",
			value: upkiSCTExtensionValue(t, append(append([]byte{0}, make([]byte, 32)...), make([]byte, 8)...)),
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cert := &x509.Certificate{Extensions: []pkix.Extension{{
				Id:    upkiEmbeddedSCTOID,
				Value: test.value,
			}}}
			if _, err := upkiExtractSCTs(cert); !errors.Is(err, upkiErrMalformedSCTExtension) {
				t.Fatalf("ExtractSCTs error = %v, want errMalformedSCTExtension", err)
			}
		})
	}
}

func TestUPKIRawSerial(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		serial *big.Int
		want   []byte
	}{
		{"ordinary", big.NewInt(42), []byte{42}},
		{
			// A positive serial whose top bit is set. DER encodes it with
			// a leading 0x00 so the INTEGER is not read as negative, and
			// upkiRawSerial must keep that byte, unlike big.Int.Bytes.
			name:   "leading sign byte",
			serial: new(big.Int).SetBytes([]byte{0x80, 0xab, 0xcd, 0xef}),
			want:   []byte{0, 0x80, 0xab, 0xcd, 0xef},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := upkiRawSerial(upkiNewTestCertificate(t, test.serial))
			if err != nil {
				t.Fatalf("rawSerial: %v", err)
			}
			if !bytes.Equal(got, test.want) {
				t.Fatalf("rawSerial = %x, want %x", got, test.want)
			}
		})
	}
}

func TestUPKIRawSerialMalformed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		tbs  []byte
	}{
		{
			// Not a SEQUENCE (tag 0x30), so TBSCertificate cannot be entered.
			name: "outer sequence",
			tbs:  []byte{0xde, 0xad},
		},
		{
			// An empty SEQUENCE: no version and no serialNumber INTEGER.
			name: "serial",
			tbs:  []byte{0x30, 0x00},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cert := &x509.Certificate{RawTBSCertificate: test.tbs}
			if _, err := upkiRawSerial(cert); !errors.Is(err, upkiErrMalformedTBSCertificate) {
				t.Fatalf("rawSerial error = %v, want errMalformedTBSCertificate", err)
			}
		})
	}
}

func upkiCertificateWithSCTExtension(t *testing.T, scts ...[]byte) *x509.Certificate {
	t.Helper()

	return &x509.Certificate{Extensions: []pkix.Extension{upkiTestSCTExtension(t, scts...)}}
}

func upkiTestSCTExtension(t *testing.T, scts ...[]byte) pkix.Extension {
	t.Helper()

	return pkix.Extension{
		Id:    upkiEmbeddedSCTOID,
		Value: upkiSCTExtensionValue(t, scts...),
	}
}

func upkiSCTExtensionValue(t *testing.T, scts ...[]byte) []byte {
	t.Helper()

	var list []byte
	for _, sct := range scts {
		list = binary.BigEndian.AppendUint16(list, uint16(len(sct)))
		list = append(list, sct...)
	}
	inner := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	inner = append(inner, list...)

	return upkiASN1OctetString(t, inner)
}

func upkiSerializedSCT(sct upkiSCT) []byte {
	serialized := []byte{0} // version v1
	serialized = append(serialized, sct.logID[:]...)
	serialized = binary.BigEndian.AppendUint64(serialized, uint64(sct.timestamp))
	// upkiExtractSCTs reads through the CT extensions and then discards the
	// remainder of the length-delimited SCT, so no signature is needed.
	serialized = append(serialized, 0, 0) // empty CtExtensions

	return serialized
}

func upkiASN1OctetString(t *testing.T, contents []byte) []byte {
	t.Helper()

	var builder cryptobyte.Builder
	builder.AddASN1OctetString(contents)
	encoded, err := builder.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	return encoded
}

func upkiFilledLogID(value byte) upkiLogID {
	var id upkiLogID
	for i := range id {
		id[i] = value
	}

	return id
}

func upkiNewTestCertificate(t *testing.T, serial *big.Int) *x509.Certificate {
	t.Helper()
	return upkiNewTestCertificateWithExtension(t, serial, nil)
}

func upkiNewTestCertificateWithExtension(t *testing.T, serial *big.Int, extension *pkix.Extension) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
	}
	if extension != nil {
		template.ExtraExtensions = []pkix.Extension{*extension}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return cert
}

func upkiWriteTestCache(t *testing.T, index []byte, filters map[string][]byte) (string, *os.File) {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, upkiIndexFilename), index, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, data := range filters {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	indexFile, err := upkiOpenIndex(filepath.Join(dir, upkiIndexFilename))
	if err != nil {
		t.Fatal(err)
	}

	return dir, indexFile
}

func upkiReplaceTestIndex(t *testing.T, dir string, data []byte) {
	t.Helper()

	const temporary = "next-index.bin"
	if err := os.WriteFile(filepath.Join(dir, temporary), data, 0o644); err != nil {
		t.Fatal(err)
	}
	// On Windows os.Rename cannot replace an open file. Move the old
	// index aside first, keeping its handle open for the initial lookup.
	index := filepath.Join(dir, upkiIndexFilename)
	if err := os.Rename(index, filepath.Join(dir, "old-index.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, temporary), index); err != nil {
		t.Fatal(err)
	}
}
