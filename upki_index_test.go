// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"sync"
	"testing"

	"github.com/metacubex/cryptobyte"
)

func TestUPKIIndexLookup(t *testing.T) {
	t.Parallel()

	const (
		firstIntervalLow   upkiTimestamp = 500
		firstIntervalHigh  upkiTimestamp = 1500
		secondIntervalLow  upkiTimestamp = 2000
		secondIntervalHigh upkiTimestamp = 3000
		queryTime          upkiTimestamp = 1000
	)
	logA, logB := upkiLogID{0xaa}, upkiLogID{0xbb}
	idx := upkiOpenTestIndex(t, upkiEncodeTestIndex([]upkiTestIndexFilter{
		{filename: "a.filter", coverage: []upkiTestIndexCoverage{{logID: logA, low: 100, high: 200}}},
		{filename: "b.filter", coverage: []upkiTestIndexCoverage{
			{logID: logB, low: firstIntervalLow, high: firstIntervalHigh},
			{logID: logB, low: secondIntervalLow, high: secondIntervalHigh},
		}},
	}))
	// Cover both binary-search misses and the inclusive timestamp bounds of
	// each interval recorded for a matching log.
	tests := []struct {
		name string
		log  upkiLogID
		time upkiTimestamp
		want []string
	}{
		{name: "missing log", log: upkiLogID{0xcc}, time: queryTime},
		{name: "below interval", log: logB, time: firstIntervalLow - 1},
		{name: "lower bound", log: logB, time: firstIntervalLow, want: []string{"b.filter"}},
		{name: "inside interval", log: logB, time: queryTime, want: []string{"b.filter"}},
		{name: "upper bound", log: logB, time: firstIntervalHigh, want: []string{"b.filter"}},
		{name: "between intervals", log: logB, time: firstIntervalHigh + 1},
		{name: "above interval", log: logB, time: secondIntervalHigh + 1},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := idx.lookup(test.log, test.time)
			if err != nil {
				t.Fatalf("lookup: %v", err)
			}
			if !slicesEqual(got, test.want) {
				t.Errorf("lookup = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUPKIIndexLookupMultipleFilters(t *testing.T) {
	t.Parallel()

	const queryTime upkiTimestamp = 1000
	log := upkiLogID{1}
	// The middle entry misses queryTime. Lookup must skip it, continue through
	// the entry section, and preserve the order of both covering filters.
	idx := upkiOpenTestIndex(t, upkiEncodeTestIndex([]upkiTestIndexFilter{
		{filename: "first.filter", coverage: []upkiTestIndexCoverage{{logID: log, low: 0, high: 2000}}},
		{filename: "miss.filter", coverage: []upkiTestIndexCoverage{{logID: log, low: 3000, high: 4000}}},
		{filename: "second.filter", coverage: []upkiTestIndexCoverage{{logID: log, low: 500, high: 1500}}},
	}))
	got, err := idx.lookup(log, queryTime)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"first.filter", "second.filter"}
	if !slicesEqual(got, want) {
		t.Fatalf("lookup = %q, want %q", got, want)
	}
}

func TestUPKIIndexMalformedEntry(t *testing.T) {
	t.Parallel()

	const queryTime upkiTimestamp = 150
	log := upkiLogID{0xaa}
	// An out-of-range filter index invalidates the whole entry section, even
	// when the corrupt entry's timestamp interval does not match the query.
	oneEntry := upkiEncodeTestIndex([]upkiTestIndexFilter{{
		filename: "a.filter",
		coverage: []upkiTestIndexCoverage{{logID: log, low: 100, high: 200}},
	}})
	oneEntry[len(oneEntry)-upkiEntrySize+1] = 1

	twoEntries := upkiEncodeTestIndex([]upkiTestIndexFilter{{
		filename: "a.filter",
		coverage: []upkiTestIndexCoverage{
			{logID: log, low: 100, high: 200},
			{logID: log, low: 300, high: 400},
		},
	}})
	twoEntries[len(twoEntries)-upkiEntrySize+1] = 1

	for _, test := range []struct {
		name string
		data []byte
	}{
		{"matching entry", oneEntry},
		{"nonmatching entry", twoEntries},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			idx := upkiOpenTestIndex(t, test.data)
			if _, err := idx.lookup(log, queryTime); !errors.Is(err, upkiErrInvalidIndex) {
				t.Fatalf("lookup error = %v, want errInvalidIndex", err)
			}
		})
	}
}

func TestUPKIIndexLookupConcurrent(t *testing.T) {
	t.Parallel()

	// index documents that lookup is safe for concurrent use. Its tables are
	// immutable after construction and the shared *os.File is accessed only
	// with ReadAt. Exercise that contract across distinct entry sections. The
	// race-enabled test run checks the same access pattern for data races.
	const (
		logCount                       = 8
		workerCount                    = 16
		lookupsPerWorker               = 50
		coverageLow      upkiTimestamp = 0
		coverageHigh     upkiTimestamp = 10
		queryTime        upkiTimestamp = 5
	)
	var filters []upkiTestIndexFilter
	for i := 0; i < logCount; i++ {
		filters = append(filters, upkiTestIndexFilter{
			filename: fmt.Sprintf("filter-%d", i),
			coverage: []upkiTestIndexCoverage{{logID: upkiLogID{byte(i + 1)}, low: coverageLow, high: coverageHigh}},
		})
	}
	idx := upkiOpenTestIndex(t, upkiEncodeTestIndex(filters))

	var wg sync.WaitGroup
	errs := make(chan error, workerCount)
	for worker := 0; worker < workerCount; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iteration := 0; iteration < lookupsPerWorker; iteration++ {
				i := (worker + iteration) % len(filters)
				got, err := idx.lookup(upkiLogID{byte(i + 1)}, queryTime)
				if err != nil {
					errs <- err
					return
				}
				if want := []string{fmt.Sprintf("filter-%d", i)}; !slicesEqual(got, want) {
					errs <- fmt.Errorf("lookup = %q, want %q", got, want)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestUPKIIndexFilenameValidation(t *testing.T) {
	t.Parallel()

	good := []string{
		"a",
		"...",
		"..hidden",
		"AZaz09-._",
		"1234567890123456789012345.filter",
	}
	bad := []string{
		"",
		".",
		"..",
		"../evil.filter",
		`..\evil.filter`,
		"a/b.filter",
		"/etc/passwd",
		"sp ace.filter",
		"tab\t.filter",
		"caf\xc3\xa9.filter",
		"high\xff.filter",
	}
	for _, name := range good {
		name := name
		t.Run("accept "+name, func(t *testing.T) {
			t.Parallel()
			upkiOpenTestIndex(t, upkiEncodeTestIndex([]upkiTestIndexFilter{{filename: name}}))
		})
	}
	for _, name := range bad {
		name := name
		t.Run(fmt.Sprintf("reject %q", name), func(t *testing.T) {
			t.Parallel()
			_, err := upkiNewTestIndex(t, upkiEncodeTestIndex([]upkiTestIndexFilter{{filename: name}}))
			if !errors.Is(err, upkiErrInvalidIndex) {
				t.Fatalf("newIndex error = %v, want errInvalidIndex", err)
			}
		})
	}
}

func TestUPKIIndexMalformed(t *testing.T) {
	t.Parallel()

	logA, logB := upkiLogID{0xaa}, upkiLogID{0xbb}
	valid := upkiEncodeTestIndex([]upkiTestIndexFilter{{
		filename: "a.filter",
		coverage: []upkiTestIndexCoverage{{logID: logA, low: 100, high: 200}},
	}})
	badMagic := bytes.Clone(valid)
	copy(badMagic, "badmagic")
	tooManyLogs := make([]byte, upkiHeaderSize)
	copy(tooManyLogs, upkiIndexMagic)
	binary.BigEndian.PutUint32(tooManyLogs[10:14], ^uint32(0))
	overlapsTables := bytes.Clone(valid)
	upkiSetTestIndexEntryOffset(overlapsTables, 1, 0, 0)
	sectionEndOverflow := bytes.Clone(valid)
	upkiSetTestIndexEntryOffset(sectionEndOverflow, 1, 0, math.MaxInt64)

	twoLogs := upkiEncodeTestIndex([]upkiTestIndexFilter{
		{filename: "a.filter", coverage: []upkiTestIndexCoverage{{logID: logA, low: 100, high: 200}}},
		{filename: "b.filter", coverage: []upkiTestIndexCoverage{{logID: logB, low: 100, high: 200}}},
	})
	unsorted := bytes.Clone(twoLogs)
	upkiSwapTestIndexLogEntries(unsorted, 2, 0, 1)
	duplicateLog := bytes.Clone(twoLogs)
	copy(upkiTestIndexLogID(duplicateLog, 2, 1), upkiTestIndexLogID(duplicateLog, 2, 0))
	overlappingSections := bytes.Clone(twoLogs)
	firstSection := upkiTestIndexEntryOffset(overlappingSections, 2, 0)
	upkiSetTestIndexEntryOffset(overlappingSections, 2, 1, firstSection+1)

	// Start from valid encodings and mutate one structural invariant per case,
	// so each rejection identifies the guard it is intended to exercise.
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"bad magic", badMagic},
		{"log count exceeds file", tooManyLogs},
		{"truncated header", valid[:upkiHeaderSize-1]},
		{"truncated tables", valid[:upkiHeaderSize+upkiFilenameSize-1]},
		{"entry section beyond EOF", valid[:len(valid)-1]},
		{"entry section end overflows int64", sectionEndOverflow},
		{"entry section overlaps tables", overlapsTables},
		{"unsorted log directory", unsorted},
		{"duplicate log", duplicateLog},
		{"overlapping entry sections", overlappingSections},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := upkiNewTestIndex(t, test.data)
			if !errors.Is(err, upkiErrInvalidIndex) {
				t.Fatalf("newIndex error = %v, want errInvalidIndex", err)
			}
		})
	}
}

func TestUPKIReadFullAt(t *testing.T) {
	t.Parallel()

	data := []byte("index data")
	t.Run("EOF with full read", func(t *testing.T) {
		t.Parallel()
		buf := make([]byte, len(data))
		n, err := upkiReadFullAt(upkiEOFReaderAt{bytes.NewReader(data)}, buf, 0)
		if err != nil || n != len(data) || !bytes.Equal(buf, data) {
			t.Fatalf("readFullAt = %d, %v, %q", n, err, buf)
		}
	})
	t.Run("short read without error", func(t *testing.T) {
		t.Parallel()
		buf := make([]byte, len(data))
		if _, err := upkiReadFullAt(upkiShortReaderAt{bytes.NewReader(data)}, buf, 0); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("readFullAt error = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

type upkiTestIndexFilter struct {
	filename string
	coverage []upkiTestIndexCoverage
}

type upkiTestIndexCoverage struct {
	logID     upkiLogID
	low, high upkiTimestamp
}

func upkiEncodeTestIndex(filters []upkiTestIndexFilter) []byte {
	// This mirrors the index.bin layout in C2SP upki-revocation v1.0.0:
	// <https://c2sp.org/upki-revocation@v1.0.0#the-index>.
	// It implements only the construction these reader tests need.
	type entry struct {
		filterIndex uint16
		low, high   upkiTimestamp
	}
	byLog := make(map[upkiLogID][]entry)
	for i, filter := range filters {
		if len(filter.filename) > upkiFilenameSize {
			panic("test index filename is too long")
		}
		for _, coverage := range filter.coverage {
			byLog[coverage.logID] = append(byLog[coverage.logID], entry{
				filterIndex: uint16(i), low: coverage.low, high: coverage.high,
			})
		}
	}
	logs := make([]upkiLogID, 0, len(byLog))
	for id := range byLog {
		logs = append(logs, id)
	}
	sort.Slice(logs, func(i, j int) bool { return bytes.Compare(logs[i][:], logs[j][:]) < 0 })

	var builder cryptobyte.Builder
	builder.AddBytes([]byte(upkiIndexMagic))
	builder.AddUint16(uint16(len(filters)))
	builder.AddUint32(uint32(len(logs)))
	for _, filter := range filters {
		slot := make([]byte, upkiFilenameSize)
		copy(slot, filter.filename)
		builder.AddBytes(slot)
	}
	offset := upkiHeaderSize + upkiFilenameSize*len(filters) + upkiLogDirEntrySize*len(logs)
	for _, log := range logs {
		builder.AddBytes(log[:])
		builder.AddUint64(uint64(offset))
		builder.AddUint16(uint16(len(byLog[log])))
		offset += upkiEntrySize * len(byLog[log])
	}
	for _, log := range logs {
		for _, entry := range byLog[log] {
			builder.AddUint16(entry.filterIndex)
			builder.AddUint64(uint64(entry.low))
			builder.AddUint64(uint64(entry.high))
		}
	}

	return builder.BytesOrPanic()
}

func upkiOpenTestIndex(t *testing.T, data []byte) *upkiIndex {
	t.Helper()
	idx, err := upkiNewTestIndex(t, data)
	if err != nil {
		t.Fatal(err)
	}

	return idx
}

func upkiNewTestIndex(t *testing.T, data []byte) (*upkiIndex, error) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "index.bin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}

	return upkiNewIndex(file)
}

type upkiEOFReaderAt struct{ *bytes.Reader }

func (r upkiEOFReaderAt) ReadAt(buf []byte, offset int64) (int, error) {
	n, err := r.Reader.ReadAt(buf, offset)
	if err == nil && offset+int64(n) == r.Size() {
		return n, io.EOF
	}
	return n, err
}

type upkiShortReaderAt struct{ *bytes.Reader }

func (r upkiShortReaderAt) ReadAt(buf []byte, offset int64) (int, error) {
	n, _ := r.Reader.ReadAt(buf[:len(buf)-1], offset)
	return n, nil
}

// The helpers below name the index wire offsets used by corruption tests so
// those tests can describe the invariant they break instead of repeating
// byte-slice arithmetic inline. They follow the index layout in C2SP
// upki-revocation v1.0.0 (<https://c2sp.org/upki-revocation@v1.0.0#the-index>):
// a 14-byte header (8-byte magic, u16 num_filenames, u32 num_log_ids), then
// num_filenames 32-byte filename slots, then the log directory of 42-byte
// entries, each a 32-byte log_id, a u64 entry-section offset and a u16 entry
// count, all big-endian.

// upkiTestIndexLogEntry returns the 42-byte log directory entry for logIndex in
// an index with filenameCount filename slots.
func upkiTestIndexLogEntry(data []byte, filenameCount, logIndex int) []byte {
	start := upkiHeaderSize + filenameCount*upkiFilenameSize + logIndex*upkiLogDirEntrySize

	return data[start : start+upkiLogDirEntrySize]
}

// upkiTestIndexLogID returns the log_id, the first 32 bytes of the entry.
func upkiTestIndexLogID(data []byte, filenameCount, logIndex int) []byte {
	return upkiTestIndexLogEntry(data, filenameCount, logIndex)[:32]
}

// upkiTestIndexEntryOffset returns the entry-section offset, the u64 that
// follows the log_id at bytes 32 through 39 of the entry.
func upkiTestIndexEntryOffset(data []byte, filenameCount, logIndex int) uint64 {
	return binary.BigEndian.Uint64(upkiTestIndexLogEntry(data, filenameCount, logIndex)[32:40])
}

// upkiSetTestIndexEntryOffset overwrites the entry-section offset in place.
func upkiSetTestIndexEntryOffset(data []byte, filenameCount, logIndex int, offset uint64) {
	binary.BigEndian.PutUint64(upkiTestIndexLogEntry(data, filenameCount, logIndex)[32:40], offset)
}

// upkiSwapTestIndexLogEntries exchanges two whole log directory entries, which
// breaks the directory's sort order without changing any entry's contents.

func upkiSwapTestIndexLogEntries(data []byte, filenameCount, a, b int) {
	entryA := bytes.Clone(upkiTestIndexLogEntry(data, filenameCount, a))
	entryB := bytes.Clone(upkiTestIndexLogEntry(data, filenameCount, b))
	copy(upkiTestIndexLogEntry(data, filenameCount, a), entryB)
	copy(upkiTestIndexLogEntry(data, filenameCount, b), entryA)
}
