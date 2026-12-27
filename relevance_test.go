package main

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeebo/xxh3"
)

func TestRelevanceCacheRoundTripAndGuards(t *testing.T) {
	dir := t.TempDir()

	// Test overflow-safe corrupt count check (must not panic or allocate huge slice)
	corruptBin := filepath.Join(dir, "relevance.bin")
	var hdr [16]byte
	copy(hdr[:8], cacheMagicV3)
	binary.LittleEndian.PutUint64(hdr[8:16], math.MaxUint64/12+1)
	if err := os.WriteFile(corruptBin, append(hdr[:], make([]byte, 8)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelevanceCache(dir); err == nil {
		t.Fatal("expected error for corrupt overflowing count header")
	}

	// Build a valid cache of minRelevanceDomains entries
	n := minRelevanceDomains
	hashes := make([]uint64, n)
	ranks := make([]uint32, n)
	for i := 0; i < n; i++ {
		hashes[i] = uint64(i+1) * 100
		ranks[i] = uint32(i + 1)
	}
	rs := &relevanceSet{hashes: hashes, ranks: ranks}
	rs.buildIndex()
	meta := &relevanceMeta{Version: 3, CreatedAt: 123, DomainCount: n}
	if err := saveRelevanceCache(dir, rs, meta); err != nil {
		t.Fatalf("saveRelevanceCache failed: %v", err)
	}
	loaded, err := loadRelevanceCache(dir)
	if err != nil {
		t.Fatalf("loadRelevanceCache failed: %v", err)
	}
	if loaded.len() != n {
		t.Fatalf("loaded len = %d, want %d", loaded.len(), n)
	}

	// Flip a byte inside the payload to verify checksum mismatch rejection
	data, err := os.ReadFile(corruptBin)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-10] ^= 0xff
	if err := os.WriteFile(corruptBin, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelevanceCache(dir); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
}

func TestParseCSVStreamCrUXRankCol(t *testing.T) {
	csv := "origin,rank\nhttps://z-site.example,1000\nhttps://a-site.example,50000\n"
	items, err := parseCSVStream(strings.NewReader(csv), 0, 1, true)
	if err != nil {
		t.Fatalf("parseCSVStream failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
	ranksByHash := make(map[uint64]uint32, 2)
	for _, it := range items {
		ranksByHash[it.hash] = it.rank
	}
	if got := ranksByHash[xxh3.HashString("z-site.example")]; got != 1000 {
		t.Errorf("z-site.example rank = %d, want 1000", got)
	}
	if got := ranksByHash[xxh3.HashString("a-site.example")]; got != 50000 {
		t.Errorf("a-site.example rank = %d, want 50000", got)
	}

	// Row-number fallback when rankCol == -1
	rowCSV := "1,first.example\n2,second.example\n"
	rowItems, err := parseCSVStream(strings.NewReader(rowCSV), 1, -1, false)
	if err != nil {
		t.Fatalf("parseCSVStream row mode failed: %v", err)
	}
	if len(rowItems) != 2 {
		t.Fatalf("expected 2 row items, got %d", len(rowItems))
	}
	for _, it := range rowItems {
		if it.hash == xxh3.HashString("first.example") && it.rank != 1 {
			t.Errorf("first.example rank = %d, want 1", it.rank)
		}
		if it.hash == xxh3.HashString("second.example") && it.rank != 2 {
			t.Errorf("second.example rank = %d, want 2", it.rank)
		}
	}
}

func TestRelevanceBestRankSubdomain(t *testing.T) {
	items := []struct {
		dom  string
		rank uint32
	}{
		{"example.com", 50},
		{"sub.example.com", 10},
	}
	hashes := []uint64{xxh3.HashString(items[0].dom), xxh3.HashString(items[1].dom)}
	ranks := []uint32{items[0].rank, items[1].rank}
	if hashes[0] > hashes[1] {
		hashes[0], hashes[1] = hashes[1], hashes[0]
		ranks[0], ranks[1] = ranks[1], ranks[0]
	}
	rs := &relevanceSet{hashes: hashes, ranks: ranks}
	rs.buildIndex()

	r, ok := rs.bestRankBytes([]byte("deep.sub.example.com"))
	if !ok || r != 10 {
		t.Errorf("bestRankBytes(deep.sub.example.com) = (%d, %t), want (10, true)", r, ok)
	}
	if _, ok := rs.bestRankBytes([]byte("missing.org")); ok {
		t.Error("expected missing.org not found")
	}
}
