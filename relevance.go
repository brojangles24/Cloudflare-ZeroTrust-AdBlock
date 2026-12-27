package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeebo/xxh3"
)

// ---------- Rank-Aware Relevance Set, Radix Index & Binary Cache (RELCAC03) ----------

type rankedHash struct {
	hash uint64
	rank uint32
}

type relevanceSet struct {
	hashes  []uint64
	ranks   []uint32
	offsets [65537]uint32
}

func (rs *relevanceSet) buildIndex() {
	n := uint32(len(rs.hashes))
	var cur uint32
	for i, h := range rs.hashes {
		for b := uint32(h >> 48); cur <= b; cur++ {
			rs.offsets[cur] = uint32(i)
		}
	}
	for ; cur <= 65536; cur++ {
		rs.offsets[cur] = n
	}
}

func (rs *relevanceSet) len() int {
	if rs == nil {
		return 0
	}
	return len(rs.hashes)
}

func (rs *relevanceSet) lookupHash(h uint64) (uint32, bool) {
	b := h >> 48
	lo, hi := rs.offsets[b], rs.offsets[b+1]
	if lo == hi {
		return 0, false
	}
	if idx, ok := slices.BinarySearch(rs.hashes[lo:hi], h); ok {
		return rs.ranks[lo+uint32(idx)], true
	}
	return 0, false
}

func (rs *relevanceSet) bestRankBytes(host []byte) (uint32, bool) {
	if rs == nil || len(rs.hashes) == 0 {
		return unrankedRank, false
	}
	best, found := unrankedRank, false
	if r, ok := rs.lookupHash(xxh3.Hash(host)); ok {
		best, found = r, true
	}
	for rest := host; ; {
		dot := bytes.IndexByte(rest, '.')
		if dot < 0 {
			break
		}
		parent := rest[dot+1:]
		if bytes.IndexByte(parent, '.') < 0 {
			break
		}
		if r, ok := rs.lookupHash(xxh3.Hash(parent)); ok {
			best, found = min(best, r), true
		}
		rest = parent
	}
	return best, found
}

type relevanceMeta struct {
	Version       int               `json:"version"`
	CreatedAt     int64             `json:"created_at"`
	DomainCount   int               `json:"domain_count"`
	SourceHeaders map[string]string `json:"source_headers"`
}

func atomicRename(tmp, dest string) error {
	err := os.Rename(tmp, dest)
	if err != nil && runtime.GOOS == "windows" {
		_ = os.Remove(dest)
		return os.Rename(tmp, dest)
	}
	return err
}

func extractHeaderFingerprint(h http.Header) string {
	etag, lm := strings.TrimSpace(h.Get("ETag")), strings.TrimSpace(h.Get("Last-Modified"))
	if etag != "" || lm != "" {
		return fmt.Sprintf("etag=%s|lm=%s", etag, lm)
	}
	if cl := strings.TrimSpace(h.Get("Content-Length")); cl != "" {
		return "cl=" + cl
	}
	return ""
}

func probeTopListHeaders(ctx context.Context, client *http.Client) map[string]string {
	out := make(map[string]string, len(defaultTopLists))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, spec := range defaultTopLists {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, url, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", uaStr)
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if fp := extractHeaderFingerprint(resp.Header); fp != "" {
					mu.Lock()
					out[url] = fp
					mu.Unlock()
				}
			}
		}(spec.URL)
	}
	wg.Wait()
	return out
}

func saveRelevanceCache(cacheDir string, rs *relevanceSet, meta *relevanceMeta) (retErr error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	binPath, binTmp := filepath.Join(cacheDir, "relevance.bin"), filepath.Join(cacheDir, "relevance.bin.tmp")
	metaPath, metaTmp := filepath.Join(cacheDir, "relevance.meta.json"), filepath.Join(cacheDir, "relevance.meta.json.tmp")
	defer func() {
		if retErr != nil {
			_ = os.Remove(binTmp)
			_ = os.Remove(metaTmp)
		}
	}()

	f, err := os.Create(binTmp)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 256*1024)
	hasher := xxh3.New()

	var hdr [16]byte
	copy(hdr[:8], cacheMagicV3)
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(len(rs.hashes)))
	if _, err := bw.Write(hdr[:]); err != nil {
		f.Close()
		return err
	}

	buf := make([]byte, 8192*8)
	for i := 0; i < len(rs.hashes); i += 8192 {
		end := min(i+8192, len(rs.hashes))
		for j, h := range rs.hashes[i:end] {
			binary.LittleEndian.PutUint64(buf[j*8:], h)
		}
		chunk := buf[:(end-i)*8]
		_, _ = hasher.Write(chunk)
		if _, err := bw.Write(chunk); err != nil {
			f.Close()
			return err
		}
	}
	for i := 0; i < len(rs.ranks); i += 8192 {
		end := min(i+8192, len(rs.ranks))
		for j, r := range rs.ranks[i:end] {
			binary.LittleEndian.PutUint32(buf[j*4:], r)
		}
		chunk := buf[:(end-i)*4]
		_, _ = hasher.Write(chunk)
		if _, err := bw.Write(chunk); err != nil {
			f.Close()
			return err
		}
	}

	var trailer [8]byte
	binary.LittleEndian.PutUint64(trailer[:], hasher.Sum64())
	if _, err := bw.Write(trailer[:]); err != nil {
		f.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(metaTmp, metaBytes, 0o644); err != nil {
		return err
	}
	if err := atomicRename(binTmp, binPath); err != nil {
		return err
	}
	return atomicRename(metaTmp, metaPath)
}

func loadRelevanceCache(cacheDir string) (*relevanceSet, error) {
	f, err := os.Open(filepath.Join(cacheDir, "relevance.bin"))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(f, 256*1024)

	var hdr [16]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	if string(hdr[:8]) != cacheMagicV3 {
		return nil, fmt.Errorf("cache format %q != %s; rebuilding", string(hdr[:8]), cacheMagicV3)
	}
	count := binary.LittleEndian.Uint64(hdr[8:16])
	if count < minRelevanceDomains {
		return nil, fmt.Errorf("relevance cache count (%d) below minimum", count)
	}
	if stat.Size() < 24 || (stat.Size()-24)%12 != 0 || uint64((stat.Size()-24)/12) != count {
		return nil, fmt.Errorf("relevance cache size mismatch (size=%d, count=%d)", stat.Size(), count)
	}

	hashes, ranks := make([]uint64, count), make([]uint32, count)
	hasher := xxh3.New()
	buf := make([]byte, 8192*8)

	var prev uint64
	for i := 0; i < int(count); i += 8192 {
		take := min(8192, int(count)-i)
		chunk := buf[:take*8]
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		_, _ = hasher.Write(chunk)
		for j := 0; j < take; j++ {
			v := binary.LittleEndian.Uint64(chunk[j*8:])
			if i+j > 0 && v < prev {
				return nil, errors.New("relevance cache hashes not sorted")
			}
			prev, hashes[i+j] = v, v
		}
	}
	for i := 0; i < int(count); i += 8192 {
		take := min(8192, int(count)-i)
		chunk := buf[:take*4]
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		_, _ = hasher.Write(chunk)
		for j := 0; j < take; j++ {
			ranks[i+j] = binary.LittleEndian.Uint32(chunk[j*4:])
		}
	}

	var trailer [8]byte
	if _, err := io.ReadFull(br, trailer[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint64(trailer[:]) != hasher.Sum64() {
		return nil, errors.New("relevance cache checksum mismatch")
	}
	rs := &relevanceSet{hashes: hashes, ranks: ranks}
	rs.buildIndex()
	return rs, nil
}

func nthCSVColBytes(line []byte, col int) ([]byte, bool) {
	cur, start := 0, 0
	for i, b := range line {
		if b == ',' {
			if cur == col {
				return line[start:i], true
			}
			cur++
			start = i + 1
		}
	}
	if cur == col {
		return line[start:], true
	}
	return nil, false
}

func parseCSVStream(r io.Reader, col, rankCol int, skipHeader bool) ([]rankedHash, error) {
	items := make([]rankedHash, 0, 256_000)
	scratch := make([]byte, 0, 256)
	rowIdx, rowRank := 0, uint32(0)

	err := forEachLine(r, func(line []byte) {
		cur := rowIdx
		rowIdx++
		if skipHeader && cur == 0 {
			return
		}
		rowRank++
		rawCol, ok := nthCSVColBytes(line, col)
		if !ok {
			return
		}
		rank := rowRank
		if rankCol >= 0 {
			if rawRank, ok := nthCSVColBytes(line, rankCol); ok {
				if parsed, err := strconv.ParseUint(string(bytes.Trim(bytes.TrimSpace(rawRank), `"`)), 10, 32); err == nil && parsed > 0 {
					rank = uint32(parsed)
				}
			}
		}
		trimmed := bytes.Trim(bytes.TrimSpace(rawCol), `"`)
		if clean, ok := normalizeDomainBytes(trimmed, &scratch); ok {
			items = append(items, rankedHash{hash: xxh3.Hash(stripWWWBytes(clean)), rank: rank})
		}
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b rankedHash) int {
		if c := cmp.Compare(a.hash, b.hash); c != 0 {
			return c
		}
		return cmp.Compare(a.rank, b.rank)
	})
	return slices.CompactFunc(items, func(a, b rankedHash) bool { return a.hash == b.hash }), nil
}

func buildFreshRelevanceDataset(ctx context.Context, client *http.Client, minAcceptable int) (*relevanceSet, map[string]string, error) {
	logInfo("Fetching fresh ranked relevance datasets directly from sources...")
	type itemResult struct {
		url, fp string
		items   []rankedHash
	}
	results := make([]itemResult, len(defaultTopLists))
	var wg sync.WaitGroup

	for i, spec := range defaultTopLists {
		wg.Add(1)
		go func(i int, url, comp string, col, rankCol int, skip bool) {
			defer wg.Done()
			var parsed []rankedHash
			var fp string
			err := streamWithRetry(ctx, client, url, comp == "raw", func(r io.Reader, headerFP string) error {
				fp = headerFP
				switch comp {
				case "zip":
					raw, err := io.ReadAll(r)
					if err != nil {
						return err
					}
					zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
					if err != nil {
						return err
					}
					var target *zip.File
					for _, f := range zr.File {
						l := strings.ToLower(f.Name)
						if (strings.HasSuffix(l, ".csv") || strings.HasSuffix(l, ".txt")) && !strings.HasSuffix(l, "/") {
							target = f
							break
						}
					}
					if target == nil && len(zr.File) > 0 {
						target = zr.File[0]
					}
					if target == nil {
						return nil
					}
					rc, err := target.Open()
					if err != nil {
						return err
					}
					defer rc.Close()
					parsed, err = parseCSVStream(rc, col, rankCol, skip)
					return err
				case "gzip":
					gz, err := gzip.NewReader(r)
					if err != nil {
						return err
					}
					defer gz.Close()
					parsed, err = parseCSVStream(gz, col, rankCol, skip)
					return err
				default:
					var err error
					parsed, err = parseCSVStream(r, col, rankCol, skip)
					return err
				}
			})
			if err != nil {
				logWarn("Failed top list (%s): %v", url, err)
			} else {
				logInfo("Fetched & parsed %d ranked domains from %s", len(parsed), url)
			}
			results[i] = itemResult{url: url, fp: fp, items: parsed}
		}(i, spec.URL, spec.Compression, spec.Col, spec.RankCol, spec.SkipHeader)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}

	headersMap := make(map[string]string, len(results))
	active := make([][]rankedHash, 0, len(results))
	maxLen := 0
	for i := range results {
		if results[i].fp != "" {
			headersMap[results[i].url] = results[i].fp
		}
		if len(results[i].items) > 0 {
			active = append(active, results[i].items)
			maxLen = max(maxLen, len(results[i].items))
			results[i].items = nil
		}
	}

	estCap := maxLen + maxLen/4
	hashes, ranks := make([]uint64, 0, estCap), make([]uint32, 0, estCap)
	cursors := make([]int, len(active))

	for len(active) > 0 {
		minHash := active[0][cursors[0]].hash
		for i := 1; i < len(active); i++ {
			minHash = min(minHash, active[i][cursors[i]].hash)
		}
		bestRank := unrankedRank
		for i := 0; i < len(active); {
			if it := active[i][cursors[i]]; it.hash == minHash {
				bestRank = min(bestRank, it.rank)
				cursors[i]++
				if cursors[i] == len(active[i]) {
					last := len(active) - 1
					active[i], cursors[i] = active[last], cursors[last]
					active[last] = nil
					active, cursors = active[:last], cursors[:last]
					continue
				}
			}
			i++
		}
		hashes = append(hashes, minHash)
		ranks = append(ranks, bestRank)
	}

	if len(hashes) < minAcceptable {
		return nil, nil, fmt.Errorf("relevance dataset degraded (%d domains < %d minimum)", len(hashes), minAcceptable)
	}
	rs := &relevanceSet{hashes: hashes, ranks: ranks}
	rs.buildIndex()
	logInfo("Ranked relevance dataset compiled: %d hashed root domains.", len(hashes))
	return rs, headersMap, nil
}

func resolveRelevanceDataset(ctx context.Context, client *http.Client, cfg *appConfig) (*relevanceSet, string, error) {
	_, statErr := os.Stat(filepath.Join(cfg.RelevanceCacheDir, "relevance.bin"))
	binExists := statErr == nil
	var cachedMeta *relevanceMeta
	if binExists {
		if data, err := os.ReadFile(filepath.Join(cfg.RelevanceCacheDir, "relevance.meta.json")); err == nil {
			var m relevanceMeta
			if json.Unmarshal(data, &m) == nil {
				cachedMeta = &m
			}
		}
	}
	now := time.Now().Unix()

	if !cfg.ForceRefreshRelevance && cachedMeta != nil && cachedMeta.Version >= 3 {
		ageSecs := max(now-cachedMeta.CreatedAt, 0)
		useCache := false
		if ageSecs < cfg.RelevanceMinRefreshSecs {
			logInfo("Relevance cache is %.1fh old (under %dh min refresh); loading from disk.",
				float64(ageSecs)/3600.0, cfg.RelevanceMinRefreshSecs/3600)
			useCache = true
		} else if ageSecs < cfg.RelevanceTTLSecs {
			logInfo("Relevance cache is %.1fd old; probing upstream HEAD headers...", float64(ageSecs)/86400.0)
			changed := ""
			for u, newFP := range probeTopListHeaders(ctx, client) {
				if oldFP, ok := cachedMeta.SourceHeaders[u]; ok && newFP != oldFP {
					changed = u
					break
				}
			}
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			if changed != "" {
				logInfo("Upstream top-list changed (%s); refreshing relevance cache.", changed)
			} else {
				logInfo("No upstream top-list changes; reusing cached relevance dataset.")
				useCache = true
			}
		}
		if useCache {
			if rs, err := loadRelevanceCache(cfg.RelevanceCacheDir); err == nil {
				logInfo("Loaded %d ranked root domains from relevance cache.", rs.len())
				return rs, "cache-hit", nil
			} else {
				logWarn("Cached relevance.bin unusable (%v); rebuilding.", err)
			}
		}
	}

	minAcceptable := minRelevanceDomains
	if !cfg.ForceRefreshRelevance && cachedMeta != nil && cachedMeta.DomainCount > minRelevanceDomains {
		minAcceptable = max(minRelevanceDomains, (cachedMeta.DomainCount*70)/100)
	}

	rs, headers, err := buildFreshRelevanceDataset(ctx, client, minAcceptable)
	if err == nil {
		meta := &relevanceMeta{Version: 3, CreatedAt: now, DomainCount: rs.len(), SourceHeaders: headers}
		if saveErr := saveRelevanceCache(cfg.RelevanceCacheDir, rs, meta); saveErr != nil {
			logWarn("Failed saving relevance cache: %v", saveErr)
		} else {
			logInfo("Saved ranked relevance cache to %s (%d entries).", cfg.RelevanceCacheDir, rs.len())
		}
		return rs, "refreshed", nil
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}

	if binExists {
		logWarn("Fresh relevance fetch failed (%v); falling back to stale cache...", err)
		if stale, loadErr := loadRelevanceCache(cfg.RelevanceCacheDir); loadErr == nil {
			logWarn("Self-healed using stale relevance cache (%d entries).", stale.len())
			return stale, "stale-fallback", nil
		}
	}
	return nil, "", fmt.Errorf("relevance dataset unavailable: %w", err)
}
