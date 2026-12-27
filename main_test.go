package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeebo/xxh3"
)

// ---------- config ----------

func TestLoadConfigRealTOML(t *testing.T) {
	t.Setenv("API_TOKEN", "tok")
	t.Setenv("ACCOUNT_ID", "acc")
	t.Setenv("SECONDARY_EMAIL", "kid@example.com")
	t.Setenv("TERTIARY_EMAIL", `bad"email@example.com`)
	t.Setenv("EXCLUDED_EMAILS", "other@example.com, has space@example.com")

	cfg, err := loadConfig("config.toml", false, false)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}

	// Verify malformed emails were dropped and valid ones safely quoted
	if strings.Contains(cfg.TargetIdentity, "bad") || strings.Contains(cfg.TargetIdentity, "has space") {
		t.Errorf("malformed email leaked into TargetIdentity: %s", cfg.TargetIdentity)
	}
	wantID := `not(identity.email in {"kid@example.com" "other@example.com"})`
	if cfg.TargetIdentity != wantID {
		t.Errorf("TargetIdentity = %q, want %q", cfg.TargetIdentity, wantID)
	}

	// Verify every policy include exists in [sources]
	for k, p := range cfg.Raw.Policies {
		for _, inc := range p.Include {
			if _, ok := cfg.Raw.Sources[inc]; !ok {
				t.Errorf("policy %q references missing source %q", k, inc)
			}
		}
	}

	// Verify spamtld priority is 95
	if sp, ok := cfg.Raw.Policies["spamtld"]; !ok || sp.resolvedPriority(cfg) != 95 {
		t.Errorf("expected spamtld priority 95, got %v (ok=%t)", sp.Priority, ok)
	}

	// Verify small feeds disabled relevance filtering
	sources := parseSources(cfg.Raw.Sources, false)
	byName := make(map[string]sourceSpec, len(sources))
	for _, s := range sources {
		byName[s.Name] = s
	}
	for _, name := range []string{
		"HaGeZi Bypass Prevention", "HaGeZi DynDNS", "HaGeZi No SafeSearch",
		"HaGeZi Social", "HaGeZi Fake", "NoAI",
	} {
		if byName[name].EnableRelevance {
			t.Errorf("expected source %q to have relevance=false", name)
		}
	}
	if !byName["HaGeZi Normal"].EnableRelevance || !byName["HaGeZi TIF"].EnableRelevance {
		t.Errorf("expected bulk feeds to keep relevance=true")
	}

	// Verify prefix-based scrub_targets matching
	if !cfg.isManagedList("L_AdBlockNormal 001") {
		t.Error("expected L_AdBlockNormal 001 to be managed")
	}
	if cfg.isManagedList("GLOBAL_BLOCK") {
		t.Error("GLOBAL_BLOCK must NOT match L_ scrub target")
	}
	if cfg.isManagedList("Manual: Work VPN") {
		t.Error("Manual: Work VPN must NOT match tightened scrub targets")
	}
	if cfg.isManagedList("L_Custom List") {
		t.Error("L_Custom List must be excluded by unmanaged_list_keywords")
	}

	// Verify protected rules don't shadow "No SafeSearch Block"
	if !cfg.isProtectedRule("SafeSearch") {
		t.Error("SafeSearch must be protected")
	}
	if !cfg.isProtectedRule("Custom Allow") {
		t.Error("Custom Allow must be protected")
	}
	if !cfg.isProtectedRule("Custom: Extra") {
		t.Error("Custom: Extra must be protected")
	}
	if cfg.isProtectedRule("No SafeSearch Block") {
		t.Error("No SafeSearch Block must NOT be shadowed by SafeSearch")
	}
}

// ---------- domains ----------

func TestNormalizeDomainBytes(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"example.com", "example.com", true},
		{"  sub.example.co.uk  ", "sub.example.co.uk", true},
		{"EXAMPLE.COM", "example.com", true},
		{"https://www.Example.com/path?x=1", "www.example.com", true},
		{"*.wildcard.example.org.", "wildcard.example.org", true},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"BÜCHER.example", "xn--bcher-kva.example", true},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", true},
		{"ab--cd.example.com", "", false},
		{"-leading.example.com", "", false},
		{"trailing-.example.com", "", false},
		{"singlelabel", "", false},
		{"bad..example.com", "", false},
		{"bad_label.example.com", "", false},
		{"example.123", "", false},
		{"", "", false},
	}
	var scratch []byte
	for _, tc := range tests {
		got, ok := normalizeDomainBytes([]byte(tc.in), &scratch)
		if ok != tc.ok || string(got) != tc.want {
			t.Errorf("normalizeDomainBytes(%q) = (%q, %t), want (%q, %t)", tc.in, string(got), ok, tc.want, tc.ok)
		}
	}
}

func TestStripWWWBytes(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"www.example.com", "example.com"},
		{"www.com", "www.com"},
		{"example.com", "example.com"},
		{"www.a.b.com", "a.b.com"},
	}
	for _, tc := range tests {
		if got := string(stripWWWBytes([]byte(tc.in))); got != tc.want {
			t.Errorf("stripWWWBytes(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHasSuffixDomainAndMaxPrio(t *testing.T) {
	set := map[string]struct{}{
		"example.com": {},
		"ads.foo.org": {},
	}
	if !hasSuffixDomain("example.com", set) || !hasSuffixDomain("a.b.example.com", set) {
		t.Fatal("expected example.com and subdomain to match")
	}
	if hasSuffixDomain("notexample.com", set) || hasSuffixDomain("foo.org", set) {
		t.Fatal("unexpected suffix match")
	}

	prios := map[string]int{
		"example.com": 80,
		"foo.org":     25,
	}
	if hasSuffixDomainMaxPrio("sub.example.com", prios, 25) {
		t.Fatal("priority 80 must not satisfy maxPrio 25")
	}
	if !hasSuffixDomainMaxPrio("sub.example.com", prios, 80) {
		t.Fatal("priority 80 must satisfy maxPrio 80")
	}
	if !hasSuffixDomainMaxPrio("sub.foo.org", prios, 25) {
		t.Fatal("priority 25 must satisfy maxPrio 25")
	}
}

func TestParseIPTokenBytes(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"1.2.3.4", "1.2.3.4/32", true},
		{"1.2.3.4:443", "1.2.3.4/32", true},
		{"10.0.0.5/8", "10.0.0.0/8", true},
		{"[2001:db8::1]:8080", "2001:db8::1/128", true},
		{"::ffff:192.0.2.1", "192.0.2.1/32", true},
		{"not-an-ip", "", false},
	}
	for _, tc := range tests {
		p, ok := parseIPTokenBytes([]byte(tc.in))
		if ok != tc.ok || (ok && p.String() != tc.want) {
			t.Errorf("parseIPTokenBytes(%q) = (%v, %t), want (%q, %t)", tc.in, p, ok, tc.want, tc.ok)
		}
	}
}

func TestIngestDomainTokenBytes(t *testing.T) {
	kept := make(map[string]uint32)
	var scratch []byte
	ingestDomainTokenBytes([]byte("||ads.example.com^$important"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("||skip.example.com^$third-party"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("|http://exact.example.com/path"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("*.wild.example.org/"), nil, false, kept, &scratch)

	if _, ok := kept["ads.example.com"]; !ok {
		t.Error("expected ads.example.com to be ingested")
	}
	if _, ok := kept["wild.example.org"]; !ok {
		t.Error("expected wild.example.org to be ingested")
	}
	if _, ok := kept["skip.example.com"]; ok {
		t.Error("expected non-DNS modifier token to be skipped")
	}
	if _, ok := kept["exact.example.com"]; ok {
		t.Error("expected single-pipe anchored token to be skipped")
	}
}

func TestExtractRejectedToken(t *testing.T) {
	tests := []struct {
		msg   string
		token string
		exact bool
		ok    bool
	}{
		// Generic phrases without colon or quotes must NOT match
		{"invalid domain format", "", false, false},
		{"invalid value for field items", "", false, false},
		{"invalid label length exceeded", "", false, false},
		// Colon-delimited matches
		{"HTTP 400: invalid domain: bad.example.com", "bad.example.com", true, true},
		{`{"message":"invalid label: _bad"}`, "_bad", false, true},
		{`{"message":"invalid value: foo.bar.test"}`, "foo.bar.test", true, true},
		{`{"message":"invalid value: badlabel"}`, "badlabel", false, true},
		// Quoted matches without colon
		{`invalid domain "bad.example.com" rejected`, "bad.example.com", true, true},
		{`invalid label "_svc" not allowed`, "_svc", false, true},
	}
	for _, tc := range tests {
		tok, exact, ok := extractRejectedToken(tc.msg)
		if ok != tc.ok || tok != tc.token || exact != tc.exact {
			t.Errorf("extractRejectedToken(%q) = (%q, %t, %t), want (%q, %t, %t)",
				tc.msg, tok, exact, ok, tc.token, tc.exact, tc.ok)
		}
	}
}

func TestIsValidTLD(t *testing.T) {
	tests := []struct {
		tld  string
		want bool
	}{
		{"xyz", true},
		{"zip", true},
		{"xn--p1ai", true},
		{"a", false},
		{"com)", false},
		{"a|b", false},
		{"123", false},
		{"xn--", false},
		{"xn--bad-", false},
		{"com.au", false},
	}
	for _, tc := range tests {
		if got := isValidTLD(tc.tld); got != tc.want {
			t.Errorf("isValidTLD(%q) = %t, want %t", tc.tld, got, tc.want)
		}
	}
}

// ---------- feeds ----------

func TestFetchSpamTLDsSanitization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`# header comment
*.xyz # inline comment
*.zip!bang
*.bad)regex
*.a|b
*.bücher
*.xn--p1ai
*.123
*.a
`))
	}))
	defer srv.Close()

	expr, set, err := fetchSpamTLDs(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("fetchSpamTLDs failed: %v", err)
	}
	for _, want := range []string{"xyz", "zip", "xn--bcher-kva", "xn--p1ai"} {
		if _, ok := set[want]; !ok {
			t.Errorf("expected TLD %q in set %v", want, set)
		}
	}
	for _, bad := range []string{"comment", "bang", "bad)regex", "a|b", "123", "a"} {
		if _, ok := set[bad]; ok {
			t.Errorf("unexpected invalid TLD %q in set %v", bad, set)
		}
	}
	if !strings.Contains(expr, `"(?i)\.(xn--bcher-kva|xn--p1ai|xyz|zip)$"`) {
		t.Errorf("unexpected Wirefilter expression: %s", expr)
	}
}

func TestFetchFeedSourceRetryIsolation(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			// Write partial body then abort connection mid-stream
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("stale-partial.example.com\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		_, _ = w.Write([]byte("clean-final.example.com\n"))
	}))
	defer srv.Close()

	spec := sourceSpec{Name: "Test", URLs: []string{srv.URL}, EnableRelevance: false}
	got, err := fetchFeedSource(context.Background(), srv.Client(), spec, nil)
	if err != nil {
		t.Fatalf("fetchFeedSource failed: %v", err)
	}
	if _, ok := got["stale-partial.example.com"]; ok {
		t.Error("partial domain from failed attempt leaked into final map")
	}
	if _, ok := got["clean-final.example.com"]; !ok {
		t.Error("expected clean-final.example.com in final map")
	}
}

// ---------- policy ----------

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

func TestBuildPolicySetsScopedVsGlobalTrimmableAndDisabled(t *testing.T) {
	cfg := &appConfig{
		TargetIdentity:  `not(identity.email in {"kid@example.com"})`,
		MaxWorkers:      2,
		AutoEnableRules: true,
	}
	policies := []policyConfig{
		{
			Name: "Disabled High", Prefix: "L_Dis", Priority: intPtr(10),
			Trimmable: boolPtr(false), Enabled: boolPtr(false), Include: []string{"disabled_src"},
		},
		{
			Name: "Pro++ Scoped", Prefix: "L_Pro", Priority: intPtr(25),
			Trimmable: boolPtr(true), RestrictUsers: true, Include: []string{"pro_src"},
		},
		{
			Name: "Malware Global", Prefix: "L_Mal", Priority: intPtr(80),
			Trimmable: boolPtr(true), Include: []string{"mal_src"},
		},
		{
			Name: "Normal Global", Prefix: "L_Norm", Priority: intPtr(20),
			Trimmable: boolPtr(false), Include: []string{"norm_src"}, Exclude: []string{"exc_src"},
		},
	}
	fetched := map[string]fetchedFeed{
		"disabled_src": {Domains: map[string]uint32{"disabled-shared.example": 1}},
		"pro_src":      {Domains: map[string]uint32{"shared-trim.example": 5, "in-normal.example": 10, "disabled-shared.example": 2}},
		"mal_src":      {Domains: map[string]uint32{"shared-trim.example": 1, "disabled-shared.example": 3}},
		"norm_src":     {Domains: map[string]uint32{"in-normal.example": 1, "keep.example": 2, "sub.blocked-exc.example": 3}},
		"exc_src":      {Domains: map[string]uint32{"blocked-exc.example": 1}},
	}

	compiled, _ := buildPolicySets(cfg, policies, nil, fetched, nil, false)
	byName := make(map[string]compiledPolicy, len(compiled))
	for _, cp := range compiled {
		byName[cp.Policy.Name] = cp
	}
	has := func(polName, dom string) bool {
		for _, e := range byName[polName].Entries {
			if e.Value == dom {
				return true
			}
		}
		return false
	}

	// Disabled policy must NOT steal domains from active policies
	if !has("Malware Global", "disabled-shared.example") {
		t.Error("disabled policy stole disabled-shared.example from Malware Global")
	}
	if !has("Pro++ Scoped", "disabled-shared.example") {
		t.Error("disabled policy stole disabled-shared.example from Pro++ Scoped")
	}
	// Scoped higher-priority trimmable policy must NOT lose domains to lower-priority global trimmable
	if !has("Pro++ Scoped", "shared-trim.example") {
		t.Error("Pro++ Scoped (prio 25) must retain shared-trim.example despite Malware Global (prio 80)")
	}
	// Scoped policy MUST still deduplicate against non-trimmable global policy
	if has("Pro++ Scoped", "in-normal.example") {
		t.Error("Pro++ Scoped should dedup in-normal.example against non-trimmable Normal Global")
	}
	// Exclude list must remove subdomains
	if has("Normal Global", "sub.blocked-exc.example") {
		t.Error("p.Exclude failed to strip subdomain sub.blocked-exc.example")
	}
	if !has("Normal Global", "keep.example") {
		t.Error("expected keep.example in Normal Global")
	}
}

func TestTrimHardListCountRespectsPriority(t *testing.T) {
	makeEntries := func(prefix string, n int) []rankedEntry {
		out := make([]rankedEntry, n)
		for i := 0; i < n; i++ {
			out[i] = rankedEntry{Value: fmt.Sprintf("%s-%d.example", prefix, i), Rank: uint32(i + 1)}
		}
		return out
	}
	// prio 80 has a smaller tail (100) than prio 90 (900), yet prio 90 MUST be trimmed first
	compiled := []compiledPolicy{
		{Policy: policyConfig{Name: "Malware"}, Priority: 80, Trimmable: true, Entries: makeEntries("m", 2100)},
		{Policy: policyConfig{Name: "Porn"}, Priority: 90, Trimmable: true, Entries: makeEntries("p", 1900)},
	}
	trimHard(compiled, 10000, 4, 1000)

	if len(compiled[0].Entries) != 2100 {
		t.Errorf("prio 80 Malware was trimmed to %d; expected untouched (2100)", len(compiled[0].Entries))
	}
	if len(compiled[1].Entries) != 1000 {
		t.Errorf("prio 90 Porn expected trimmed to 1000, got %d", len(compiled[1].Entries))
	}
}

func TestTrimToCoreFloorPreservesCap(t *testing.T) {
	makeEntries := func(n int) []rankedEntry {
		out := make([]rankedEntry, n)
		for i := 0; i < n; i++ {
			out[i] = rankedEntry{Value: fmt.Sprintf("d-%d.example", i), Rank: uint32(i + 1)}
		}
		return out
	}
	compiled := []compiledPolicy{
		{Policy: policyConfig{Name: "Porn"}, Priority: 90, Trimmable: true, Entries: makeEntries(coreRankProtectionCap + 500)},
	}
	// Quota smaller than coreRankProtectionCap: trimToCoreFloor stops at coreRankProtectionCap
	trimToCoreFloor(compiled, 5000, 100, 1000)
	if len(compiled[0].Entries) != coreRankProtectionCap {
		t.Fatalf("trimToCoreFloor kept %d, want %d", len(compiled[0].Entries), coreRankProtectionCap)
	}
	// trimHard finishes trimming to quota
	trimHard(compiled, 5000, 100, 1000)
	if len(compiled[0].Entries) != 5000 {
		t.Fatalf("trimHard kept %d, want 5000", len(compiled[0].Entries))
	}
}

func TestCompileCategoryExpressionValidatesDomains(t *testing.T) {
	p := policyConfig{
		Name:    "Test",
		Domains: []string{"Example.COM", `bad"inject`, "sub.ok.org"},
	}
	got := compileCategoryExpression(p)
	want := `any(dns.domains[*] in {"example.com" "sub.ok.org"})`
	if got != want {
		t.Errorf("compileCategoryExpression = %q, want %q", got, want)
	}
	if strings.Contains(got, "inject") {
		t.Errorf("invalid domain leaked into expression: %s", got)
	}
}

// ---------- relevance ----------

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

// ---------- sync ----------

func TestPlanPolicyListAssignments(t *testing.T) {
	existing := []gatewayList{
		{ID: "id1", Name: "L_Test 001"},
		{ID: "id1dup", Name: "L_Test 1"},
		{ID: "id3", Name: "L_Test 003"},
		{ID: "id4", Name: "L_Test 004"},
	}
	assigned, surplus := planPolicyListAssignments(existing, "L_Test", 2)
	if len(assigned) != 2 || assigned[0].ID != "id1" || assigned[1].ID != "id3" {
		t.Fatalf("unexpected assigned: %+v", assigned)
	}
	if len(surplus) != 2 {
		t.Fatalf("expected 2 surplus lists, got %+v", surplus)
	}
}

func TestStripListsFromTrafficNoPrefixCollision(t *testing.T) {
	traffic := "any(dns.domains[*] in $abc) or any(dns.domains[*] in $abc123)"
	rem, hasRem := stripListsFromTraffic(traffic, []string{"abc"})
	if !hasRem || rem != "any(dns.domains[*] in $abc123)" {
		t.Errorf("stripListsFromTraffic = (%q, %t), want %q", rem, hasRem, "any(dns.domains[*] in $abc123)")
	}
}

func TestEnsureSpamAllowPrecedence(t *testing.T) {
	var updates []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p map[string]any
		_ = json.Unmarshal(body, &p)
		updates = append(updates, p)
		p["id"] = strings.TrimPrefix(r.URL.Path, "/rules/")
		resp, _ := json.Marshal(map[string]any{"success": true, "result": p})
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	cf := &cloudflareAPI{client: srv.Client(), baseURL: srv.URL, token: "tok", nextWriteAt: time.Now()}
	spamNames := map[string]struct{}{"HaGeZi Spam TLD": {}}
	otherNames := map[string]struct{}{"Malware Block": {}}

	// Case 1: Already valid (Malware 100 < Allow 150 < SpamTLD 200) -> 0 writes
	rules := []gatewayRule{
		{ID: "r-mal", Name: "Malware Block", Precedence: json.RawMessage("100")},
		{ID: "r-allow", Name: spamAllowRuleName, Action: "allow", Precedence: json.RawMessage("150")},
		{ID: "r-spam", Name: "HaGeZi Spam TLD", Precedence: json.RawMessage("200")},
	}
	ensureSpamAllowPrecedence(context.Background(), cf, spamNames, otherNames, rules)
	if len(updates) != 0 {
		t.Fatalf("expected 0 updates when already valid, got %d", len(updates))
	}

	// Case 2: Allow above Malware Block (50 < 100), non-DNS rule occupies 199 -> picks free slot < 199 and > 100
	rules = []gatewayRule{
		{ID: "r-allow", Name: spamAllowRuleName, Action: "allow", Precedence: json.RawMessage("50")},
		{ID: "r-mal", Name: "Malware Block", Precedence: json.RawMessage("100")},
		{ID: "r-http", Name: "HTTP Block", Filters: []string{"http"}, Precedence: json.RawMessage("199")},
		{ID: "r-spam", Name: "HaGeZi Spam TLD", Precedence: json.RawMessage("200")},
	}
	ensureSpamAllowPrecedence(context.Background(), cf, spamNames, otherNames, rules)
	if len(updates) != 1 {
		t.Fatalf("expected 1 update, got %d", len(updates))
	}
	gotPrec := int64(updates[0]["precedence"].(float64))
	if gotPrec <= 100 || gotPrec >= 200 || gotPrec == 199 {
		t.Errorf("allow moved to invalid/occupied slot %d", gotPrec)
	}

	// Case 3: Spam TLD above Malware Block (100 < 200) -> relocates both below maxAllPrec (300)
	updates = nil
	rules = []gatewayRule{
		{ID: "r-allow", Name: spamAllowRuleName, Action: "allow", Precedence: json.RawMessage("50")},
		{ID: "r-spam", Name: "HaGeZi Spam TLD", Precedence: json.RawMessage("100")},
		{ID: "r-mal", Name: "Malware Block", Precedence: json.RawMessage("200")},
		{ID: "r-l4", Name: "L4 Rule", Filters: []string{"l4"}, Precedence: json.RawMessage("300")},
	}
	ensureSpamAllowPrecedence(context.Background(), cf, spamNames, otherNames, rules)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates (relocate allow + spam), got %d", len(updates))
	}
	allowNew := int64(updates[0]["precedence"].(float64))
	spamNew := int64(updates[1]["precedence"].(float64))
	if allowNew <= 300 || spamNew <= allowNew {
		t.Errorf("expected allow > 300 and spam > allow, got allow=%d spam=%d", allowNew, spamNew)
	}
}

func TestUpsertRuleBlockPageOnlyForDNSBlock(t *testing.T) {
	var sent []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p map[string]any
		_ = json.Unmarshal(body, &p)
		sent = append(sent, p)
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"1","name":"r"}}`))
	}))
	defer srv.Close()
	cf := &cloudflareAPI{client: srv.Client(), baseURL: srv.URL, token: "tok", nextWriteAt: time.Now()}

	// allow rule must NOT get block_page_enabled injected
	_, err := cf.createRule(context.Background(), map[string]any{
		"name": "Allow", "action": "allow", "filters": []string{"dns"}, "traffic": "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := sent[0]["rule_settings"]; has {
		t.Errorf("allow rule unexpectedly got rule_settings: %v", sent[0]["rule_settings"])
	}

	// l4 block rule must NOT get block_page_enabled injected
	_, err = cf.createRule(context.Background(), map[string]any{
		"name": "L4", "action": "block", "filters": []string{"l4"}, "traffic": "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := sent[1]["rule_settings"]; has {
		t.Errorf("l4 rule unexpectedly got rule_settings: %v", sent[1]["rule_settings"])
	}

	// dns block rule SHOULD get block_page_enabled defaulted to false
	_, err = cf.createRule(context.Background(), map[string]any{
		"name": "DNS", "action": "block", "filters": []string{"dns"}, "traffic": "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := sent[2]["rule_settings"].(map[string]any)
	if v, exists := rs["block_page_enabled"]; !exists || v != false {
		t.Errorf("dns block rule expected block_page_enabled=false, got %v", rs)
	}
}

func TestCloudflareReqPostRetryPolicy(t *testing.T) {
	// POST must NOT retry on HTTP 500
	var post500 atomic.Int32
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		post500.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv500.Close()
	cf := &cloudflareAPI{client: srv500.Client(), baseURL: srv500.URL, token: "tok", nextWriteAt: time.Now()}
	if _, err := cf.req(context.Background(), http.MethodPost, "rules", map[string]any{"name": "x"}); err == nil {
		t.Fatal("expected error on POST 500")
	}
	if post500.Load() != 1 {
		t.Errorf("POST 500 attempted %d times, want 1", post500.Load())
	}

	// POST MUST retry on HTTP 429
	var post429 atomic.Int32
	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if post429.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"ok"}}`))
	}))
	defer srv429.Close()
	cf429 := &cloudflareAPI{client: srv429.Client(), baseURL: srv429.URL, token: "tok", nextWriteAt: time.Now()}
	if _, err := cf429.req(context.Background(), http.MethodPost, "rules", map[string]any{"name": "x"}); err != nil {
		t.Fatalf("expected POST 429 retry to succeed, got %v", err)
	}
	if post429.Load() != 2 {
		t.Errorf("POST 429 attempted %d times, want 2", post429.Load())
	}

	// GET MUST retry on HTTP 500
	var get500 atomic.Int32
	srvGet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if get500.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
	}))
	defer srvGet.Close()
	cfGet := &cloudflareAPI{client: srvGet.Client(), baseURL: srvGet.URL, token: "tok", nextWriteAt: time.Now()}
	if _, err := cfGet.req(context.Background(), http.MethodGet, "lists", nil); err != nil {
		t.Fatalf("expected GET 500 retry to succeed, got %v", err)
	}
	if get500.Load() != 2 {
		t.Errorf("GET 500 attempted %d times, want 2", get500.Load())
	}
}
