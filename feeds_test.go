package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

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
