package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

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
