package main

import (
	"strings"
	"testing"
)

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
