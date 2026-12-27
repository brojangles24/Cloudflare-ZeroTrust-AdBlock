package main

import (
	"fmt"
	"strings"
	"testing"
)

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
