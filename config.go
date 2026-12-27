package main

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	uaStr                  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	minRelevanceDomains    = 500_000
	maxSafeDomains         = 299_000
	maxCloudflareLists     = 299
	maxLabelPurgeAttempts  = 10
	unrankedRank           = uint32(math.MaxUint32)
	coreRankProtectionCap  = 10_000
	cacheMagicV3           = "RELCAC03"
	spamAllowRuleName      = "Allow: Spam Exceptions"
	defaultSpamTLDPrio     = 95
	dummyTrafficExpression = `any(dns.domains[*] in {"invalid.local.blocklist.temp"})`
)

var (
	defaultProtectedRules = []string{
		"IoT Bypass", "Custom", "Keywords", "SafeSearch",
		"Global Blocklist", "Global Bypass", "Block IoT Network",
		"YouTube Restricted", "Restrict YouTube",
	}
	defaultTopLists = []struct {
		URL, Compression string
		Col, RankCol     int
		SkipHeader       bool
	}{
		{"https://tranco-list.eu/top-1m.csv.zip", "zip", 1, -1, false},
		{"https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz", "gzip", 0, 1, true},
		{"https://downloads.majestic.com/majestic_million.csv", "raw", 2, -1, true},
		{"https://openpagerank.keywordseverywhere.com/downloads/top10milliondomains.csv.zip", "zip", 1, -1, true},
		{"https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip", "zip", 1, -1, false},
	}
	trimmableKeywords = []string{"porn", "nsfw", "adult", "malware", "tif", "threat", "badware"}
	priorityRules     = []struct {
		prio int
		kws  []string
	}{
		{20, []string{"normal", "relaxed", "base"}},
		{25, []string{"restrictive", "pro", "adblock"}},
		{30, []string{"social", "ai"}},
		{40, []string{"piracy"}},
		{80, []string{"malware", "tif", "threat", "phish"}},
		{85, []string{"badware"}},
		{90, []string{"porn", "nsfw", "adult"}},
	}
)

func logInfo(f string, a ...any) { fmt.Printf("[INFO] "+f+"\n", a...) }
func logWarn(f string, a ...any) { fmt.Fprintf(os.Stderr, "[WARN] "+f+"\n", a...) }
func logErr(f string, a ...any)  { fmt.Fprintf(os.Stderr, "[ERROR] "+f+"\n", a...) }

func ptrOr[T any](p *T, def T) T {
	if p != nil {
		return *p
	}
	return def
}

func jitterMs(maxMs int64) time.Duration {
	if maxMs <= 1 {
		return 0
	}
	return time.Duration(rand.Int64N(maxMs)) * time.Millisecond
}

func divCeil(n, d int) int {
	if n <= 0 {
		return 0
	}
	return (n + d - 1) / d
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func matchesScrubTarget(name string, targets []string) bool {
	for _, t := range targets {
		if t != "" && strings.HasPrefix(name, t) {
			return true
		}
	}
	return false
}

// ---------- Configuration ----------

type settingsConfig struct {
	MaxWorkers               *int     `toml:"max_workers"`
	MaxListSize              *int     `toml:"max_list_size"`
	TotalQuota               *int     `toml:"total_quota"`
	RequestTimeout           any      `toml:"request_timeout"`
	ScrubTargets             []string `toml:"scrub_targets"`
	AutoEnableRules          *bool    `toml:"auto_enable_rules"`
	BlockPageEnabled         *bool    `toml:"block_page_enabled"`
	BaseFeed                 string   `toml:"base_feed"`
	ProtectedRules           []string `toml:"protected_rules"`
	UnmanagedListKeywords    []string `toml:"unmanaged_list_keywords"`
	NeverBlock               []string `toml:"never_block"`
	RelevanceCacheDir        string   `toml:"relevance_cache_dir"`
	RelevanceMinRefreshHours *int64   `toml:"relevance_min_refresh_hours"`
	RelevanceTTLDays         *int64   `toml:"relevance_ttl_days"`
}

type policyConfig struct {
	Prefix             string   `toml:"prefix"`
	Name               string   `toml:"name"`
	Type               string   `toml:"type"`
	Action             string   `toml:"action"`
	Priority           *int     `toml:"priority"`
	Trimmable          *bool    `toml:"trimmable"`
	Include            []string `toml:"include"`
	Exclude            []string `toml:"exclude"`
	UseSpamTLD         bool     `toml:"use_spam_tld"`
	RestrictUsers      bool     `toml:"restrict_users"`
	IdentityCondition  string   `toml:"identity_condition"`
	Enabled            *bool    `toml:"enabled"`
	BlockPageEnabled   *bool    `toml:"block_page_enabled"`
	BlockReason        string   `toml:"block_reason"`
	IPCategories       bool     `toml:"ip_categories"`
	SecurityCategories []any    `toml:"security_categories"`
	ContentCategories  []any    `toml:"content_categories"`
	AppIDs             []any    `toml:"app_ids"`
	ApplicationTypeIDs []any    `toml:"application_type_ids"`
	Domains            []string `toml:"domains"`
}

func (p policyConfig) resolvedType() string {
	if p.Type == "" {
		return "DOMAIN"
	}
	return strings.ToUpper(p.Type)
}

func (p policyConfig) resolvedAction() string {
	if p.Action == "" {
		return "block"
	}
	return p.Action
}

func (p policyConfig) effectiveIdentity(cfg *appConfig) string {
	if p.RestrictUsers {
		return cfg.TargetIdentity
	}
	return strings.TrimSpace(p.IdentityCondition)
}

func (p policyConfig) isScoped(cfg *appConfig) bool { return p.effectiveIdentity(cfg) != "" }

func (p policyConfig) willBeEnabled(cfg *appConfig, existing *gatewayRule) bool {
	if p.Enabled != nil && !*p.Enabled {
		return false
	}
	if cfg.AutoEnableRules {
		return true
	}
	if existing != nil {
		return existing.Enabled
	}
	return p.Enabled != nil && *p.Enabled
}

func (p policyConfig) isTrimmable() bool {
	if p.resolvedAction() == "allow" || p.resolvedType() == "IP" {
		return false
	}
	if p.Trimmable != nil {
		return *p.Trimmable
	}
	full := strings.ToLower(p.Name + " " + p.Prefix + " " + strings.Join(p.Include, " "))
	return containsAny(full, trimmableKeywords)
}

func (p policyConfig) resolvedPriority(cfg *appConfig) int {
	if p.Priority != nil {
		return *p.Priority
	}
	if p.resolvedAction() == "allow" {
		return 0
	}
	if p.resolvedType() == "IP" {
		return 50
	}
	key := strings.ToLower(p.Name + " " + p.Prefix)
	if strings.Contains(key, "bypass") {
		return 10
	}
	if slices.Contains(p.Include, cfg.BaseFeed) {
		return 20
	}
	for _, r := range priorityRules {
		if containsAny(key, r.kws) {
			return r.prio
		}
	}
	return 60
}

type rawConfig struct {
	Settings        settingsConfig                    `toml:"settings"`
	Sources         map[string]any                    `toml:"sources"`
	IPSources       map[string]any                    `toml:"ip_sources"`
	Policies        map[string]policyConfig           `toml:"policies"`
	TLD             struct{ URL string `toml:"url"` } `toml:"tld"`
	SpamAllowSource *struct {
		Name      string `toml:"name"`
		URL       string `toml:"url"`
		Relevance *bool  `toml:"relevance"`
	} `toml:"spam_allow_source"`
	GatewayPolicies map[string]any `toml:"gateway_policies"`
}

type appConfig struct {
	APIToken, AccountID, TargetIdentity, BaseFeed, RelevanceCacheDir string
	MaxWorkers, MaxListSize, TotalQuota                              int
	Timeout                                                          time.Duration
	ScrubTargets, UnmanagedListKeywords                              []string
	AutoEnableRules, BlockPageEnabled                                bool
	ForceRefreshRelevance, StrictFeeds                               bool
	ProtectedRules, NeverBlock, NeverBlockAncestors                  map[string]struct{}
	RelevanceMinRefreshSecs, RelevanceTTLSecs                        int64
	Raw                                                              rawConfig
}

func (c *appConfig) isManagedList(name string) bool {
	return matchesScrubTarget(name, c.ScrubTargets) && !containsAny(name, c.UnmanagedListKeywords)
}

func (c *appConfig) isProtectedRule(name string) bool {
	if _, ok := c.ProtectedRules[name]; ok {
		return true
	}
	for k := range c.ProtectedRules {
		if k != "" && (strings.HasPrefix(name, k+" ") || strings.HasPrefix(name, k+":")) {
			return true
		}
	}
	return false
}

func (c *appConfig) isNeverBlocked(domain string) bool {
	if len(c.NeverBlock) == 0 {
		return false
	}
	if _, ok := c.NeverBlockAncestors[domain]; ok {
		return true
	}
	return hasSuffixDomain(domain, c.NeverBlock)
}

func parseTimeoutSecs(v any) int64 {
	if arr, ok := v.([]any); ok && len(arr) > 0 {
		v = arr[len(arr)-1]
	}
	switch val := v.(type) {
	case int64:
		return max(val, 5)
	case float64:
		return max(int64(val), 5)
	default:
		return 30
	}
}

func isValidExcludedEmail(e string) bool {
	return e != "" && !strings.ContainsAny(e, " \t\r\n\"'\\")
}

func loadConfig(configPath string, forceRefresh, strict bool) (*appConfig, error) {
	var raw rawConfig
	if _, err := toml.DecodeFile(configPath, &raw); err != nil {
		return nil, fmt.Errorf("failed to load %s: %w", configPath, err)
	}

	apiToken := strings.TrimSpace(os.Getenv("API_TOKEN"))
	accountID := strings.TrimSpace(os.Getenv("ACCOUNT_ID"))
	if apiToken == "" || accountID == "" {
		return nil, errors.New("missing API_TOKEN or ACCOUNT_ID in environment")
	}

	var excluded []string
	for _, rawEmail := range append(
		[]string{os.Getenv("SECONDARY_EMAIL"), os.Getenv("TERTIARY_EMAIL")},
		strings.Split(os.Getenv("EXCLUDED_EMAILS"), ",")...,
	) {
		e := strings.TrimSpace(rawEmail)
		if e == "" {
			continue
		}
		if !isValidExcludedEmail(e) {
			logWarn("Ignoring malformed excluded email %q", e)
			continue
		}
		if q := strconv.Quote(e); !slices.Contains(excluded, q) {
			excluded = append(excluded, q)
		}
	}
	targetIdentity := ""
	if len(excluded) > 0 {
		targetIdentity = fmt.Sprintf("not(identity.email in {%s})", strings.Join(excluded, " "))
	}

	s := raw.Settings
	protList := s.ProtectedRules
	if len(protList) == 0 {
		protList = defaultProtectedRules
	}
	protected := make(map[string]struct{}, len(protList)+len(raw.GatewayPolicies))
	for _, r := range protList {
		protected[r] = struct{}{}
	}
	for k := range raw.GatewayPolicies {
		protected[k] = struct{}{}
	}

	unmanaged := s.UnmanagedListKeywords
	if len(unmanaged) == 0 {
		unmanaged = []string{"IoT Bypass"}
	}

	neverBlock := make(map[string]struct{}, len(s.NeverBlock))
	neverBlockAncestors := make(map[string]struct{}, len(s.NeverBlock))
	for _, d := range s.NeverBlock {
		if clean, ok := normalizeDomainBytes([]byte(d), nil); ok {
			dom := string(clean)
			neverBlock[dom] = struct{}{}
			for rest := dom; ; {
				dot := strings.IndexByte(rest, '.')
				if dot < 0 {
					break
				}
				parent := rest[dot+1:]
				if strings.IndexByte(parent, '.') < 0 {
					break
				}
				neverBlockAncestors[parent] = struct{}{}
				rest = parent
			}
		}
	}

	cacheDir := strings.TrimSpace(os.Getenv("RELEVANCE_CACHE_DIR"))
	if cacheDir == "" {
		cacheDir = strings.TrimSpace(s.RelevanceCacheDir)
	}
	if cacheDir == "" {
		cacheDir = filepath.Join(".cache", "relevance")
	}
	baseFeed := s.BaseFeed
	if baseFeed == "" {
		baseFeed = "HaGeZi Normal"
	}

	return &appConfig{
		APIToken:                apiToken,
		AccountID:               accountID,
		TargetIdentity:          targetIdentity,
		MaxWorkers:              max(ptrOr(s.MaxWorkers, 8), 1),
		MaxListSize:             max(ptrOr(s.MaxListSize, 1000), 1),
		TotalQuota:              min(max(ptrOr(s.TotalQuota, maxSafeDomains), 1), maxSafeDomains),
		Timeout:                 time.Duration(parseTimeoutSecs(s.RequestTimeout)) * time.Second,
		ScrubTargets:            s.ScrubTargets,
		AutoEnableRules:         ptrOr(s.AutoEnableRules, true),
		BlockPageEnabled:        ptrOr(s.BlockPageEnabled, false),
		BaseFeed:                baseFeed,
		ProtectedRules:          protected,
		UnmanagedListKeywords:   unmanaged,
		NeverBlock:              neverBlock,
		NeverBlockAncestors:     neverBlockAncestors,
		RelevanceCacheDir:       cacheDir,
		RelevanceMinRefreshSecs: max(ptrOr(s.RelevanceMinRefreshHours, 24), 0) * 3600,
		RelevanceTTLSecs:        max(ptrOr(s.RelevanceTTLDays, 7), 1) * 86400,
		ForceRefreshRelevance:   forceRefresh,
		StrictFeeds:             strict,
		Raw:                     raw,
	}, nil
}
