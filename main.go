package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------- Main Orchestration ----------

func run(ctx context.Context) error {
	start := time.Now()
	configPath := flag.String("config", "config.toml", "Path to config.toml")
	forceRefresh := flag.Bool("force-refresh-relevance", false, "Force rebuild of relevance cache")
	strictFeeds := flag.Bool("strict", false, "Exit non-zero if any upstream feed fails")
	flag.Parse()

	cfg, err := loadConfig(*configPath, *forceRefresh, *strictFeeds)
	if err != nil {
		return err
	}
	cf := newCloudflareAPI(cfg)

	policyKeys := make([]string, 0, len(cfg.Raw.Policies))
	for k := range cfg.Raw.Policies {
		policyKeys = append(policyKeys, k)
	}
	slices.Sort(policyKeys)

	allPolicies := make([]policyConfig, 0, len(policyKeys)+1)
	spamTLDBlockNames := make(map[string]struct{})
	trimmableSources := make(map[string]struct{})
	useSpamTLDAny := false
	minSpamTLDPrio := defaultSpamTLDPrio
	hasSpamTLDPrio := false

	for _, k := range policyKeys {
		p := cfg.Raw.Policies[k]
		if p.RestrictUsers && cfg.TargetIdentity == "" {
			return fmt.Errorf("policy '%s' sets restrict_users=true but no excluded emails are configured (set SECONDARY_EMAIL, TERTIARY_EMAIL, or EXCLUDED_EMAILS)", p.Name)
		}
		if p.UseSpamTLD {
			useSpamTLDAny = true
			if p.resolvedAction() != "allow" && p.Name != "" {
				spamTLDBlockNames[p.Name] = struct{}{}
				prio := p.resolvedPriority(cfg)
				if !hasSpamTLDPrio || prio < minSpamTLDPrio {
					minSpamTLDPrio = prio
					hasSpamTLDPrio = true
				}
			}
		}
		if p.isTrimmable() {
			for _, inc := range p.Include {
				trimmableSources[inc] = struct{}{}
			}
		}
		allPolicies = append(allPolicies, p)
	}

	domainSources := parseSources(cfg.Raw.Sources, false)
	ipSources := parseSources(cfg.Raw.IPSources, true)

	if useSpamTLDAny && cfg.Raw.SpamAllowSource != nil && cfg.Raw.SpamAllowSource.Name != "" {
		sa := cfg.Raw.SpamAllowSource
		allowPrio := max(minSpamTLDPrio-1, 1)
		allPolicies = append(allPolicies, policyConfig{
			Prefix: "L_AllowSpam", Name: spamAllowRuleName, Type: "DOMAIN", Action: "allow",
			Priority: &allowPrio, Include: []string{sa.Name},
		})
		domainSources = append(domainSources, sourceSpec{
			Name: sa.Name, URLs: []string{sa.URL}, EnableRelevance: ptrOr(sa.Relevance, false),
		})
	}

	feedClient := newFeedHTTPClient()
	needsRelevance := slices.ContainsFunc(domainSources, func(s sourceSpec) bool { return s.EnableRelevance }) || len(trimmableSources) > 0
	needsRelForSource := func(s sourceSpec) bool {
		if !needsRelevance {
			return false
		}
		_, inTrim := trimmableSources[s.Name]
		return s.EnableRelevance || inTrim
	}

	// Cancel background startup I/O immediately if relevance loading fails
	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()

	// Launch all independent startup I/O concurrently (CF lists/rules, Spam TLDs, IP feeds, non-relevance feeds)
	var (
		existingLists []gatewayList
		existingRules []gatewayRule
		listsErr      error
		rulesErr      error
		tldExpr       string
		spamTLDs      map[string]struct{}
		tldFailed     bool
		bgWG          sync.WaitGroup
	)
	bgWG.Add(2)
	go func() { defer bgWG.Done(); existingLists, listsErr = cf.getLists(bgCtx) }()
	go func() { defer bgWG.Done(); existingRules, rulesErr = cf.getRules(bgCtx) }()
	if cfg.Raw.TLD.URL != "" && useSpamTLDAny {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			var tErr error
			if tldExpr, spamTLDs, tErr = fetchSpamTLDs(bgCtx, feedClient, cfg.Raw.TLD.URL); tErr != nil {
				logErr("Spam TLD feed failure: %v. Preserving TLD-dependent policies.", tErr)
				tldFailed = true
			}
		}()
	}

	type feedOutcome struct {
		name string
		feed fetchedFeed
		err  error
	}
	totalSources := len(domainSources) + len(ipSources)
	outcomes := make([]feedOutcome, totalSources)
	sem := make(chan struct{}, cfg.MaxWorkers)
	var feedWG sync.WaitGroup

	launchDomain := func(fetchCtx context.Context, i int, spec sourceSpec, rel *relevanceSet) {
		feedWG.Add(1)
		go func() {
			defer feedWG.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-fetchCtx.Done():
				outcomes[i] = feedOutcome{name: spec.Name, err: fetchCtx.Err()}
				return
			}
			kept, fErr := fetchFeedSource(fetchCtx, feedClient, spec, rel)
			if fErr == nil && len(kept) == 0 {
				fErr = fmt.Errorf("feed '%s' returned 0 valid domains", spec.Name)
			}
			outcomes[i] = feedOutcome{name: spec.Name, feed: fetchedFeed{Domains: kept}, err: fErr}
		}()
	}

	for i, spec := range domainSources {
		if !needsRelForSource(spec) {
			launchDomain(bgCtx, i, spec, nil)
		}
	}
	for j, spec := range ipSources {
		idx := len(domainSources) + j
		feedWG.Add(1)
		go func(idx int, spec sourceSpec) {
			defer feedWG.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-bgCtx.Done():
				outcomes[idx] = feedOutcome{name: spec.Name, err: bgCtx.Err()}
				return
			}
			nets, fErr := fetchIPSource(bgCtx, feedClient, spec)
			if fErr == nil && len(nets) == 0 {
				fErr = fmt.Errorf("IP feed '%s' returned 0 valid subnets", spec.Name)
			}
			outcomes[idx] = feedOutcome{name: spec.Name, feed: fetchedFeed{IsIP: true, IPs: nets}, err: fErr}
		}(idx, spec)
	}

	var relSet *relevanceSet
	relevanceStatus, relevanceCount := "unused", 0
	if needsRelevance {
		if relSet, relevanceStatus, err = resolveRelevanceDataset(ctx, feedClient, cfg); err != nil {
			bgCancel()
			feedWG.Wait()
			bgWG.Wait()
			return err
		}
		relevanceCount = relSet.len()
		for i, spec := range domainSources {
			if needsRelForSource(spec) {
				launchDomain(bgCtx, i, spec, relSet)
			}
		}
	}

	feedWG.Wait()
	relSet = nil
	runtime.GC()
	bgWG.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if listsErr != nil {
		return listsErr
	}
	if rulesErr != nil {
		return rulesErr
	}

	fetched := make(map[string]fetchedFeed, totalSources)
	failedFeeds := make(map[string]struct{})
	var failedFeedList []string
	for _, o := range outcomes {
		if o.err != nil {
			logErr("Upstream feed '%s' failed: %v. Preserving dependent policies.", o.name, o.err)
			failedFeeds[o.name] = struct{}{}
			failedFeedList = append(failedFeedList, fmt.Sprintf("%s (%v)", o.name, o.err))
		} else {
			fetched[o.name] = o.feed
		}
	}
	if tldFailed {
		failedFeedList = append(failedFeedList, "Spam TLD Feed")
	}
	if totalSources > 0 && len(fetched) == 0 {
		return fmt.Errorf("all %d upstream feeds failed; aborting", totalSources)
	}
	feedsOK := len(fetched)

	var activePolicies, preservedPolicies []policyConfig
	for _, p := range allPolicies {
		hasBadDep := slices.ContainsFunc(p.Include, func(s string) bool { _, b := failedFeeds[s]; return b }) ||
			slices.ContainsFunc(p.Exclude, func(s string) bool { _, b := failedFeeds[s]; return b })
		if hasBadDep || (p.UseSpamTLD && tldFailed) {
			logWarn("Preserving Cloudflare state for '%s' due to feed failure.", p.Name)
			preservedPolicies = append(preservedPolicies, p)
		} else {
			activePolicies = append(activePolicies, p)
		}
	}

	stripSpamTLDs := false
	if !tldFailed && len(spamTLDs) > 0 {
		for _, p := range allPolicies {
			if !p.UseSpamTLD || p.resolvedAction() == "allow" || p.isScoped(cfg) {
				continue
			}
			var existing *gatewayRule
			if idx := slices.IndexFunc(existingRules, func(r gatewayRule) bool { return r.Name == p.Name }); idx >= 0 {
				existing = &existingRules[idx]
			}
			if p.willBeEnabled(cfg, existing) {
				stripSpamTLDs = true
				break
			}
		}
	}

	preservedListIDs, preservedRuleNames := make(map[string]struct{}), make(map[string]struct{})
	preservedItems := 0
	preservedStats := make([]policySyncStats, 0, len(preservedPolicies))
	for _, p := range preservedPolicies {
		preservedRuleNames[p.Name] = struct{}{}
		matched := matchPolicyLists(existingLists, p.Prefix)
		pItems := 0
		for _, l := range matched {
			preservedListIDs[l.ID] = struct{}{}
			if l.Count != nil {
				pItems += int(*l.Count)
			}
		}
		preservedItems += pItems
		preservedStats = append(preservedStats, policySyncStats{
			Name: p.Name, Prefix: p.Prefix, Type: p.resolvedType(), Priority: p.resolvedPriority(cfg),
			Trimmable: p.isTrimmable(), Status: "preserved", Entries: pItems, ListsTotal: len(matched), RuleAction: "preserved",
		})
	}

	unmanagedLists, unmanagedItems, currentManagedItems := 0, 0, 0
	for _, l := range existingLists {
		if cfg.isManagedList(l.Name) {
			if l.Count != nil {
				currentManagedItems += int(*l.Count)
			}
		} else {
			unmanagedLists++
			if l.Count != nil {
				unmanagedItems += int(*l.Count)
			}
		}
	}

	maxActiveLists := max(maxCloudflareLists-unmanagedLists-len(preservedListIDs), 0)
	activeQuota := max(cfg.TotalQuota-unmanagedItems-preservedItems, 0)
	var summaryWarnings []string

	shedTiers := []struct {
		label string
		drop  func(string) bool
	}{
		{"OISD NSFW", func(l string) bool { return strings.Contains(l, "oisd") && strings.Contains(l, "nsfw") }},
		{"TIF IPs", func(l string) bool { return strings.Contains(l, "tif") && strings.Contains(l, "ip") }},
		{"TIF domain feeds", func(l string) bool { return strings.Contains(l, "tif") }},
	}

	var shedWarns []string
	compiled, guardWarns := buildPolicySets(cfg, activePolicies, existingRules, fetched, spamTLDs, stripSpamTLDs)
	trimToCoreFloor(compiled, activeQuota, maxActiveLists, cfg.MaxListSize)
	activeEntries, minLists := sumMinCapacity(compiled, cfg.MaxListSize)

	for _, tier := range shedTiers {
		if activeEntries <= activeQuota && minLists <= maxActiveLists {
			break
		}
		if filterPolicyIncludes(activePolicies, func(inc string) bool { return !tier.drop(strings.ToLower(inc)) }) == 0 {
			continue
		}
		msg := fmt.Sprintf("Capacity exceeded (%d/%d entries, %d/%d min lists); shedding %s...",
			activeEntries, activeQuota, minLists, maxActiveLists, tier.label)
		logWarn("%s", msg)
		shedWarns = append(shedWarns, msg)

		compiled, guardWarns = buildPolicySets(cfg, activePolicies, existingRules, fetched, spamTLDs, stripSpamTLDs)
		trimToCoreFloor(compiled, activeQuota, maxActiveLists, cfg.MaxListSize)
		activeEntries, minLists = sumMinCapacity(compiled, cfg.MaxListSize)
	}
	if activeEntries > activeQuota || minLists > maxActiveLists {
		trimHard(compiled, activeQuota, maxActiveLists, cfg.MaxListSize)
		activeEntries, minLists = sumMinCapacity(compiled, cfg.MaxListSize)
	}
	trimWarns := formatTrimWarnings(compiled)

	if activeEntries > activeQuota || minLists > maxActiveLists {
		return fmt.Errorf("capacity exceeded after all tiers (%d/%d entries, %d/%d lists)",
			activeEntries, activeQuota, minLists, maxActiveLists)
	}
	if len(guardWarns) > 0 {
		summaryWarnings = append(summaryWarnings, fmt.Sprintf("Config never_block stripped %d domain(s): %s",
			len(guardWarns), strings.Join(guardWarns, ", ")))
	}
	summaryWarnings = append(summaryWarnings, shedWarns...)
	summaryWarnings = append(summaryWarnings, trimWarns...)

	fetched = nil
	outcomes = nil
	totalChunks := assignHashBuckets(compiled, existingLists, cfg.MaxListSize, maxActiveLists)

	logInfo("Cloudflare lists: %d total (%d unmanaged/%d items, %d preserved/%d items, %d live managed items). Syncing %d list(s)...",
		len(existingLists), unmanagedLists, unmanagedItems, len(preservedListIDs), preservedItems, currentManagedItems, totalChunks)

	standaloneRules := syncStandalonePolicies(ctx, cf, cfg, existingRules)
	reclaimSnapshots, reclaimedIDs, err := reclaimStaleResources(
		ctx, cf, cfg, compiled, tldExpr, preservedListIDs, preservedRuleNames, &existingLists, &existingRules,
	)
	if err != nil {
		return err
	}

	allActiveIDs, allSurplusIDs, allActiveRules, policyStats, totalPurged, syncErr := syncAllPolicies(
		ctx, cf, cfg, existingLists, &existingRules, compiled, tldExpr, preservedListIDs, preservedRuleNames, standaloneRules,
	)
	if syncErr != nil {
		restoreDetachedRules(cf, reclaimSnapshots, reclaimedIDs)
		return syncErr
	}

	if err := cleanupOrphans(ctx, cf, cfg, existingLists, &existingRules, allActiveIDs, allSurplusIDs, allActiveRules); err != nil {
		return err
	}

	otherManagedBlockNames := make(map[string]struct{}, len(compiled)+len(preservedPolicies))
	for _, cp := range compiled {
		if cp.Policy.resolvedAction() != "allow" && !cp.Policy.UseSpamTLD && cp.Policy.Name != "" {
			otherManagedBlockNames[cp.Policy.Name] = struct{}{}
		}
	}
	for _, p := range preservedPolicies {
		if p.resolvedAction() != "allow" && !p.UseSpamTLD && p.Name != "" {
			otherManagedBlockNames[p.Name] = struct{}{}
		}
	}
	summaryWarnings = append(summaryWarnings, ensureSpamAllowPrecedence(ctx, cf, spamTLDBlockNames, otherManagedBlockNames, existingRules)...)

	policyStats = append(policyStats, preservedStats...)
	slices.SortFunc(policyStats, func(a, b policySyncStats) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	totals := sumPolicyStats(policyStats)
	elapsed := time.Since(start)
	totalLive := max(activeEntries-totalPurged, 0) + preservedItems + unmanagedItems
	logInfo("Sync finished in %.2fs | relevance=%s | lists=%d (C:%d U:%d S:%d) | items=%d/%d | tld_stripped=%d | purged=%d | feeds_ok=%d failed=%d",
		elapsed.Seconds(), relevanceStatus, len(allActiveIDs), totals.Created, totals.Updated, totals.Skipped,
		totalLive, cfg.TotalQuota, totals.TLDStripped, totalPurged, feedsOK, len(failedFeedList))

	writeStepSummary(elapsed, relevanceStatus, relevanceCount, feedsOK, totalLive, cfg.TotalQuota,
		len(allActiveIDs), unmanagedLists, totals, failedFeedList, summaryWarnings, policyStats)

	if cfg.StrictFeeds && len(failedFeedList) > 0 {
		return fmt.Errorf("--strict enabled and %d upstream feed(s) failed", len(failedFeedList))
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		logErr("%v", err)
		os.Exit(1)
	}
}
