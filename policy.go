package main

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/zeebo/xxh3"
	"go4.org/netipx"
)

// ---------- Policy Compilation, Dedup, Rank Trimming & Hash Bucketing ----------

type fetchedFeed struct {
	IsIP    bool
	Domains map[string]uint32
	IPs     map[netip.Prefix]struct{}
}

type rankedEntry struct {
	Value string
	Rank  uint32
}

type compiledPolicy struct {
	Policy                                                     policyConfig
	Priority                                                   int
	Trimmable                                                  bool
	Entries                                                    []rankedEntry
	Chunks                                                     [][]string
	RawCount, DedupedCount, TrimmedCount, Guarded, TLDStripped int
}

func buildPolicySets(
	cfg *appConfig,
	policies []policyConfig,
	existingRules []gatewayRule,
	fetched map[string]fetchedFeed,
	spamTLDs map[string]struct{},
	stripSpamTLDs bool,
) ([]compiledPolicy, []string) {
	type rawPolicySet struct {
		policy       policyConfig
		priority     int
		trimmable    bool
		domains      map[string]uint32
		ips          []string
		rawCount     int
		guardedCount int
		tldStripped  int
		guardedHits  []string
	}

	rawSets := make([]rawPolicySet, len(policies))
	sem := make(chan struct{}, cfg.MaxWorkers)
	var wg sync.WaitGroup

	for i, pol := range policies {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p policyConfig) {
			defer wg.Done()
			defer func() { <-sem }()

			prio := p.resolvedPriority(cfg)
			if p.resolvedType() == "IP" {
				var b netipx.IPSetBuilder
				for _, inc := range p.Include {
					if f, ok := fetched[inc]; ok && f.IsIP {
						for pf := range f.IPs {
							b.AddPrefix(pf)
						}
					}
				}
				for _, exc := range p.Exclude {
					if f, ok := fetched[exc]; ok && f.IsIP {
						for pf := range f.IPs {
							b.RemovePrefix(pf)
						}
					}
				}
				var collapsed []string
				if ipSet, err := b.IPSet(); err == nil && ipSet != nil {
					pfs := ipSet.Prefixes()
					collapsed = make([]string, len(pfs))
					for j, pf := range pfs {
						collapsed[j] = pf.String()
					}
				}
				rawSets[i] = rawPolicySet{policy: p, priority: prio, ips: collapsed, rawCount: len(collapsed)}
				return
			}

			estCap := 0
			for _, inc := range p.Include {
				if f, ok := fetched[inc]; ok && !f.IsIP {
					estCap = max(estCap, len(f.Domains))
				}
			}
			pSet := make(map[string]uint32, estCap)
			for _, inc := range p.Include {
				if f, ok := fetched[inc]; ok && !f.IsIP {
					for d, r := range f.Domains {
						if prev, exists := pSet[d]; !exists || r < prev {
							pSet[d] = r
						}
					}
				}
			}
			if len(p.Exclude) > 0 {
				excSet := make(map[string]struct{})
				for _, exc := range p.Exclude {
					if f, ok := fetched[exc]; ok && !f.IsIP {
						for d := range f.Domains {
							excSet[d] = struct{}{}
						}
					}
				}
				if len(excSet) > 0 {
					for d := range pSet {
						if hasSuffixDomain(d, excSet) {
							delete(pSet, d)
						}
					}
				}
			}

			var guardedHits []string
			tldStripped := 0
			if p.resolvedAction() != "allow" {
				if len(spamTLDs) > 0 && (stripSpamTLDs || p.UseSpamTLD) {
					for d := range pSet {
						if dot := strings.LastIndexByte(d, '.'); dot >= 0 {
							if _, blocked := spamTLDs[d[dot+1:]]; blocked {
								delete(pSet, d)
								tldStripped++
							}
						}
					}
				}
				if len(cfg.NeverBlock) > 0 {
					for d := range pSet {
						if cfg.isNeverBlocked(d) {
							delete(pSet, d)
							guardedHits = append(guardedHits, fmt.Sprintf("%s (%s)", d, p.Name))
						}
					}
				}
			}

			for d, r := range pSet {
				hasParent := false
				for rest := d; ; {
					dot := strings.IndexByte(rest, '.')
					if dot < 0 {
						break
					}
					parent := rest[dot+1:]
					if strings.IndexByte(parent, '.') < 0 {
						break
					}
					if pr, ok := pSet[parent]; ok {
						if r < pr {
							pSet[parent] = r
						}
						hasParent = true
					}
					rest = parent
				}
				if hasParent {
					delete(pSet, d)
				}
			}

			rawSets[i] = rawPolicySet{
				policy: p, priority: prio, trimmable: p.isTrimmable(),
				domains: pSet, rawCount: len(pSet), guardedCount: len(guardedHits),
				tldStripped: tldStripped, guardedHits: guardedHits,
			}
		}(i, pol)
	}
	wg.Wait()

	var guardWarnings []string
	totalRaw, totalTLDStripped := 0, 0
	for _, rs := range rawSets {
		guardWarnings = append(guardWarnings, rs.guardedHits...)
		totalRaw += len(rs.domains)
		totalTLDStripped += rs.tldStripped
	}
	if totalTLDStripped > 0 {
		logInfo("Spam-TLD filter removed %d total domain(s) across policies", totalTLDStripped)
	}
	if len(guardWarnings) > 0 {
		slices.Sort(guardWarnings)
		logWarn("Config never_block stripped %d domain(s): %s", len(guardWarnings), strings.Join(guardWarnings, ", "))
	}

	existingByName := make(map[string]*gatewayRule, len(existingRules))
	for i := range existingRules {
		existingByName[existingRules[i].Name] = &existingRules[i]
	}

	order := make([]int, len(rawSets))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := cmp.Compare(rawSets[a].priority, rawSets[b].priority); c != 0 {
			return c
		}
		return cmp.Compare(rawSets[a].policy.Name, rawSets[b].policy.Name)
	})

	dedupCap := min(totalRaw, maxSafeDomains)
	globalStable := make(map[string]struct{}, dedupCap/2)
	globalTrimmablePrio := make(map[string]int, dedupCap/2)
	scopedStable := make(map[string]map[string]struct{})
	scopedAll := make(map[string]map[string]struct{})
	dedupCounts := make([]int, len(rawSets))

	for _, scopedPass := range []bool{false, true} {
		for _, idx := range order {
			rs := &rawSets[idx]
			if rs.policy.resolvedType() != "DOMAIN" || rs.policy.resolvedAction() == "allow" || rs.policy.isScoped(cfg) != scopedPass {
				continue
			}
			var pLookup, pStable, pAll map[string]struct{}
			if scopedPass {
				idKey := rs.policy.effectiveIdentity(cfg)
				if pStable = scopedStable[idKey]; pStable == nil {
					pStable = make(map[string]struct{}, len(rs.domains))
					scopedStable[idKey] = pStable
				}
				if pAll = scopedAll[idKey]; pAll == nil {
					pAll = make(map[string]struct{}, len(rs.domains))
					scopedAll[idKey] = pAll
				}
				pLookup = pStable
				if rs.trimmable {
					pLookup = pAll
				}
			}

			removed := 0
			for d := range rs.domains {
				dup := hasSuffixDomain(d, globalStable)
				if !dup && rs.trimmable {
					dup = hasSuffixDomainMaxPrio(d, globalTrimmablePrio, rs.priority)
				}
				if !dup && pLookup != nil {
					dup = hasSuffixDomain(d, pLookup)
				}
				if dup {
					delete(rs.domains, d)
					removed++
				}
			}
			dedupCounts[idx] = removed

			enabled := rs.policy.willBeEnabled(cfg, existingByName[rs.policy.Name])
			if enabled {
				for d := range rs.domains {
					if scopedPass {
						pAll[d] = struct{}{}
						if !rs.trimmable {
							pStable[d] = struct{}{}
						}
					} else if !rs.trimmable {
						globalStable[d] = struct{}{}
					} else if prev, ok := globalTrimmablePrio[d]; !ok || rs.priority < prev {
						globalTrimmablePrio[d] = rs.priority
					}
				}
			}
			if removed > 0 {
				logInfo("Cross-policy dedup removed %d duplicate domain(s) from '%s' (priority %d)",
					removed, rs.policy.Name, rs.priority)
			}
		}
	}

	out := make([]compiledPolicy, len(order))
	for outIdx, idx := range order {
		rs := &rawSets[idx]
		if rs.policy.resolvedType() == "IP" {
			entries := make([]rankedEntry, len(rs.ips))
			for j, cidr := range rs.ips {
				entries[j] = rankedEntry{Value: cidr}
			}
			out[outIdx] = compiledPolicy{Policy: rs.policy, Priority: rs.priority, Entries: entries, RawCount: rs.rawCount}
			continue
		}
		if rs.tldStripped > 0 {
			logInfo("Spam-TLD filter removed %d domain(s) from '%s' (priority %d)",
				rs.tldStripped, rs.policy.Name, rs.priority)
		}
		entries := make([]rankedEntry, 0, len(rs.domains))
		for d, r := range rs.domains {
			entries = append(entries, rankedEntry{Value: d, Rank: r})
		}
		rs.domains = nil
		slices.SortFunc(entries, func(a, b rankedEntry) int {
			if c := cmp.Compare(a.Rank, b.Rank); c != 0 {
				return c
			}
			return cmp.Compare(a.Value, b.Value)
		})
		out[outIdx] = compiledPolicy{
			Policy: rs.policy, Priority: rs.priority, Trimmable: rs.trimmable,
			Entries: entries, RawCount: rs.rawCount, DedupedCount: dedupCounts[idx],
			Guarded: rs.guardedCount, TLDStripped: rs.tldStripped,
		}
	}
	return out, guardWarnings
}

func sumMinCapacity(compiled []compiledPolicy, maxListSize int) (entries, minLists int) {
	for _, cp := range compiled {
		entries += len(cp.Entries)
		minLists += divCeil(len(cp.Entries), maxListSize)
	}
	return
}

func trimRevOrder(compiled []compiledPolicy) []int {
	revOrder := make([]int, 0, len(compiled))
	for i := range compiled {
		if compiled[i].Trimmable && len(compiled[i].Entries) > 0 {
			revOrder = append(revOrder, i)
		}
	}
	slices.SortFunc(revOrder, func(a, b int) int {
		if c := cmp.Compare(compiled[b].Priority, compiled[a].Priority); c != 0 {
			return c
		}
		return cmp.Compare(compiled[b].Policy.Name, compiled[a].Policy.Name)
	})
	return revOrder
}

func trimToCoreFloor(compiled []compiledPolicy, activeQuota, maxActiveLists, maxListSize int) {
	totalEntries, minLists := sumMinCapacity(compiled, maxListSize)
	if totalEntries <= activeQuota && minLists <= maxActiveLists {
		return
	}
	for _, idx := range trimRevOrder(compiled) {
		if totalEntries <= activeQuota {
			break
		}
		cp := &compiled[idx]
		floor := min(len(cp.Entries), coreRankProtectionCap)
		if avail := len(cp.Entries) - floor; avail > 0 {
			drop := min(avail, totalEntries-activeQuota)
			cp.Entries = cp.Entries[:len(cp.Entries)-drop]
			cp.TrimmedCount += drop
			totalEntries -= drop
		}
	}
}

func trimHard(compiled []compiledPolicy, activeQuota, maxActiveLists, maxListSize int) {
	totalEntries, minLists := sumMinCapacity(compiled, maxListSize)
	if totalEntries <= activeQuota && minLists <= maxActiveLists {
		return
	}
	revOrder := trimRevOrder(compiled)
	for _, idx := range revOrder {
		if totalEntries <= activeQuota {
			break
		}
		cp := &compiled[idx]
		if avail := len(cp.Entries); avail > 0 {
			drop := min(avail, totalEntries-activeQuota)
			cp.Entries = cp.Entries[:len(cp.Entries)-drop]
			cp.TrimmedCount += drop
			totalEntries -= drop
		}
	}

	_, minLists = sumMinCapacity(compiled, maxListSize)
	for minLists > maxActiveLists {
		maxPrio := math.MinInt
		for _, idx := range revOrder {
			if len(compiled[idx].Entries) > 0 && compiled[idx].Priority > maxPrio {
				maxPrio = compiled[idx].Priority
			}
		}
		if maxPrio == math.MinInt {
			break
		}
		bestIdx, bestDrop, bestName := -1, math.MaxInt, ""
		for _, idx := range revOrder {
			if compiled[idx].Priority != maxPrio {
				continue
			}
			n := len(compiled[idx].Entries)
			if n == 0 {
				continue
			}
			tail := n % maxListSize
			if tail == 0 {
				tail = maxListSize
			}
			if tail < bestDrop || (tail == bestDrop && compiled[idx].Policy.Name > bestName) {
				bestIdx, bestDrop, bestName = idx, tail, compiled[idx].Policy.Name
			}
		}
		if bestIdx < 0 {
			break
		}
		cp := &compiled[bestIdx]
		cp.Entries = cp.Entries[:len(cp.Entries)-bestDrop]
		cp.TrimmedCount += bestDrop
		minLists--
	}
}

func formatTrimWarnings(compiled []compiledPolicy) []string {
	var warnings []string
	for _, cp := range compiled {
		if cp.TrimmedCount > 0 {
			worst := "none"
			if n := len(cp.Entries); n > 0 {
				if r := cp.Entries[n-1].Rank; r == unrankedRank {
					worst = "unranked"
				} else {
					worst = fmt.Sprintf("#%d", r)
				}
			}
			msg := fmt.Sprintf("Rank-trimmed %d low-popularity domains from '%s' (kept %d, worst kept rank: %s)",
				cp.TrimmedCount, cp.Policy.Name, len(cp.Entries), worst)
			logWarn("%s", msg)
			warnings = append(warnings, msg)
		}
	}
	return warnings
}

func trimByRank(compiled []compiledPolicy, activeQuota, maxActiveLists, maxListSize int) []string {
	trimToCoreFloor(compiled, activeQuota, maxActiveLists, maxListSize)
	trimHard(compiled, activeQuota, maxActiveLists, maxListSize)
	return formatTrimWarnings(compiled)
}

func bucketEntries(entries []rankedEntry, numBuckets, maxListSize int) [][]string {
	if len(entries) == 0 || numBuckets <= 0 {
		return nil
	}
	if numBuckets == 1 {
		out := make([]string, len(entries))
		for i, e := range entries {
			out[i] = e.Value
		}
		slices.Sort(out)
		return [][]string{out}
	}

	buckets := make([][]string, numBuckets)
	avg := min(len(entries)/numBuckets+16, maxListSize)
	for i := range buckets {
		buckets[i] = make([]string, 0, avg)
	}
	for _, e := range entries {
		idx := int(xxh3.HashString(e.Value) % uint64(numBuckets))
		buckets[idx] = append(buckets[idx], e.Value)
	}

	var overflow []string
	for i := range buckets {
		slices.Sort(buckets[i])
		if len(buckets[i]) > maxListSize {
			overflow = append(overflow, buckets[i][maxListSize:]...)
			buckets[i] = buckets[i][:maxListSize]
		}
	}
	if len(overflow) > 0 {
		slices.Sort(overflow)
		touched := make([]bool, numBuckets)
		for _, item := range overflow {
			start := int(xxh3.HashString(item) % uint64(numBuckets))
			for step := 1; step <= numBuckets; step++ {
				if b := (start + step) % numBuckets; len(buckets[b]) < maxListSize {
					buckets[b] = append(buckets[b], item)
					touched[b] = true
					break
				}
			}
		}
		for i, wasTouched := range touched {
			if wasTouched {
				slices.Sort(buckets[i])
			}
		}
	}

	nonEmpty := buckets[:0]
	for _, b := range buckets {
		if len(b) > 0 {
			nonEmpty = append(nonEmpty, b)
		}
	}
	return nonEmpty
}

func assignHashBuckets(compiled []compiledPolicy, existingLists []gatewayList, maxListSize, maxActiveLists int) int {
	targetSize, minFillSize := max((maxListSize*90)/100, 1), max((maxListSize*75)/100, 1)
	bucketCounts, minBuckets := make([]int, len(compiled)), make([]int, len(compiled))
	totalBuckets := 0

	for i, cp := range compiled {
		n := len(cp.Entries)
		if n == 0 {
			continue
		}
		if n <= maxListSize {
			bucketCounts[i], minBuckets[i] = 1, 1
			totalBuckets++
			continue
		}
		minB, targetB, maxStickyB := divCeil(n, maxListSize), divCeil(n, targetSize), divCeil(n, minFillSize)
		minBuckets[i] = minB
		if existingB := len(matchPolicyLists(existingLists, cp.Policy.Prefix)); existingB >= minB && existingB <= maxStickyB {
			bucketCounts[i] = existingB
		} else {
			bucketCounts[i] = targetB
		}
		totalBuckets += bucketCounts[i]
	}

	for totalBuckets > maxActiveLists {
		slackestIdx, lowestFill := -1, math.MaxFloat64
		for i, cp := range compiled {
			if bucketCounts[i] > minBuckets[i] {
				if fill := float64(len(cp.Entries)) / float64(bucketCounts[i]); fill < lowestFill {
					lowestFill, slackestIdx = fill, i
				}
			}
		}
		if slackestIdx < 0 {
			break
		}
		totalBuckets -= bucketCounts[slackestIdx] - minBuckets[slackestIdx]
		bucketCounts[slackestIdx] = minBuckets[slackestIdx]
	}

	actualTotal := 0
	for i := range compiled {
		compiled[i].Chunks = bucketEntries(compiled[i].Entries, bucketCounts[i], maxListSize)
		actualTotal += len(compiled[i].Chunks)
	}
	return actualTotal
}

func compileCategoryExpression(p policyConfig) string {
	var parts []string
	for _, spec := range []struct {
		vals  []any
		field string
	}{
		{p.SecurityCategories, "dns.security_category[*]"},
		{p.ContentCategories, "dns.content_category[*]"},
		{p.AppIDs, "app.ids[*]"},
		{p.ApplicationTypeIDs, "app.type.ids[*]"},
	} {
		if len(spec.vals) > 0 {
			ids := make([]string, len(spec.vals))
			for i, v := range spec.vals {
				ids[i] = strings.Trim(fmt.Sprint(v), `"`)
			}
			parts = append(parts, fmt.Sprintf("any(%s in {%s})", spec.field, strings.Join(ids, " ")))
		}
	}
	if len(p.Domains) > 0 {
		var quoted []string
		for _, d := range p.Domains {
			clean, ok := normalizeDomainBytes([]byte(d), nil)
			if !ok {
				logWarn("Skipping invalid inline domain %q in policy '%s'", d, p.Name)
				continue
			}
			quoted = append(quoted, strconv.Quote(string(clean)))
		}
		if len(quoted) > 0 {
			parts = append(parts, fmt.Sprintf("any(dns.domains[*] in {%s})", strings.Join(quoted, " ")))
		}
	}
	return strings.Join(parts, " or ")
}

func filterPolicyIncludes(policies []policyConfig, keep func(string) bool) int {
	removed := 0
	for i := range policies {
		before := len(policies[i].Include)
		policies[i].Include = slices.DeleteFunc(policies[i].Include, func(s string) bool { return !keep(s) })
		removed += before - len(policies[i].Include)
	}
	return removed
}
