package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- Rule, Chunk & Cleanup Helpers ----------

func parseChunkIndex(listName, prefix string) (int, bool) {
	if prefix == "" {
		return 0, false
	}
	suffix, ok := strings.CutPrefix(listName, prefix+" ")
	if !ok || suffix == "" {
		return 0, false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(suffix)
	return n, err == nil
}

func matchPolicyLists(lists []gatewayList, prefix string) []gatewayList {
	if prefix == "" {
		return nil
	}
	type indexed struct {
		idx  int
		list gatewayList
	}
	var matched []indexed
	for _, l := range lists {
		if idx, ok := parseChunkIndex(l.Name, prefix); ok {
			matched = append(matched, indexed{idx: idx, list: l})
		}
	}
	slices.SortFunc(matched, func(a, b indexed) int { return cmp.Compare(a.idx, b.idx) })
	out := make([]gatewayList, len(matched))
	for i, m := range matched {
		out[i] = m.list
	}
	return out
}

// planPolicyListAssignments maps existing lists to desired 1-based chunk slots
// without ever creating concurrent rename collisions.
func planPolicyListAssignments(existingLists []gatewayList, prefix string, numChunks int) ([]gatewayList, []gatewayList) {
	matched := matchPolicyLists(existingLists, prefix)
	if len(matched) == 0 && numChunks == 0 {
		return nil, nil
	}
	byIndex := make(map[int]gatewayList, len(matched))
	var extras []gatewayList
	for _, l := range matched {
		idx, _ := parseChunkIndex(l.Name, prefix)
		expectedName := fmt.Sprintf("%s %03d", prefix, idx)
		if prev, exists := byIndex[idx]; !exists {
			byIndex[idx] = l
		} else if l.Name == expectedName && prev.Name != expectedName {
			extras = append(extras, prev)
			byIndex[idx] = l
		} else {
			extras = append(extras, l)
		}
	}

	assigned := make([]gatewayList, numChunks)
	for cIdx := 0; cIdx < numChunks; cIdx++ {
		if l, ok := byIndex[cIdx+1]; ok {
			assigned[cIdx] = l
			delete(byIndex, cIdx+1)
		}
	}

	remIndices := make([]int, 0, len(byIndex))
	for idx := range byIndex {
		remIndices = append(remIndices, idx)
	}
	slices.Sort(remIndices)
	leftovers := make([]gatewayList, 0, len(remIndices)+len(extras))
	for _, idx := range remIndices {
		leftovers = append(leftovers, byIndex[idx])
	}
	leftovers = append(leftovers, extras...)

	for cIdx := 0; cIdx < numChunks && len(leftovers) > 0; cIdx++ {
		if assigned[cIdx].ID == "" {
			assigned[cIdx] = leftovers[0]
			leftovers = leftovers[1:]
		}
	}
	return assigned, leftovers
}

func hashChunk(chunk []string) string {
	h := sha256.New()
	comma := []byte(",")
	for i, item := range chunk {
		if i > 0 {
			_, _ = h.Write(comma)
		}
		_, _ = io.WriteString(h, item)
	}
	var sum [sha256.Size]byte
	return hex.EncodeToString(h.Sum(sum[:0]))
}

func chunkMatchesRemote(target gatewayList, expectedName, rawHash string, rawLen int) bool {
	if target.Name != expectedName {
		return false
	}
	if storedHash, storedLen, hasSep := strings.Cut(target.Description, ":"); hasSep && storedHash == rawHash {
		if n, err := strconv.ParseInt(storedLen, 10, 64); err == nil {
			return target.Count == nil || *target.Count == n
		}
	}
	return target.Description == rawHash && (target.Count == nil || int(*target.Count) == rawLen)
}

func clauseReferencesID(clause, id string) bool {
	if id == "" {
		return false
	}
	needle := "$" + id
	for start := 0; ; {
		pos := strings.Index(clause[start:], needle)
		if pos < 0 {
			return false
		}
		end := start + pos + len(needle)
		if end >= len(clause) {
			return true
		}
		c := clause[end]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return true
		}
		start = end
	}
}

func stripListsFromTraffic(traffic string, listIDs []string) (string, bool) {
	clauses := strings.Split(traffic, " or ")
	kept := make([]string, 0, len(clauses))
	for _, cl := range clauses {
		if !slices.ContainsFunc(listIDs, func(id string) bool { return clauseReferencesID(cl, id) }) {
			kept = append(kept, cl)
		}
	}
	return strings.Join(kept, " or "), len(kept) > 0
}

func buildRuleUpdatePayload(rule gatewayRule, enabled bool, traffic string) map[string]any {
	filters := rule.Filters
	if len(filters) == 0 {
		filters = []string{"dns"}
	}
	action := rule.Action
	if action == "" {
		action = "block"
	}
	payload := map[string]any{
		"name": rule.Name, "action": action, "enabled": enabled, "filters": filters, "traffic": traffic,
	}
	if rule.Identity != "" {
		payload["identity"] = rule.Identity
	}
	if rule.RuleSettings != nil {
		payload["rule_settings"] = maps.Clone(rule.RuleSettings)
	}
	copyRuleMeta(payload, rule)
	return payload
}

func ensureSpamAllowPrecedence(
	ctx context.Context,
	cf *cloudflareAPI,
	spamTLDBlockNames, otherManagedBlockNames map[string]struct{},
	existingRules []gatewayRule,
) []string {
	if len(spamTLDBlockNames) == 0 {
		return nil
	}
	allowIdx := slices.IndexFunc(existingRules, func(r gatewayRule) bool { return r.Name == spamAllowRuleName })
	if allowIdx < 0 {
		return nil
	}
	allowPrec, ok := parseRulePrecedence(existingRules[allowIdx].Precedence)
	if !ok {
		return nil
	}

	occupied := make(map[int64]struct{}, len(existingRules))
	var spamBlockIndices []int
	minSpamPrec := int64(math.MaxInt64)
	var maxOtherBlockPrec, maxAllPrec int64

	for i, r := range existingRules {
		p, hasPrec := parseRulePrecedence(r.Precedence)
		if !hasPrec {
			continue
		}
		occupied[p] = struct{}{}
		maxAllPrec = max(maxAllPrec, p)
		if _, isSpam := spamTLDBlockNames[r.Name]; isSpam {
			spamBlockIndices = append(spamBlockIndices, i)
			minSpamPrec = min(minSpamPrec, p)
		} else if _, isOther := otherManagedBlockNames[r.Name]; isOther {
			maxOtherBlockPrec = max(maxOtherBlockPrec, p)
		}
	}
	if len(spamBlockIndices) == 0 {
		return nil
	}
	if allowPrec < minSpamPrec && (maxOtherBlockPrec == 0 || allowPrec > maxOtherBlockPrec) {
		logInfo("Rule precedence verified: '%s' (%d) sits between managed block rules (max %d) and spam-TLD block rule(s) (min %d).",
			spamAllowRuleName, allowPrec, maxOtherBlockPrec, minSpamPrec)
		return nil
	}

	var prevPrec int64
	for i, r := range existingRules {
		p, hasPrec := parseRulePrecedence(r.Precedence)
		if !hasPrec || i == allowIdx {
			continue
		}
		if p < minSpamPrec && p > prevPrec {
			prevPrec = p
		}
	}

	findFreeSlot := func(start int64) int64 {
		cand := max(start, 1)
		for {
			if _, used := occupied[cand]; !used {
				return cand
			}
			cand++
		}
	}

	findFreeBetween := func(lo, hi int64) (int64, bool) {
		if hi-lo <= 1 {
			return 0, false
		}
		if prevPrec >= lo && prevPrec+1 < hi {
			mid := prevPrec + (hi-prevPrec)/2
			if _, used := occupied[mid]; !used {
				return mid, true
			}
		}
		for cand := hi - 1; cand > lo; cand-- {
			if _, used := occupied[cand]; !used {
				return cand, true
			}
		}
		return 0, false
	}

	setPrec := func(idx int, newPrec int64) error {
		r := &existingRules[idx]
		payload := buildRuleUpdatePayload(*r, r.Enabled, r.Traffic)
		payload["precedence"] = newPrec
		updated, err := cf.updateRule(ctx, r.ID, payload)
		if err != nil {
			return err
		}
		if updated != nil {
			existingRules[idx] = *updated
		} else if raw, err := json.Marshal(newPrec); err == nil {
			existingRules[idx].Precedence = raw
		}
		occupied[newPrec] = struct{}{}
		return nil
	}

	if maxOtherBlockPrec < minSpamPrec {
		if target, found := findFreeBetween(maxOtherBlockPrec, minSpamPrec); found {
			if err := setPrec(allowIdx, target); err != nil {
				logErr("Failed adjusting precedence of '%s': %v", spamAllowRuleName, err)
				return []string{fmt.Sprintf("Failed to reorder '%s': %v", spamAllowRuleName, err)}
			}
			msg := fmt.Sprintf("Adjusted rule precedence: moved '%s' from %d to %d (below block rules <=%d, above spam-TLD at %d)",
				spamAllowRuleName, allowPrec, target, maxOtherBlockPrec, minSpamPrec)
			logInfo("%s", msg)
			return []string{msg}
		}
	}

	allowTarget := findFreeSlot(maxAllPrec + 50)
	if err := setPrec(allowIdx, allowTarget); err != nil {
		logErr("Failed relocating '%s': %v", spamAllowRuleName, err)
		return []string{fmt.Sprintf("Failed to relocate '%s': %v", spamAllowRuleName, err)}
	}
	nextMin := allowTarget + 50
	firstSpamTarget := int64(0)
	for offset, idx := range spamBlockIndices {
		target := findFreeSlot(max(allowTarget+50+int64(offset*10), nextMin))
		if offset == 0 {
			firstSpamTarget = target
		}
		nextMin = target + 1
		if err := setPrec(idx, target); err != nil {
			logErr("Failed relocating '%s': %v", existingRules[idx].Name, err)
			return []string{fmt.Sprintf("Failed to relocate '%s': %v", existingRules[idx].Name, err)}
		}
	}
	msg := fmt.Sprintf("Adjusted rule precedence: placed '%s' (%d) below managed block rules and above spam-TLD rule(s) (%d+)",
		spamAllowRuleName, allowTarget, firstSpamTarget)
	logInfo("%s", msg)
	return []string{msg}
}

func detachListsFromRules(ctx context.Context, cf *cloudflareAPI, listIDs []string, existingRules *[]gatewayRule) ([]gatewayRule, error) {
	if len(listIDs) == 0 {
		return nil, nil
	}
	var snapshots []gatewayRule
	detachedAny := false
	missingIDs := make(map[string]struct{})

	rules := *existingRules
	for i := range rules {
		rule := &rules[i]
		if !slices.ContainsFunc(listIDs, func(id string) bool { return clauseReferencesID(rule.Traffic, id) }) {
			continue
		}
		remaining, hasRemaining := stripListsFromTraffic(rule.Traffic, listIDs)
		newTraffic, newEnabled := dummyTrafficExpression, false
		if hasRemaining {
			newTraffic, newEnabled = remaining, rule.Enabled
		}

		_, err := cf.updateRule(ctx, rule.ID, buildRuleUpdatePayload(*rule, newEnabled, newTraffic))
		if err != nil && hasRemaining && strings.Contains(err.Error(), "HTTP 400") {
			logWarn("In-place detach rejected for '%s'; falling back to full detach.", rule.Name)
			newTraffic, newEnabled = dummyTrafficExpression, false
			_, err = cf.updateRule(ctx, rule.ID, buildRuleUpdatePayload(*rule, false, dummyTrafficExpression))
		}
		if err != nil {
			if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "1102") {
				missingIDs[rule.ID] = struct{}{}
				continue
			}
			return snapshots, fmt.Errorf("detach lists from rule %s: %w", rule.Name, err)
		}
		snapshots = append(snapshots, rule.clone())
		rule.Traffic, rule.Enabled = newTraffic, newEnabled
		detachedAny = true
	}

	if len(missingIDs) > 0 {
		*existingRules = slices.DeleteFunc(rules, func(r gatewayRule) bool {
			_, missing := missingIDs[r.ID]
			return missing
		})
	}
	if detachedAny {
		if err := sleepWithContext(ctx, 2*time.Second); err != nil {
			return snapshots, err
		}
	}
	return snapshots, nil
}

func restoreDetachedRules(cf *cloudflareAPI, snapshots []gatewayRule, deletedListIDs []string) {
	if len(snapshots) == 0 {
		return
	}
	rCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	logWarn("Restoring %d detached rule(s) after failure...", len(snapshots))
	for _, rule := range snapshots {
		traffic := rule.Traffic
		if len(deletedListIDs) > 0 {
			var ok bool
			if traffic, ok = stripListsFromTraffic(rule.Traffic, deletedListIDs); !ok {
				continue
			}
		}
		if _, err := cf.updateRule(rCtx, rule.ID, buildRuleUpdatePayload(rule, rule.Enabled, traffic)); err != nil {
			logErr("Failed restoring rule '%s': %v", rule.Name, err)
		}
	}
}

func deleteListWithRetry(ctx context.Context, cf *cloudflareAPI, item gatewayList, existingRules *[]gatewayRule) error {
	for attempt := 0; attempt < 3; attempt++ {
		err := cf.deleteList(ctx, item.ID)
		if err == nil || strings.Contains(err.Error(), "HTTP 404") {
			logInfo("Removed list: %s (%s)", item.Name, item.ID)
			return nil
		}
		if strings.Contains(err.Error(), "HTTP 400") && strings.Contains(err.Error(), "in use at gateway policies") && attempt < 2 {
			_, _ = detachListsFromRules(ctx, cf, []string{item.ID}, existingRules)
			if sErr := sleepWithContext(ctx, time.Duration((1<<attempt)+1)*time.Second+jitterMs(500)); sErr != nil {
				return sErr
			}
			continue
		}
		return err
	}
	return fmt.Errorf("failed deleting list %s (%s)", item.Name, item.ID)
}

func scrubOrphanRules(ctx context.Context, cf *cloudflareAPI, cfg *appConfig, keepNames map[string]struct{}, existingRules *[]gatewayRule) int {
	deleted := make(map[string]struct{})
	for _, r := range *existingRules {
		if ctx.Err() != nil {
			break
		}
		if cfg.isProtectedRule(r.Name) || !matchesScrubTarget(r.Name, cfg.ScrubTargets) {
			continue
		}
		if _, keep := keepNames[r.Name]; keep {
			continue
		}
		if err := cf.deleteRule(ctx, r.ID); err != nil {
			logErr("Rule cleanup error (%s): %v", r.Name, err)
		} else {
			logInfo("Removed orphaned rule: %s", r.Name)
			deleted[r.ID] = struct{}{}
		}
	}
	if len(deleted) > 0 {
		*existingRules = slices.DeleteFunc(*existingRules, func(r gatewayRule) bool {
			_, del := deleted[r.ID]
			return del
		})
	}
	return len(deleted)
}

func deleteListsBatched(ctx context.Context, cf *cloudflareAPI, lists []gatewayList, existingRules *[]gatewayRule) ([]gatewayRule, []string, error) {
	if len(lists) == 0 {
		return nil, nil, nil
	}
	ids := make([]string, len(lists))
	for i, l := range lists {
		ids[i] = l.ID
	}
	snapshots, err := detachListsFromRules(ctx, cf, ids, existingRules)
	if err != nil {
		restoreDetachedRules(cf, snapshots, nil)
		return nil, nil, err
	}
	deleted := make([]string, 0, len(lists))
	for _, l := range lists {
		if err := deleteListWithRetry(ctx, cf, l, existingRules); err != nil {
			restoreDetachedRules(cf, snapshots, deleted)
			return nil, nil, err
		}
		deleted = append(deleted, l.ID)
	}
	return snapshots, deleted, nil
}

// ---------- Cross-Policy Sync Pool & Metrics ----------

type policySyncStats struct {
	Name, Prefix, Type, Status, RuleAction               string
	Priority, Entries, Deduped, Trimmed, TLDStripped     int
	ListsTotal, ListsCreated, ListsUpdated, ListsSkipped int
	Trimmable                                            bool
}

type syncTotals struct {
	Created, Updated, Skipped, TLDStripped int
}

func sumPolicyStats(stats []policySyncStats) (t syncTotals) {
	for _, ps := range stats {
		t.Created += ps.ListsCreated
		t.Updated += ps.ListsUpdated
		t.Skipped += ps.ListsSkipped
		t.TLDStripped += ps.TLDStripped
	}
	return t
}

func syncAllPolicies(
	ctx context.Context,
	cf *cloudflareAPI,
	cfg *appConfig,
	existingLists []gatewayList,
	existingRules *[]gatewayRule,
	sets []compiledPolicy,
	tldExpr string,
	preservedListIDs, preservedRuleNames map[string]struct{},
	standaloneRules []string,
) (allActiveIDs, allSurplusIDs, allActiveRules []string, stats []policySyncStats, totalPurged int, err error) {
	const (
		chunkNone = iota
		chunkSkipped
		chunkUpdated
		chunkCreated
	)

	allActiveRules = slices.Clone(standaloneRules)
	for id := range preservedListIDs {
		allActiveIDs = append(allActiveIDs, id)
	}
	for name := range preservedRuleNames {
		allActiveRules = append(allActiveRules, name)
	}

	type dirtyChunk struct {
		pIdx, cIdx                       int
		targetID, name, rawHash, listTyp string
		chunk                            []string
	}

	stats = make([]policySyncStats, len(sets))
	chunkIDs := make([][]string, len(sets))
	chunkOps := make([][]int, len(sets))
	chunkPurged := make([][]int, len(sets))
	var dirty []dirtyChunk

	// Phase 1: Assign existing lists by exact chunk index (reusing surplus only for vacant slots)
	for pIdx, cp := range sets {
		p := cp.Policy
		stats[pIdx] = policySyncStats{
			Name: p.Name, Prefix: p.Prefix, Type: p.resolvedType(),
			Priority: cp.Priority, Trimmable: cp.Trimmable, Status: "synced",
			Entries: len(cp.Entries), Deduped: cp.DedupedCount, Trimmed: cp.TrimmedCount,
			TLDStripped: cp.TLDStripped, RuleAction: "unchanged",
		}
		if p.Prefix == "" || p.Name == "" {
			stats[pIdx].Status = "inactive"
			continue
		}

		assigned, surplus := planPolicyListAssignments(existingLists, p.Prefix, len(cp.Chunks))
		chunkIDs[pIdx] = make([]string, len(cp.Chunks))
		chunkOps[pIdx] = make([]int, len(cp.Chunks))
		chunkPurged[pIdx] = make([]int, len(cp.Chunks))
		pType := p.resolvedType()

		for cIdx, chunk := range cp.Chunks {
			name := fmt.Sprintf("%s %03d", p.Prefix, cIdx+1)
			rawHash := hashChunk(chunk)
			target := assigned[cIdx]
			if target.ID != "" && chunkMatchesRemote(target, name, rawHash, len(chunk)) {
				chunkIDs[pIdx][cIdx], chunkOps[pIdx][cIdx] = target.ID, chunkSkipped
				continue
			}
			dirty = append(dirty, dirtyChunk{
				pIdx: pIdx, cIdx: cIdx, targetID: target.ID, name: name, rawHash: rawHash, listTyp: pType, chunk: chunk,
			})
		}
		for _, m := range surplus {
			allSurplusIDs = append(allSurplusIDs, m.ID)
		}
	}

	// Phase 2: Drain all dirty list writes across policies in one shared pool
	if len(dirty) > 0 {
		sem := make(chan struct{}, min(cfg.MaxWorkers, 3))
		pCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var firstErr error
		var errMu sync.Mutex
		var wg sync.WaitGroup

		for _, dc := range dirty {
			wg.Add(1)
			go func(dc dirtyChunk) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-pCtx.Done():
					return
				}

				cur, origLen := dc.chunk, len(dc.chunk)
				for attempt := 0; attempt < maxLabelPurgeAttempts; attempt++ {
					if len(cur) == 0 {
						chunkPurged[dc.pIdx][dc.cIdx] = origLen
						return
					}
					desc := dc.rawHash
					if len(cur) != origLen {
						desc = fmt.Sprintf("%s:%d", dc.rawHash, len(cur))
					}

					var id string
					var wErr error
					var op int
					if dc.targetID != "" {
						id = dc.targetID
						wErr = cf.updateList(pCtx, id, dc.name, cur, desc)
						op = chunkUpdated
						if wErr == nil {
							logInfo("Updated %s (%d %s items)", dc.name, len(cur), strings.ToLower(dc.listTyp))
						}
					} else {
						id, wErr = cf.createList(pCtx, dc.name, cur, dc.listTyp, desc)
						op = chunkCreated
						if wErr == nil {
							logInfo("Created %s (%d %s items)", dc.name, len(cur), strings.ToLower(dc.listTyp))
						}
					}
					if wErr == nil {
						chunkIDs[dc.pIdx][dc.cIdx], chunkOps[dc.pIdx][dc.cIdx] = id, op
						chunkPurged[dc.pIdx][dc.cIdx] = origLen - len(cur)
						return
					}
					if attempt+1 < maxLabelPurgeAttempts {
						if bad, exactOnly, ok := extractRejectedToken(wErr.Error()); ok {
							before := len(cur)
							if exactOnly {
								cur = slices.DeleteFunc(cur, func(d string) bool { return strings.EqualFold(d, bad) })
							} else {
								cur = slices.DeleteFunc(cur, func(d string) bool { return domainHasLabel(d, bad) })
							}
							if len(cur) < before {
								logWarn("Purged rejected entry '%s' from %s (%d removed, exact=%t) and retrying...", bad, dc.name, before-len(cur), exactOnly)
								continue
							}
						}
					}
					logErr("Error syncing %s (chunk size: %d): %v", dc.name, len(cur), wErr)
					errMu.Lock()
					if firstErr == nil {
						firstErr = wErr
						cancel()
					}
					errMu.Unlock()
					return
				}
			}(dc)
		}
		wg.Wait()
		if firstErr != nil {
			return nil, nil, nil, nil, 0, firstErr
		}
		if ctx.Err() != nil {
			return nil, nil, nil, nil, 0, ctx.Err()
		}
	}

	// Phase 3: Reconcile firewall rules for every policy
	for pIdx, cp := range sets {
		if ctx.Err() != nil {
			return nil, nil, nil, nil, 0, ctx.Err()
		}
		if stats[pIdx].Status == "inactive" {
			continue
		}
		p := cp.Policy
		pType := p.resolvedType()

		pActiveIDs := make([]string, 0, len(chunkIDs[pIdx]))
		pPurged := 0
		for i, id := range chunkIDs[pIdx] {
			if id != "" {
				pActiveIDs = append(pActiveIDs, id)
			}
			pPurged += chunkPurged[pIdx][i]
			switch chunkOps[pIdx][i] {
			case chunkSkipped:
				stats[pIdx].ListsSkipped++
			case chunkUpdated:
				stats[pIdx].ListsUpdated++
			case chunkCreated:
				stats[pIdx].ListsCreated++
			}
		}
		if pPurged > 0 {
			stats[pIdx].Entries = max(stats[pIdx].Entries-pPurged, 0)
			totalPurged += pPurged
		}
		stats[pIdx].ListsTotal = len(pActiveIDs)
		allActiveIDs = append(allActiveIDs, pActiveIDs...)

		var listItems []string
		fieldExpr := "any(dns.domains[*] in $%s)"
		if pType == "IP" {
			fieldExpr = "any(dns.resolved_ips[*] in $%s)"
		}
		for _, lid := range pActiveIDs {
			listItems = append(listItems, fmt.Sprintf(fieldExpr, lid))
		}
		if pType != "IP" && tldExpr != "" && p.UseSpamTLD {
			listItems = append(listItems, fmt.Sprintf("(%s)", tldExpr))
		}
		if catExpr := compileCategoryExpression(p); catExpr != "" {
			listItems = append(listItems, catExpr)
		}

		rules := *existingRules
		ruleIdx := slices.IndexFunc(rules, func(r gatewayRule) bool { return r.Name == p.Name })

		if len(listItems) == 0 {
			stats[pIdx].Status = "inactive"
			if ruleIdx >= 0 {
				if dErr := cf.deleteRule(ctx, rules[ruleIdx].ID); dErr != nil {
					logErr("Failed deleting inactive rule %s: %v", p.Name, dErr)
				} else {
					logInfo("Removed inactive firewall rule: %s", p.Name)
					*existingRules = slices.Delete(rules, ruleIdx, ruleIdx+1)
					stats[pIdx].RuleAction = "deleted"
				}
			}
			continue
		}

		cond := p.effectiveIdentity(cfg)
		trafficExpr, identityExpr := strings.Join(listItems, " or "), ""
		if cond != "" {
			if !strings.Contains(cond, "dns.") {
				identityExpr = cond
			} else {
				wrapped := make([]string, len(listItems))
				for i, item := range listItems {
					wrapped[i] = fmt.Sprintf("(%s and %s)", cond, item)
				}
				trafficExpr = strings.Join(wrapped, " or ")
			}
		}

		var existing *gatewayRule
		if ruleIdx >= 0 {
			existing = &rules[ruleIdx]
		}
		ruleEnabled := p.willBeEnabled(cfg, existing)
		ipCat, action := p.IPCategories, p.resolvedAction()
		blockPage := action != "allow" && ptrOr(p.BlockPageEnabled, cfg.BlockPageEnabled)
		blockReason := ""
		if blockPage {
			blockReason = strings.TrimSpace(p.BlockReason)
			if blockReason == "" {
				blockReason = "Category Matched: " + p.Name
			}
		}

		var settings map[string]any
		if existing != nil && existing.RuleSettings != nil {
			settings = maps.Clone(existing.RuleSettings)
		} else {
			settings = make(map[string]any, 3)
		}
		settings["block_page_enabled"] = blockPage
		settings["ip_categories"] = ipCat
		settings["block_reason"] = blockReason

		payload := map[string]any{
			"name": p.Name, "action": action, "enabled": ruleEnabled,
			"filters": []string{"dns"}, "traffic": trafficExpr, "rule_settings": settings,
		}
		if identityExpr != "" {
			payload["identity"] = identityExpr
		}

		if existing != nil {
			copyRuleMeta(payload, *existing)
			oldBP, _ := existing.RuleSettings["block_page_enabled"].(bool)
			oldIPCat, _ := existing.RuleSettings["ip_categories"].(bool)
			oldReason, _ := existing.RuleSettings["block_reason"].(string)
			if existing.Traffic != trafficExpr || existing.Identity != identityExpr || existing.Enabled != ruleEnabled ||
				existing.Action != action || oldBP != blockPage || oldIPCat != ipCat || oldReason != blockReason {
				updated, uErr := cf.updateRule(ctx, existing.ID, payload)
				if uErr != nil {
					return nil, nil, nil, nil, 0, uErr
				}
				if updated != nil {
					rules[ruleIdx] = *updated
				}
				stats[pIdx].RuleAction = "updated"
				logInfo("Updated firewall rule: %s (enabled=%t, block_page=%t, ip_categories=%t)",
					p.Name, ruleEnabled, blockPage, ipCat)
			}
		} else {
			created, cErr := cf.createRule(ctx, payload)
			if cErr != nil {
				return nil, nil, nil, nil, 0, cErr
			}
			if created != nil {
				*existingRules = append(rules, *created)
			}
			stats[pIdx].RuleAction = "created"
			logInfo("Created firewall rule: %s (enabled=%t, block_page=%t, ip_categories=%t)",
				p.Name, ruleEnabled, blockPage, ipCat)
		}
		allActiveRules = append(allActiveRules, p.Name)
	}

	return allActiveIDs, allSurplusIDs, allActiveRules, stats, totalPurged, nil
}

func syncStandalonePolicies(ctx context.Context, cf *cloudflareAPI, cfg *appConfig, existingRules []gatewayRule) []string {
	keys := make([]string, 0, len(cfg.Raw.GatewayPolicies))
	for k := range cfg.Raw.GatewayPolicies {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var synced []string
	for _, name := range keys {
		if ctx.Err() != nil {
			break
		}
		desired, ok := cfg.Raw.GatewayPolicies[name].(bool)
		if !ok {
			continue
		}
		idx := slices.IndexFunc(existingRules, func(r gatewayRule) bool { return r.Name == name })
		if idx < 0 {
			logWarn("Standalone gateway policy '%s' not found in Cloudflare account", name)
			continue
		}
		synced = append(synced, name)
		matched := &existingRules[idx]
		if !cfg.AutoEnableRules && !matched.Enabled && desired {
			continue
		}
		if matched.Enabled != desired {
			if _, err := cf.updateRule(ctx, matched.ID, buildRuleUpdatePayload(*matched, desired, matched.Traffic)); err != nil {
				logErr("Failed updating standalone policy %s: %v", name, err)
			} else {
				matched.Enabled = desired
				logInfo("Updated standalone policy: %s -> enabled=%t", name, desired)
			}
		}
	}
	return synced
}

func reclaimStaleResources(
	ctx context.Context,
	cf *cloudflareAPI,
	cfg *appConfig,
	compiled []compiledPolicy,
	tldExpr string,
	preservedListIDs, preservedRuleNames map[string]struct{},
	existingLists *[]gatewayList,
	existingRules *[]gatewayRule,
) ([]gatewayRule, []string, error) {
	expectedRules := make(map[string]struct{}, len(preservedRuleNames)+len(compiled))
	for k := range preservedRuleNames {
		expectedRules[k] = struct{}{}
	}
	keepIDs := make(map[string]struct{}, len(preservedListIDs))
	for k := range preservedListIDs {
		keepIDs[k] = struct{}{}
	}

	for _, cp := range compiled {
		if len(cp.Chunks) > 0 || (tldExpr != "" && cp.Policy.UseSpamTLD) || compileCategoryExpression(cp.Policy) != "" {
			expectedRules[cp.Policy.Name] = struct{}{}
		}
		assigned, _ := planPolicyListAssignments(*existingLists, cp.Policy.Prefix, len(cp.Chunks))
		for _, m := range assigned {
			if m.ID != "" {
				keepIDs[m.ID] = struct{}{}
			}
		}
	}

	if scrubOrphanRules(ctx, cf, cfg, expectedRules, existingRules) > 0 {
		if err := sleepWithContext(ctx, 2*time.Second); err != nil {
			return nil, nil, err
		}
	}

	var stale []gatewayList
	for _, l := range *existingLists {
		if _, keep := keepIDs[l.ID]; !keep && cfg.isManagedList(l.Name) {
			stale = append(stale, l)
		}
	}
	if len(stale) == 0 {
		return nil, nil, nil
	}
	logInfo("Pre-reclaiming %d stale/surplus list(s) before sync...", len(stale))
	snapshots, deletedIDs, err := deleteListsBatched(ctx, cf, stale, existingRules)
	if err != nil {
		return nil, nil, err
	}
	delSet := make(map[string]struct{}, len(deletedIDs))
	for _, id := range deletedIDs {
		delSet[id] = struct{}{}
	}
	*existingLists = slices.DeleteFunc(*existingLists, func(l gatewayList) bool {
		_, del := delSet[l.ID]
		return del
	})
	return snapshots, deletedIDs, nil
}

func cleanupOrphans(
	ctx context.Context,
	cf *cloudflareAPI,
	cfg *appConfig,
	existingLists []gatewayList,
	existingRules *[]gatewayRule,
	activeIDs, surplusIDs, activeRules []string,
) error {
	keepRules := make(map[string]struct{}, len(activeRules))
	for _, r := range activeRules {
		keepRules[r] = struct{}{}
	}
	if scrubOrphanRules(ctx, cf, cfg, keepRules, existingRules) > 0 {
		if err := sleepWithContext(ctx, 2*time.Second); err != nil {
			return err
		}
	}

	activeSet, surplusSet := make(map[string]struct{}, len(activeIDs)), make(map[string]struct{}, len(surplusIDs))
	for _, id := range activeIDs {
		activeSet[id] = struct{}{}
	}
	for _, id := range surplusIDs {
		surplusSet[id] = struct{}{}
	}

	var toDelete []gatewayList
	for _, l := range existingLists {
		_, isSurplus := surplusSet[l.ID]
		_, isActive := activeSet[l.ID]
		if isSurplus || (!isActive && cfg.isManagedList(l.Name)) {
			toDelete = append(toDelete, l)
		}
	}
	_, _, err := deleteListsBatched(ctx, cf, toDelete, existingRules)
	return err
}

func writeStepSummary(
	duration time.Duration,
	relStatus string,
	relCount, feedsOK, totalItems, totalQuota, managedLists, unmanagedLists int,
	totals syncTotals,
	failedFeeds, warnings []string,
	policyStats []policySyncStats,
) {
	summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if summaryPath == "" {
		return
	}
	skipPct := 100.0
	if ops := totals.Created + totals.Updated + totals.Skipped; ops > 0 {
		skipPct = float64(totals.Skipped) * 100.0 / float64(ops)
	}
	usedLists := managedLists + unmanagedLists

	var sb strings.Builder
	fmt.Fprintf(&sb, "## Cloudflare Gateway Sync Summary\n\n| Metric | Value |\n| :--- | :--- |\n")
	fmt.Fprintf(&sb, "| **Duration** | `%.2fs` |\n", duration.Seconds())
	fmt.Fprintf(&sb, "| **Relevance Cache** | `%s` (%d root domains) |\n", relStatus, relCount)
	fmt.Fprintf(&sb, "| **Item Quota** | `%d / %d` (%.1f%%) |\n", totalItems, totalQuota, float64(totalItems)*100.0/float64(max(totalQuota, 1)))
	fmt.Fprintf(&sb, "| **List Quota** | `%d / %d` (%.1f%% — %d managed, %d unmanaged) |\n",
		usedLists, maxCloudflareLists, float64(usedLists)*100.0/float64(maxCloudflareLists), managedLists, unmanagedLists)
	fmt.Fprintf(&sb, "| **List Writes** | `%d` created, `%d` updated, `%d` unchanged (%.1f%% skipped) |\n",
		totals.Created, totals.Updated, totals.Skipped, skipPct)
	fmt.Fprintf(&sb, "| **Spam TLD Stripped** | `%d` domains |\n", totals.TLDStripped)
	fmt.Fprintf(&sb, "| **Upstream Feeds** | `%d` ok, `%d` failed |\n\n", feedsOK, len(failedFeeds))

	sb.WriteString("### Policies\n\n| Policy | Prio | Type | Mode | Status | Entries | Spam TLD | Deduped | Trimmed | Lists (C/U/S) | Rule |\n| :--- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | :---: | :---: |\n")
	for _, ps := range policyStats {
		mode := "protected"
		if ps.Trimmable {
			mode = "trimmable"
		}
		safeName := strings.ReplaceAll(ps.Name, "|", `\|`)
		fmt.Fprintf(&sb, "| %s | %d | %s | `%s` | `%s` | %d | %d | %d | %d | %d (%d/%d/%d) | `%s` |\n",
			safeName, ps.Priority, ps.Type, mode, ps.Status,
			ps.Entries, ps.TLDStripped, ps.Deduped, ps.Trimmed,
			ps.ListsTotal, ps.ListsCreated, ps.ListsUpdated, ps.ListsSkipped, ps.RuleAction)
	}
	if len(failedFeeds) > 0 || len(warnings) > 0 {
		sb.WriteString("\n### Warnings & Notices\n\n")
		for _, f := range failedFeeds {
			fmt.Fprintf(&sb, "- **Upstream feed failed (preserved live state):** `%s`\n", f)
		}
		for _, w := range warnings {
			fmt.Fprintf(&sb, "- %s\n", w)
		}
	}
	sb.WriteString("\n")

	if f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		_, _ = f.WriteString(sb.String())
		f.Close()
	}
}
