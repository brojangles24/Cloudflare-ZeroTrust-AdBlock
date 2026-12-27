package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- Cloudflare API Client ----------

type gatewayList struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       *int64 `json:"count"`
}

type gatewayRule struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Action        string          `json:"action"`
	Enabled       bool            `json:"enabled"`
	Traffic       string          `json:"traffic"`
	Identity      string          `json:"identity"`
	Filters       []string        `json:"filters"`
	RuleSettings  map[string]any  `json:"rule_settings"`
	DevicePosture json.RawMessage `json:"device_posture"`
	Schedule      json.RawMessage `json:"schedule"`
	Precedence    json.RawMessage `json:"precedence"`
	Description   json.RawMessage `json:"description"`
}

func (r gatewayRule) isDNSRule() bool {
	return len(r.Filters) == 0 || slices.Contains(r.Filters, "dns")
}

func (r gatewayRule) clone() gatewayRule {
	r.Filters = slices.Clone(r.Filters)
	r.RuleSettings = maps.Clone(r.RuleSettings)
	return r
}

type cfEnvelope struct {
	Success    *bool           `json:"success"`
	Result     json.RawMessage `json:"result"`
	Errors     json.RawMessage `json:"errors"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type listItem struct {
	Value string `json:"value"`
}

func isNonNullRaw(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && !bytes.Equal(t, []byte("null"))
}

func parseRulePrecedence(raw json.RawMessage) (int64, bool) {
	if !isNonNullRaw(raw) {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int64(f), true
	}
	return 0, false
}

func copyRuleMeta(dst map[string]any, r gatewayRule) {
	if isNonNullRaw(r.Precedence) {
		dst["precedence"] = r.Precedence
	}
	if isNonNullRaw(r.Description) {
		dst["description"] = r.Description
	}
	if isNonNullRaw(r.Schedule) {
		dst["schedule"] = r.Schedule
	}
	if isNonNullRaw(r.DevicePosture) {
		dst["device_posture"] = r.DevicePosture
	}
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

func newFeedHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

type cloudflareAPI struct {
	client      *http.Client
	baseURL     string
	token       string
	mu          sync.Mutex
	nextWriteAt time.Time
}

func newCloudflareAPI(cfg *appConfig) *cloudflareAPI {
	return &cloudflareAPI{
		client:      newHTTPClient(cfg.Timeout),
		baseURL:     fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/gateway", cfg.AccountID),
		token:       cfg.APIToken,
		nextWriteAt: time.Now(),
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func parseRetryAfter(hdr string) (time.Duration, bool) {
	v := strings.TrimSpace(hdr)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(min(max(secs, 1), 120)) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < time.Second {
			d = time.Second
		}
		if d > 120*time.Second {
			d = 120 * time.Second
		}
		return d, true
	}
	return 0, false
}

func (cf *cloudflareAPI) paceWrite(ctx context.Context) error {
	cf.mu.Lock()
	target := cf.nextWriteAt
	if now := time.Now(); now.After(target) {
		target = now
	}
	cf.nextWriteAt = target.Add(220*time.Millisecond + jitterMs(60))
	cf.mu.Unlock()
	if wait := time.Until(target); wait > 0 {
		return sleepWithContext(ctx, wait)
	}
	return nil
}

func (cf *cloudflareAPI) backoffAllWriters(wait time.Duration) {
	cf.mu.Lock()
	if resume := time.Now().Add(wait); resume.After(cf.nextWriteAt) {
		cf.nextWriteAt = resume
	}
	cf.mu.Unlock()
}

func (cf *cloudflareAPI) req(ctx context.Context, method, endpoint string, body any) (*cfEnvelope, error) {
	url := cf.baseURL + "/" + endpoint
	const retries = 6
	isPost := method == http.MethodPost

	var bodyBytes []byte
	if body != nil {
		var err error
		if bodyBytes, err = json.Marshal(body); err != nil {
			return nil, fmt.Errorf("marshal body for %s %s: %w", method, endpoint, err)
		}
	}

	retryWait := func(attempt int, msg string) error {
		wait := time.Duration(min(2*(1<<attempt), 60))*time.Second + jitterMs(1000)
		logWarn("%s on %s %s. Retrying in %.2fs...", msg, method, endpoint, wait.Seconds())
		return sleepWithContext(ctx, wait)
	}

	for attempt := 0; attempt < retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if method != http.MethodGet {
			if err := cf.paceWrite(ctx); err != nil {
				return nil, err
			}
		}

		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		httpReq, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("User-Agent", uaStr)
		httpReq.Header.Set("Authorization", "Bearer "+cf.token)
		if bodyBytes != nil {
			httpReq.Header.Set("Content-Type", "application/json")
		}

		resp, err := cf.client.Do(httpReq)
		if err != nil {
			if isPost || ctx.Err() != nil || attempt == retries-1 {
				return nil, err
			}
			if err := retryWait(attempt, fmt.Sprintf("Network error (%v)", err)); err != nil {
				return nil, err
			}
			continue
		}

		respBytes, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			if isPost || ctx.Err() != nil || attempt == retries-1 {
				return nil, readErr
			}
			if err := retryWait(attempt, fmt.Sprintf("Body read error (%v)", readErr)); err != nil {
				return nil, err
			}
			continue
		}

		code := resp.StatusCode
		if code == http.StatusTooManyRequests && attempt < retries-1 {
			wait := time.Duration(min(2*(1<<attempt), 120)) * time.Second
			if parsed, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
				wait = parsed
			}
			wait += jitterMs(1000)
			cf.backoffAllWriters(wait)
			logWarn("Rate limited (429) on %s %s. Backing off all writers for %.2fs.", method, endpoint, wait.Seconds())
			if err := sleepWithContext(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}

		transient := code == http.StatusServiceUnavailable ||
			(!isPost && (code == 408 || (code >= 500 && code <= 504) || (code >= 520 && code <= 530)))
		if transient && attempt < retries-1 {
			if err := retryWait(attempt, fmt.Sprintf("Transient HTTP %d", code)); err != nil {
				return nil, err
			}
			continue
		}

		if code < 200 || code >= 300 {
			logErr("Cloudflare API error [%d] on %s %s: %s", code, method, endpoint, string(respBytes))
			return nil, fmt.Errorf("HTTP %d on %s %s: %s", code, method, endpoint, string(respBytes))
		}

		var env cfEnvelope
		if err := json.Unmarshal(respBytes, &env); err != nil {
			return nil, fmt.Errorf("invalid JSON from %s %s: %w", method, endpoint, err)
		}
		if env.Success != nil && !*env.Success {
			logErr("Cloudflare API error payload on %s %s: %s", method, endpoint, string(env.Errors))
			return nil, fmt.Errorf("Cloudflare API failed on %s: %s", endpoint, string(env.Errors))
		}
		return &env, nil
	}
	return nil, fmt.Errorf("exceeded max retries on %s", endpoint)
}

func paginate[T any](ctx context.Context, cf *cloudflareAPI, endpoint string) ([]T, error) {
	fetchPage := func(reqCtx context.Context, page int) ([]T, int, error) {
		env, err := cf.req(reqCtx, http.MethodGet, fmt.Sprintf("%s?page=%d&per_page=100", endpoint, page), nil)
		if err != nil {
			return nil, 0, err
		}
		var items []T
		if isNonNullRaw(env.Result) {
			if err := json.Unmarshal(env.Result, &items); err != nil {
				return nil, 0, fmt.Errorf("deserialize %s page %d: %w", endpoint, page, err)
			}
		}
		return items, max(env.ResultInfo.TotalPages, 1), nil
	}

	first, totalPages, err := fetchPage(ctx, 1)
	if err != nil || totalPages == 1 {
		return first, err
	}

	pages := make([][]T, totalPages)
	pages[0] = first
	pCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for page := 2; page <= totalPages; page++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-pCtx.Done():
				return
			}
			items, _, pErr := fetchPage(pCtx, p)
			if pErr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = pErr
					cancel()
				}
				errMu.Unlock()
				return
			}
			pages[p-1] = items
		}(page)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	totalLen := 0
	for _, p := range pages {
		totalLen += len(p)
	}
	out := make([]T, 0, totalLen)
	for _, p := range pages {
		out = append(out, p...)
	}
	return out, nil
}

func (cf *cloudflareAPI) getLists(ctx context.Context) ([]gatewayList, error) {
	return paginate[gatewayList](ctx, cf, "lists")
}

func (cf *cloudflareAPI) getRules(ctx context.Context) ([]gatewayRule, error) {
	return paginate[gatewayRule](ctx, cf, "rules")
}

func (cf *cloudflareAPI) deleteList(ctx context.Context, id string) error {
	_, err := cf.req(ctx, http.MethodDelete, "lists/"+id, nil)
	return err
}

func (cf *cloudflareAPI) deleteRule(ctx context.Context, id string) error {
	_, err := cf.req(ctx, http.MethodDelete, "rules/"+id, nil)
	return err
}

func wrapListItems(items []string) []listItem {
	out := make([]listItem, len(items))
	for i, v := range items {
		out[i] = listItem{Value: v}
	}
	return out
}

func (cf *cloudflareAPI) createList(ctx context.Context, name string, items []string, listType, desc string) (string, error) {
	env, err := cf.req(ctx, http.MethodPost, "lists", map[string]any{
		"name": name, "type": listType, "items": wrapListItems(items), "description": desc,
	})
	if err != nil {
		return "", err
	}
	var created struct{ ID string `json:"id"` }
	if err := json.Unmarshal(env.Result, &created); err != nil || created.ID == "" {
		return "", fmt.Errorf("createList missing result.id for '%s'", name)
	}
	return created.ID, nil
}

func (cf *cloudflareAPI) updateList(ctx context.Context, id, name string, items []string, desc string) error {
	_, err := cf.req(ctx, http.MethodPut, "lists/"+id, map[string]any{
		"name": name, "items": wrapListItems(items), "description": desc,
	})
	return err
}

func payloadIsDNSBlock(payload map[string]any) bool {
	action, _ := payload["action"].(string)
	if action != "block" {
		return false
	}
	switch f := payload["filters"].(type) {
	case []string:
		return len(f) == 0 || slices.Contains(f, "dns")
	case []any:
		if len(f) == 0 {
			return true
		}
		for _, v := range f {
			if s, ok := v.(string); ok && s == "dns" {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func (cf *cloudflareAPI) upsertRule(ctx context.Context, method, endpoint string, payload map[string]any) (*gatewayRule, error) {
	if payloadIsDNSBlock(payload) {
		settings, _ := payload["rule_settings"].(map[string]any)
		if settings == nil {
			settings = map[string]any{}
			payload["rule_settings"] = settings
		}
		if _, exists := settings["block_page_enabled"]; !exists {
			settings["block_page_enabled"] = false
		}
	}
	env, err := cf.req(ctx, method, endpoint, payload)
	if err != nil || !isNonNullRaw(env.Result) {
		return nil, err
	}
	var r gatewayRule
	if err := json.Unmarshal(env.Result, &r); err != nil {
		return nil, fmt.Errorf("deserialize rule: %w", err)
	}
	return &r, nil
}

func (cf *cloudflareAPI) createRule(ctx context.Context, payload map[string]any) (*gatewayRule, error) {
	return cf.upsertRule(ctx, http.MethodPost, "rules", payload)
}

func (cf *cloudflareAPI) updateRule(ctx context.Context, id string, payload map[string]any) (*gatewayRule, error) {
	return cf.upsertRule(ctx, http.MethodPut, "rules/"+id, payload)
}
