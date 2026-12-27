package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// ---------- Streaming Feed Fetching & Parsing ----------

func looksLikeHTMLBody(sample []byte) bool {
	b := bytes.TrimSpace(bytes.TrimPrefix(sample, []byte{0xEF, 0xBB, 0xBF}))
	if len(b) == 0 || b[0] != '<' {
		return false
	}
	for _, p := range [][]byte{
		[]byte("<!doctype"), []byte("<html"), []byte("<head"), []byte("<body"), []byte("<?xml"),
	} {
		if len(b) >= len(p) && bytes.EqualFold(b[:len(p)], p) {
			return true
		}
	}
	return false
}

func forEachLine(r io.Reader, fn func(line []byte)) error {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64*1024)
	}
	var overflow []byte
	for {
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			overflow = append(overflow, frag...)
			continue
		}
		if len(overflow) > 0 {
			fn(append(overflow, frag...))
			overflow = overflow[:0]
		} else if len(frag) > 0 {
			fn(frag)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func streamWithRetry(ctx context.Context, client *http.Client, url string, checkBodyHTML bool, consume func(r io.Reader, fp string) error) error {
	for attempt := 0; attempt < 5; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("User-Agent", uaStr)
		resp, err := client.Do(req)
		if err == nil {
			ct := resp.Header.Get("Content-Type")
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			} else if strings.Contains(strings.ToLower(ct), "html") {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				err = fmt.Errorf("HTML response rejected (%s)", ct)
			} else {
				br := bufio.NewReaderSize(resp.Body, 64*1024)
				if checkBodyHTML {
					sample, pErr := br.Peek(512)
					if pErr != nil && !errors.Is(pErr, io.EOF) && !errors.Is(pErr, bufio.ErrBufferFull) {
						err = pErr
					} else if looksLikeHTMLBody(sample) {
						err = errors.New("HTML/XML error page in feed body")
					}
				}
				if err == nil {
					err = consume(br, extractHeaderFingerprint(resp.Header))
				}
				resp.Body.Close()
				if err == nil {
					cancel()
					return nil
				}
			}
		}
		cancel()
		if ctx.Err() != nil || attempt == 4 {
			return err
		}
		if attempt >= 2 {
			logWarn("Fetch attempt %d/5 failed for %s: %v. Retrying...", attempt+1, url, err)
		}
		if sErr := sleepWithContext(ctx, time.Duration(1500*(1<<attempt))*time.Millisecond+jitterMs(500)); sErr != nil {
			return sErr
		}
	}
	return errors.New("unreachable")
}

type sourceSpec struct {
	Name            string
	URLs            []string
	EnableRelevance bool
}

func parseSources(table map[string]any, isIP bool) []sourceSpec {
	names := make([]string, 0, len(table))
	for name := range table {
		names = append(names, name)
	}
	slices.Sort(names)

	out := make([]sourceSpec, 0, len(names))
	for _, name := range names {
		spec := sourceSpec{Name: name, EnableRelevance: !isIP}
		switch val := table[name].(type) {
		case string:
			spec.URLs = []string{val}
		case []any:
			for _, u := range val {
				if s, ok := u.(string); ok {
					spec.URLs = append(spec.URLs, s)
				}
			}
		case map[string]any:
			if arr, ok := val["urls"].([]any); ok {
				for _, u := range arr {
					if s, ok := u.(string); ok {
						spec.URLs = append(spec.URLs, s)
					}
				}
			} else if u, ok := val["url"].(string); ok {
				spec.URLs = []string{u}
			}
			if !isIP {
				if rel, ok := val["relevance"].(bool); ok {
					spec.EnableRelevance = rel
				}
			}
		}
		out = append(out, spec)
	}
	return out
}

func fetchFeedSource(ctx context.Context, client *http.Client, spec sourceSpec, rel *relevanceSet) (map[string]uint32, error) {
	kept := make(map[string]uint32, 16_384)
	scratch := make([]byte, 0, 256)

	for _, u := range spec.URLs {
		var attemptKept map[string]uint32
		err := streamWithRetry(ctx, client, u, true, func(r io.Reader, _ string) error {
			local := make(map[string]uint32, 4096)
			parseErr := forEachLine(r, func(rawLine []byte) {
				line := bytes.TrimSpace(rawLine)
				if len(line) == 0 || line[0] == '#' || line[0] == '!' || line[0] == '/' ||
					bytes.HasPrefix(line, []byte("@@")) || bytes.Contains(line, []byte("##")) ||
					bytes.Contains(line, []byte("#@#")) || bytes.Contains(line, []byte("#?#")) ||
					bytes.Contains(line, []byte("#$#")) {
					return
				}
				if idx := bytes.IndexAny(line, "#!;"); idx >= 0 {
					line = bytes.TrimSpace(line[:idx])
				}
				if len(line) == 0 {
					return
				}
				if bytes.IndexAny(line, " \t") < 0 {
					ingestDomainTokenBytes(line, rel, spec.EnableRelevance, local, &scratch)
					return
				}
				fields := bytes.Fields(line)
				var addr netip.Addr
				if addr.UnmarshalText(fields[0]) == nil {
					for _, tok := range fields[1:] {
						ingestDomainTokenBytes(tok, rel, spec.EnableRelevance, local, &scratch)
					}
				} else {
					ingestDomainTokenBytes(fields[len(fields)-1], rel, spec.EnableRelevance, local, &scratch)
				}
			})
			if parseErr == nil {
				attemptKept = local
			}
			return parseErr
		})
		if err != nil {
			return nil, err
		}
		for d, r := range attemptKept {
			if prev, exists := kept[d]; !exists || r < prev {
				kept[d] = r
			}
		}
	}
	logInfo("Fetched %s: %d kept (relevance=%t)", spec.Name, len(kept), spec.EnableRelevance)
	return kept, nil
}

func fetchIPSource(ctx context.Context, client *http.Client, spec sourceSpec) (map[netip.Prefix]struct{}, error) {
	networks := make(map[netip.Prefix]struct{}, 4096)
	isSep := func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '"' || r == '\'' }

	for _, u := range spec.URLs {
		var attemptNets map[netip.Prefix]struct{}
		err := streamWithRetry(ctx, client, u, true, func(r io.Reader, _ string) error {
			local := make(map[netip.Prefix]struct{}, 1024)
			parseErr := forEachLine(r, func(rawLine []byte) {
				line := bytes.TrimSpace(rawLine)
				if len(line) == 0 || line[0] == '#' || line[0] == ';' || line[0] == '/' {
					return
				}
				if idx := bytes.IndexAny(line, "#;"); idx >= 0 {
					line = line[:idx]
				}
				if idx := bytes.Index(line, []byte("//")); idx >= 0 {
					line = line[:idx]
				}
				line = bytes.TrimSpace(line)
				if len(line) == 0 {
					return
				}
				if bytes.IndexAny(line, " \t,\"'") < 0 {
					if p, ok := parseIPTokenBytes(line); ok {
						local[p] = struct{}{}
					}
					return
				}
				for _, tok := range bytes.FieldsFunc(line, isSep) {
					if p, ok := parseIPTokenBytes(tok); ok {
						local[p] = struct{}{}
					}
				}
			})
			if parseErr == nil {
				attemptNets = local
			}
			return parseErr
		})
		if err != nil {
			return nil, err
		}
		for p := range attemptNets {
			networks[p] = struct{}{}
		}
	}
	logInfo("Fetched IP feed %s: %d unique subnets/IPs", spec.Name, len(networks))
	return networks, nil
}

func fetchSpamTLDs(ctx context.Context, client *http.Client, url string) (string, map[string]struct{}, error) {
	var tldSet map[string]struct{}
	err := streamWithRetry(ctx, client, url, true, func(r io.Reader, _ string) error {
		local := make(map[string]struct{})
		parseErr := forEachLine(r, func(rawLine []byte) {
			line := bytes.TrimSpace(rawLine)
			if len(line) == 0 || line[0] == '#' || line[0] == '!' || line[0] == '/' {
				return
			}
			if idx := bytes.IndexAny(line, "#!;"); idx >= 0 {
				line = bytes.TrimSpace(line[:idx])
			}
			if len(line) == 0 {
				return
			}
			fields := bytes.Fields(line)
			if len(fields) == 0 {
				return
			}
			tok := bytes.Trim(bytes.TrimPrefix(fields[len(fields)-1], []byte("*.")), ".")
			if len(tok) == 0 || bytes.IndexAny(tok, ".*") >= 0 {
				return
			}
			s := string(tok)
			nonASCII := false
			for i := 0; i < len(tok); i++ {
				if tok[i] >= 0x80 {
					nonASCII = true
					break
				}
			}
			if nonASCII {
				ascii, aErr := idna.Lookup.ToASCII(s)
				if aErr != nil {
					return
				}
				s = ascii
			} else {
				s = strings.ToLower(s)
			}
			if !isValidTLD(s) {
				logWarn("Ignoring invalid TLD token %q from %s", s, url)
				return
			}
			local[s] = struct{}{}
		})
		if parseErr == nil {
			tldSet = local
		}
		return parseErr
	})
	if err != nil {
		return "", nil, err
	}
	if len(tldSet) == 0 {
		return "", nil, fmt.Errorf("zero TLDs parsed from %s", url)
	}
	sorted := make([]string, 0, len(tldSet))
	for t := range tldSet {
		sorted = append(sorted, t)
	}
	slices.Sort(sorted)
	expr := fmt.Sprintf(`any(dns.domains[*] matches "(?i)\.(%s)$")`, strings.Join(sorted, "|"))
	if len(expr) > 3800 {
		logWarn("Spam TLD regex expression is %d bytes (>3800); approaching Cloudflare expression limit", len(expr))
	}
	return expr, tldSet, nil
}
