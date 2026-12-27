package main

import (
	"bytes"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

var (
	rejectedColonRe  = regexp.MustCompile(`(?i)invalid (label|domain|value):\s*(?:\\?["'])?([a-zA-Z0-9_\-\.:/]+)(?:\\?["']|[\s,}\]]|$)`)
	rejectedQuotedRe = regexp.MustCompile(`(?i)invalid (label|domain|value)\s+\\?["']([a-zA-Z0-9_\-\.:/]+)\\?["']`)
)

// ---------- Single-Pass Zero-Alloc Domain Validation & Parsing ----------

func stripWWWBytes(b []byte) []byte {
	if len(b) > 4 && bytes.HasPrefix(b, []byte("www.")) && bytes.IndexByte(b[4:], '.') >= 0 {
		return b[4:]
	}
	return b
}

func normalizeDomainBytes(raw []byte, scratch *[]byte) ([]byte, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return nil, false
	}

	// Single-pass zero-alloc fast path for clean lowercase ASCII domains
	if len(b) >= 4 && len(b) <= 253 {
		lblStart, labels, lastAlpha, ok := 0, 0, true, true
		for i, c := range b {
			switch {
			case c >= 'a' && c <= 'z':
			case c >= '0' && c <= '9':
				lastAlpha = false
			case c == '-':
				lastAlpha = false
				if i == lblStart || b[i-1] == '-' {
					ok = false
				}
			case c == '.':
				if n := i - lblStart; n == 0 || n > 63 || b[i-1] == '-' {
					ok = false
				} else {
					labels++
					lblStart = i + 1
					lastAlpha = true
				}
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if ok && labels >= 1 && lastAlpha {
			if n := len(b) - lblStart; n >= 2 && n <= 63 && b[len(b)-1] != '-' {
				return b, true
			}
		}
	}

	// Slow path: URL stripping, wildcards, uppercase ASCII, IDNA, punycode
	if idx := bytes.Index(b, []byte("://")); idx >= 0 {
		b = b[idx+3:]
	}
	if idx := bytes.IndexAny(b, "?/:"); idx >= 0 {
		b = b[:idx]
	}
	b = bytes.Trim(bytes.TrimPrefix(b, []byte("*.")), ".")
	if len(b) == 0 || len(b) > 253 || bytes.IndexByte(b, '.') < 0 || bytes.Contains(b, []byte("..")) {
		return nil, false
	}

	hasUpper, nonASCII := false, false
	for _, c := range b {
		if c >= 0x80 {
			nonASCII = true
			break
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}

	d := b
	if nonASCII {
		ascii, err := idna.Lookup.ToASCII(string(b))
		if err != nil || len(ascii) > 253 {
			return nil, false
		}
		d = []byte(ascii)
	} else if hasUpper {
		var buf []byte
		if scratch != nil && cap(*scratch) >= len(b) {
			buf = (*scratch)[:len(b)]
		} else {
			buf = make([]byte, len(b))
		}
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		if scratch != nil {
			*scratch = buf
		}
		d = buf
	}

	labels := 0
	var last []byte
	for rest := d; ; {
		dot := bytes.IndexByte(rest, '.')
		lbl := rest
		if dot >= 0 {
			lbl = rest[:dot]
		}
		n := len(lbl)
		if n == 0 || n > 63 || lbl[0] == '-' || lbl[n-1] == '-' {
			return nil, false
		}
		for _, c := range lbl {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return nil, false
			}
		}
		if n >= 4 && lbl[2] == '-' && lbl[3] == '-' {
			if !bytes.HasPrefix(lbl, []byte("xn--")) {
				return nil, false
			}
			if _, err := idna.Lookup.ToUnicode(string(lbl)); err != nil {
				return nil, false
			}
		}
		labels++
		last = lbl
		if dot < 0 {
			break
		}
		rest = rest[dot+1:]
	}
	if labels < 2 || len(last) < 2 {
		return nil, false
	}
	if !bytes.HasPrefix(last, []byte("xn--")) {
		for _, c := range last {
			if c < 'a' || c > 'z' {
				return nil, false
			}
		}
	} else if len(last) < 5 {
		return nil, false
	}
	return d, true
}

func isValidTLD(s string) bool {
	if len(s) < 2 || len(s) > 63 {
		return false
	}
	if strings.HasPrefix(s, "xn--") {
		if len(s) < 5 || s[len(s)-1] == '-' {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
		_, err := idna.Lookup.ToUnicode(s)
		return err == nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func hasSuffixDomain(host string, lookup map[string]struct{}) bool {
	if _, ok := lookup[host]; ok {
		return true
	}
	for rest := host; ; {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 {
			return false
		}
		parent := rest[dot+1:]
		if strings.IndexByte(parent, '.') < 0 {
			return false
		}
		if _, ok := lookup[parent]; ok {
			return true
		}
		rest = parent
	}
}

func hasSuffixDomainMaxPrio(host string, lookup map[string]int, maxPrio int) bool {
	if p, ok := lookup[host]; ok && p <= maxPrio {
		return true
	}
	for rest := host; ; {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 {
			return false
		}
		parent := rest[dot+1:]
		if strings.IndexByte(parent, '.') < 0 {
			return false
		}
		if p, ok := lookup[parent]; ok && p <= maxPrio {
			return true
		}
		rest = parent
	}
}

func domainHasLabel(domain, bad string) bool {
	if strings.EqualFold(domain, bad) {
		return true
	}
	for rest := domain; ; {
		dot := strings.IndexByte(rest, '.')
		lbl := rest
		if dot >= 0 {
			lbl = rest[:dot]
		}
		if strings.EqualFold(lbl, bad) {
			return true
		}
		if dot < 0 {
			return false
		}
		rest = rest[dot+1:]
	}
}

func extractRejectedToken(errMsg string) (token string, exactOnly bool, ok bool) {
	m := rejectedColonRe.FindStringSubmatch(errMsg)
	if len(m) < 3 {
		m = rejectedQuotedRe.FindStringSubmatch(errMsg)
	}
	if len(m) < 3 {
		return "", false, false
	}
	kind := strings.ToLower(m[1])
	token = m[2]
	if token == "" {
		return "", false, false
	}
	exactOnly = kind == "domain" || strings.ContainsAny(token, ".:/")
	return token, exactOnly, true
}

func isDNSSafeModifier(opt []byte) bool {
	return len(opt) == 0 ||
		bytes.EqualFold(opt, []byte("important")) ||
		bytes.EqualFold(opt, []byte("all")) ||
		bytes.EqualFold(opt, []byte("document")) ||
		bytes.EqualFold(opt, []byte("doc"))
}

func ingestDomainTokenBytes(rawTok []byte, rel *relevanceSet, enforceRelevance bool, kept map[string]uint32, scratch *[]byte) {
	if idx := bytes.IndexByte(rawTok, '$'); idx >= 0 {
		for mods := rawTok[idx+1:]; len(mods) > 0; {
			opt := mods
			if c := bytes.IndexByte(mods, ','); c >= 0 {
				opt, mods = mods[:c], mods[c+1:]
			} else {
				mods = nil
			}
			if !isDNSSafeModifier(opt) {
				return
			}
		}
		rawTok = rawTok[:idx]
	}

	isAdblock := bytes.HasPrefix(rawTok, []byte("||"))
	token := rawTok
	if isAdblock {
		token = token[2:]
	} else if len(token) > 0 && token[0] == '|' {
		return
	}

	if idx := bytes.IndexByte(token, '^'); idx >= 0 {
		if idx < len(token)-1 {
			return
		}
		token = token[:idx]
	}

	if !isAdblock {
		if idx := bytes.Index(token, []byte("://")); idx >= 0 {
			token = token[idx+3:]
		}
	}
	token = bytes.TrimSuffix(token, []byte("/"))
	token = bytes.TrimPrefix(token, []byte("*."))
	if bytes.IndexAny(token, "/?*") >= 0 {
		return
	}

	clean, ok := normalizeDomainBytes(token, scratch)
	if !ok {
		return
	}
	if _, exists := kept[string(clean)]; exists {
		return
	}
	rank := unrankedRank
	if rel != nil {
		best, found := rel.bestRankBytes(stripWWWBytes(clean))
		if enforceRelevance && !found {
			return
		}
		if found {
			rank = best
		}
	}
	kept[string(clean)] = rank
}

func parseIPTokenBytes(rawTok []byte) (netip.Prefix, bool) {
	tok := bytes.Trim(rawTok, "[]")
	if bytes.IndexAny(tok, ".:") < 0 {
		return netip.Prefix{}, false
	}
	if bytes.IndexByte(tok, '.') >= 0 && bytes.Count(tok, []byte(":")) == 1 {
		tok, _, _ = bytes.Cut(tok, []byte(":"))
	} else if v6, _, found := bytes.Cut(rawTok, []byte("]:")); found {
		tok = bytes.TrimPrefix(v6, []byte("["))
	}

	var p netip.Prefix
	if bytes.IndexByte(tok, '/') >= 0 {
		if p.UnmarshalText(tok) != nil {
			return netip.Prefix{}, false
		}
		p = p.Masked()
	} else {
		var addr netip.Addr
		if addr.UnmarshalText(tok) != nil {
			return netip.Prefix{}, false
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p, true
}
