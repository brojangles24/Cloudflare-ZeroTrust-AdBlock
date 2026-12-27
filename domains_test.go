package main

import (
	"testing"
)

func TestNormalizeDomainBytes(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"example.com", "example.com", true},
		{"  sub.example.co.uk  ", "sub.example.co.uk", true},
		{"EXAMPLE.COM", "example.com", true},
		{"https://www.Example.com/path?x=1", "www.example.com", true},
		{"*.wildcard.example.org.", "wildcard.example.org", true},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"BÜCHER.example", "xn--bcher-kva.example", true},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", true},
		{"ab--cd.example.com", "", false},
		{"-leading.example.com", "", false},
		{"trailing-.example.com", "", false},
		{"singlelabel", "", false},
		{"bad..example.com", "", false},
		{"bad_label.example.com", "", false},
		{"example.123", "", false},
		{"", "", false},
	}
	var scratch []byte
	for _, tc := range tests {
		got, ok := normalizeDomainBytes([]byte(tc.in), &scratch)
		if ok != tc.ok || string(got) != tc.want {
			t.Errorf("normalizeDomainBytes(%q) = (%q, %t), want (%q, %t)", tc.in, string(got), ok, tc.want, tc.ok)
		}
	}
}

func TestStripWWWBytes(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"www.example.com", "example.com"},
		{"www.com", "www.com"},
		{"example.com", "example.com"},
		{"www.a.b.com", "a.b.com"},
	}
	for _, tc := range tests {
		if got := string(stripWWWBytes([]byte(tc.in))); got != tc.want {
			t.Errorf("stripWWWBytes(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHasSuffixDomainAndMaxPrio(t *testing.T) {
	set := map[string]struct{}{
		"example.com": {},
		"ads.foo.org": {},
	}
	if !hasSuffixDomain("example.com", set) || !hasSuffixDomain("a.b.example.com", set) {
		t.Fatal("expected example.com and subdomain to match")
	}
	if hasSuffixDomain("notexample.com", set) || hasSuffixDomain("foo.org", set) {
		t.Fatal("unexpected suffix match")
	}

	prios := map[string]int{
		"example.com": 80,
		"foo.org":     25,
	}
	if hasSuffixDomainMaxPrio("sub.example.com", prios, 25) {
		t.Fatal("priority 80 must not satisfy maxPrio 25")
	}
	if !hasSuffixDomainMaxPrio("sub.example.com", prios, 80) {
		t.Fatal("priority 80 must satisfy maxPrio 80")
	}
	if !hasSuffixDomainMaxPrio("sub.foo.org", prios, 25) {
		t.Fatal("priority 25 must satisfy maxPrio 25")
	}
}

func TestParseIPTokenBytes(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"1.2.3.4", "1.2.3.4/32", true},
		{"1.2.3.4:443", "1.2.3.4/32", true},
		{"10.0.0.5/8", "10.0.0.0/8", true},
		{"[2001:db8::1]:8080", "2001:db8::1/128", true},
		{"::ffff:192.0.2.1", "192.0.2.1/32", true},
		{"not-an-ip", "", false},
	}
	for _, tc := range tests {
		p, ok := parseIPTokenBytes([]byte(tc.in))
		if ok != tc.ok || (ok && p.String() != tc.want) {
			t.Errorf("parseIPTokenBytes(%q) = (%v, %t), want (%q, %t)", tc.in, p, ok, tc.want, tc.ok)
		}
	}
}

func TestIngestDomainTokenBytes(t *testing.T) {
	kept := make(map[string]uint32)
	var scratch []byte
	ingestDomainTokenBytes([]byte("||ads.example.com^$important"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("||skip.example.com^$third-party"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("|http://exact.example.com/path"), nil, false, kept, &scratch)
	ingestDomainTokenBytes([]byte("*.wild.example.org/"), nil, false, kept, &scratch)

	if _, ok := kept["ads.example.com"]; !ok {
		t.Error("expected ads.example.com to be ingested")
	}
	if _, ok := kept["wild.example.org"]; !ok {
		t.Error("expected wild.example.org to be ingested")
	}
	if _, ok := kept["skip.example.com"]; ok {
		t.Error("expected non-DNS modifier token to be skipped")
	}
	if _, ok := kept["exact.example.com"]; ok {
		t.Error("expected single-pipe anchored token to be skipped")
	}
}

func TestExtractRejectedToken(t *testing.T) {
	tests := []struct {
		msg   string
		token string
		exact bool
		ok    bool
	}{
		// Generic phrases without colon or quotes must NOT match
		{"invalid domain format", "", false, false},
		{"invalid value for field items", "", false, false},
		{"invalid label length exceeded", "", false, false},
		// Colon-delimited matches
		{"HTTP 400: invalid domain: bad.example.com", "bad.example.com", true, true},
		{`{"message":"invalid label: _bad"}`, "_bad", false, true},
		{`{"message":"invalid value: foo.bar.test"}`, "foo.bar.test", true, true},
		{`{"message":"invalid value: badlabel"}`, "badlabel", false, true},
		// Quoted matches without colon
		{`invalid domain "bad.example.com" rejected`, "bad.example.com", true, true},
		{`invalid label "_svc" not allowed`, "_svc", false, true},
	}
	for _, tc := range tests {
		tok, exact, ok := extractRejectedToken(tc.msg)
		if ok != tc.ok || tok != tc.token || exact != tc.exact {
			t.Errorf("extractRejectedToken(%q) = (%q, %t, %t), want (%q, %t, %t)",
				tc.msg, tok, exact, ok, tc.token, tc.exact, tc.ok)
		}
	}
}

func TestIsValidTLD(t *testing.T) {
	tests := []struct {
		tld  string
		want bool
	}{
		{"xyz", true},
		{"zip", true},
		{"xn--p1ai", true},
		{"a", false},
		{"com)", false},
		{"a|b", false},
		{"123", false},
		{"xn--", false},
		{"xn--bad-", false},
		{"com.au", false},
	}
	for _, tc := range tests {
		if got := isValidTLD(tc.tld); got != tc.want {
			t.Errorf("isValidTLD(%q) = %t, want %t", tc.tld, got, tc.want)
		}
	}
}
