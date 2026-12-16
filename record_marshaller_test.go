package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

type flagMockClient struct {
	records  []libdns.Record
	flags    ClientFlag
	lastSet  ChangeList
	setCalls int
}

func (m *flagMockClient) GetDNSList(_ context.Context, _ string) ([]libdns.Record, error) {
	return m.records, nil
}

func (m *flagMockClient) SetDNSList(_ context.Context, _ string, change ChangeList) ([]libdns.Record, error) {
	m.setCalls++
	m.lastSet = change
	m.records = make([]libdns.Record, 0)

	for _, rr := range change.GetList() {
		m.records = append(m.records, *rr)
	}

	return m.records, nil
}

func (m *flagMockClient) Flags() ClientFlag {
	return m.flags
}

func TestMarshallStrictServiceBinding(t *testing.T) {
	var tests = []struct {
		name     string
		input    libdns.RR
		expected string
	}{
		{
			name: "non-service-binding-unchanged",
			input: libdns.RR{
				Name: "www",
				Type: "TXT",
				TTL:  300 * time.Second,
				Data: "v=spf1 -all",
			},
			expected: "v=spf1 -all",
		},
		{
			name: "alias-mode-adds-trailing-dot",
			input: libdns.RR{
				Name: "@",
				Type: "HTTPS",
				TTL:  300 * time.Second,
				Data: "0 https://example.com",
			},
			expected: "0 https://example.com.",
		},
		{
			name: "service-mode-sorts-iana-keys-and-quotes-ech",
			input: libdns.RR{
				Name: "@",
				Type: "HTTPS",
				TTL:  300 * time.Second,
				Data: `1 . ipv6hint=2001:db8::1 ech=AEn+DQBF ipv4hint=192.0.2.1 port=8443 alpn="h3,h2" mandatory=alpn`,
			},
			expected: `1 . mandatory=alpn alpn=h3,h2 port=8443 ipv4hint=192.0.2.1 ech="AEn+DQBF" ipv6hint=2001:db8::1`,
		},
		{
			name: "already-quoted-ech-not-double-quoted",
			input: libdns.RR{
				Name: "@",
				Type: "SVCB",
				TTL:  300 * time.Second,
				Data: `1 target.example.net. alpn=h2 ech="AEn+DQBF"`,
			},
			expected: `1 target.example.net. alpn=h2 ech="AEn+DQBF"`,
		},
		{
			name: "unknown-key-sorted-numerically",
			input: libdns.RR{
				Name: "@",
				Type: "SVCB",
				TTL:  300 * time.Second,
				Data: `1 . key65000=foo ipv6hint=2001:db8::1 key100=bar alpn=h2`,
			},
			expected: `1 . alpn=h2 ipv6hint=2001:db8::1 key100=bar key65000=foo`,
		},
		{
			name: "keys-7-to-12-sorted-in-iana-order",
			input: libdns.RR{
				Name: "@",
				Type: "HTTPS",
				TTL:  300 * time.Second,
				Data: `1 . oots=100 pvd=https://example.com docpath=/coap tls-supported-groups=29,23 ohttp dohpath=/dns-query{?dns}`,
			},
			expected: `1 . dohpath=/dns-query{?dns} ohttp tls-supported-groups=29,23 docpath=/coap pvd=https://example.com oots=100`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got = MarshallStrictServiceBinding(&tc.input)

			if got.Data != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, got.Data)
			}
		})
	}
}

func TestFlagAwareClient_DeleteAndAppend(t *testing.T) {
	var ctx = context.Background()
	var zone = "example.com."

	var client = &flagMockClient{
		flags: StrictServiceBinding,
		records: []libdns.Record{
			libdns.RR{
				Name: "@",
				Type: "HTTPS",
				TTL:  300 * time.Second,
				Data: `1 . alpn="h3,h2" ipv4hint=192.0.2.1 ech="AEn+DQBF"`,
			},
		},
	}

	var target = libdns.ServiceBinding{
		Scheme:   "https",
		Name:     "@",
		TTL:      300 * time.Second,
		Priority: 1,
		Target:   ".",
		Params: libdns.SvcParams{
			"ech":      {"AEn+DQBF"},
			"ipv4hint": {"192.0.2.1"},
			"alpn":     {"h3", "h2"},
		},
	}

	deleted, err := DeleteRecords(ctx, nil, client, zone, []libdns.Record{target})

	if err != nil {
		t.Fatalf("unexpected delete error: %v", err)
	}

	if len(deleted) != 1 {
		t.Fatalf("expected 1 deleted record, got %d", len(deleted))
	}

	appended, err := AppendRecords(ctx, nil, client, zone, []libdns.Record{target})

	if err != nil {
		t.Fatalf("unexpected append error: %v", err)
	}

	if len(appended) != 1 {
		t.Fatalf("expected 1 appended record, got %d", len(appended))
	}

	var expected = `1 . alpn=h3,h2 ipv4hint=192.0.2.1 ech="AEn+DQBF"`

	if got := appended[0].RR().Data; got != expected {
		t.Fatalf("expected canonical data %q, got %q", expected, got)
	}
}

func TestFlagAwareClient_SetRecords(t *testing.T) {
	var ctx = context.Background()
	var zone = "example.com."

	var client = &flagMockClient{
		flags: StrictServiceBinding,
		records: []libdns.Record{
			libdns.RR{
				Name: "@",
				Type: "HTTPS",
				TTL:  300 * time.Second,
				Data: `1 . alpn="h3,h2" ipv4hint=192.0.2.1 ech="AEn+DQBF"`,
			},
		},
	}

	var unchanged = libdns.ServiceBinding{
		Scheme:   "https",
		Name:     "@",
		TTL:      300 * time.Second,
		Priority: 1,
		Target:   ".",
		Params: libdns.SvcParams{
			"ech":      {"AEn+DQBF"},
			"ipv4hint": {"192.0.2.1"},
			"alpn":     {"h3", "h2"},
		},
	}

	// 1. Calling SetRecords with an identical ServiceBinding should be a no-op
	// (no SetDNSList call, no records returned).
	set, err := SetRecords(ctx, nil, client, zone, []libdns.Record{unchanged})

	if err != nil {
		t.Fatalf("unexpected set error: %v", err)
	}

	if len(set) != 0 {
		t.Fatalf("expected 0 changed records on no-op, got %d", len(set))
	}

	if client.setCalls != 0 {
		t.Fatalf("expected 0 SetDNSList calls on no-op, got %d", client.setCalls)
	}

	// 2. Updating a parameter should replace the old record with the new canonical one.
	var updated = libdns.ServiceBinding{
		Scheme:   "https",
		Name:     "@",
		TTL:      300 * time.Second,
		Priority: 1,
		Target:   ".",
		Params: libdns.SvcParams{
			"ech":      {"NEWKEY=="},
			"ipv4hint": {"192.0.2.1"},
			"alpn":     {"h3", "h2"},
		},
	}

	set, err = SetRecords(ctx, nil, client, zone, []libdns.Record{updated})

	if err != nil {
		t.Fatalf("unexpected set update error: %v", err)
	}

	if client.setCalls != 1 {
		t.Fatalf("expected 1 SetDNSList call on update, got %d", client.setCalls)
	}

	if len(set) != 1 {
		t.Fatalf("expected 1 updated record, got %d", len(set))
	}

	var expected = `1 . alpn=h3,h2 ipv4hint=192.0.2.1 ech="NEWKEY=="`

	if got := set[0].RR().Data; got != expected {
		t.Fatalf("expected canonical data %q, got %q", expected, got)
	}
}

func TestMarshallStrictTrailingDot(t *testing.T) {
	var tests = []struct {
		name     string
		input    libdns.RR
		expected string
	}{
		{
			name:     "cname-adds-dot",
			input:    libdns.RR{Type: "CNAME", Data: "https://example.com"},
			expected: "https://example.com.",
		},
		{
			name:     "cname-keeps-existing-dot",
			input:    libdns.RR{Type: "CNAME", Data: "https://example.com."},
			expected: "https://example.com.",
		},
		{
			name:     "mx-adds-dot",
			input:    libdns.RR{Type: "MX", Data: "10 https://example.com"},
			expected: "10 https://example.com.",
		},
		{
			name:     "srv-adds-dot",
			input:    libdns.RR{Type: "SRV", Data: "10 5 443 https://example.com"},
			expected: "10 5 443 https://example.com.",
		},
		{
			name:     "srv-root-dot-unchanged",
			input:    libdns.RR{Type: "SRV", Data: "0 0 0 ."},
			expected: "0 0 0 .",
		},
		{
			name:     "txt-unchanged",
			input:    libdns.RR{Type: "TXT", Data: "hello"},
			expected: "hello",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got = MarshallStrictTrailingDot(&tc.input)

			if got.Data != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, got.Data)
			}
		})
	}
}

func TestMarshallStrictTXT(t *testing.T) {
	var longValue = strings.Repeat("a", 300)
	var expectedLong = `"` + strings.Repeat("a", 255) + `" "` + strings.Repeat("a", 45) + `"`

	var tests = []struct {
		name     string
		input    libdns.RR
		expected string
	}{
		{
			name:     "unquoted-txt-wrapped",
			input:    libdns.RR{Type: "TXT", Data: "v=spf1 -all"},
			expected: `"v=spf1 -all"`,
		},
		{
			name:     "already-quoted-txt-unchanged",
			input:    libdns.RR{Type: "TXT", Data: `"v=spf1 -all"`},
			expected: `"v=spf1 -all"`,
		},
		{
			name:     "multi-chunk-quoted-txt-unchanged",
			input:    libdns.RR{Type: "TXT", Data: `"part1" "part2"`},
			expected: `"part1" "part2"`,
		},
		{
			name:     "escapes-quotes-and-backslashes",
			input:    libdns.RR{Type: "TXT", Data: `hello "world" \ test`},
			expected: `"hello \"world\" \\ test"`,
		},
		{
			name:     "splits-over-255-chars",
			input:    libdns.RR{Type: "TXT", Data: longValue},
			expected: expectedLong,
		},
		{
			name:     "does-not-split-escaped-quote-at-255-boundary",
			input:    libdns.RR{Type: "TXT", Data: strings.Repeat("a", 254) + `"`},
			expected: `"` + strings.Repeat("a", 254) + `" "\""`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got = MarshallStrictTXT(&tc.input)

			if got.Data != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, got.Data)
			}
		})
	}
}

func TestClientFlag_StrictAllAndExclusion(t *testing.T) {
	var all = getRecordMarshallers(&flagMockClient{flags: StrictAll})

	if len(all) != 3 {
		t.Fatalf("expected 3 marshallers for StrictAll, got %d", len(all))
	}

	var excluded = getRecordMarshallers(&flagMockClient{flags: StrictAll &^ StrictTXTQuotes})

	if len(excluded) != 2 {
		t.Fatalf("expected 2 marshallers when excluding StrictTXTQuotes, got %d", len(excluded))
	}

	// Verify TXT quotes are skipped when excluded
	var txt = libdns.RR{Type: "TXT", Data: "v=spf1 -all"}
	if got := marshallRecord(txt, excluded...).Data; got != "v=spf1 -all" {
		t.Fatalf("expected unquoted TXT when excluded, got %q", got)
	}

	// Verify trailing dot is still applied
	var cname = libdns.RR{Type: "CNAME", Data: "https://example.com"}
	if got := marshallRecord(cname, excluded...).Data; got != "https://example.com." {
		t.Fatalf("expected trailing dot on CNAME, got %q", got)
	}

	// Verify service binding formatting is still applied
	var https = libdns.RR{Type: "HTTPS", Data: "1 https://example.com ech=AEn+DQBF alpn=h2"}
	if got := marshallRecord(https, excluded...).Data; got != `1 https://example.com. alpn=h2 ech="AEn+DQBF"` {
		t.Fatalf("expected normalized HTTPS record, got %q", got)
	}
}
