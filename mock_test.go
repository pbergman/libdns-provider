package provider

import (
	"context"
	"time"

	"github.com/libdns/libdns"
)

type mockDomain string

func (m mockDomain) Name() string { return string(m) }

type mockParserRecord struct {
	rr       libdns.RR
	parseErr error
}

func (m mockParserRecord) RR() libdns.RR { return m.rr }

func (m mockParserRecord) Parse() (libdns.Record, error) {
	if m.parseErr != nil {
		return nil, m.parseErr
	}
	return m.rr, nil
}

type mockClient struct {
	records     []libdns.Record
	domains     []Domain
	getErr      error
	setErr      error
	domainsErr  error
	returnOnSet bool
	lastChange  ChangeList
	getCalls    int
	setCalls    int
}

func (m *mockClient) GetDNSList(ctx context.Context, domain string) ([]libdns.Record, error) {
	m.getCalls++
	if m.getErr != nil {
		return nil, m.getErr
	}
	out := make([]libdns.Record, len(m.records))
	copy(out, m.records)
	return out, nil
}

func (m *mockClient) SetDNSList(ctx context.Context, domain string, change ChangeList) ([]libdns.Record, error) {
	m.setCalls++
	m.lastChange = change

	if m.setErr != nil {
		return nil, m.setErr
	}

	var updated []libdns.Record
	for _, r := range change.GetList() {
		updated = append(updated, *r)
	}
	m.records = updated

	if m.returnOnSet {
		return updated, nil
	}
	return nil, nil
}

func (m *mockClient) Domains(ctx context.Context) ([]Domain, error) {
	if m.domainsErr != nil {
		return nil, m.domainsErr
	}
	return m.domains, nil
}

func rr(name, rtype, data string, ttl time.Duration) libdns.RR {
	return libdns.RR{
		Name: name,
		Type: rtype,
		Data: data,
		TTL:  ttl,
	}
}
