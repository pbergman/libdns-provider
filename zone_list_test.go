package provider

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestListZones(t *testing.T) {
	client := &mockClient{
		domains: []Domain{
			mockDomain("example.com"),
			mockDomain("already.dotted."),
		},
	}

	zones, err := ListZones(context.Background(), &sync.Mutex{}, client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(zones) != 2 || zones[0].Name != "example.com." || zones[1].Name != "already.dotted." {
		t.Fatalf("unexpected zones: %+v", zones)
	}

	client.domainsErr = errors.New("api error")
	if _, err := ListZones(context.Background(), nil, client); err == nil {
		t.Fatal("expected error from client")
	}
}
