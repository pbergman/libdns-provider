package provider

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestAppendRecords(t *testing.T) {
	existing := rr("a", "A", "1.1.1.1", time.Minute)
	newRec := rr("b", "A", "2.2.2.2", time.Minute)

	client := &mockClient{
		records:     []libdns.Record{existing},
		returnOnSet: false, // triggers fallback GetRecords call
	}

	added, err := AppendRecords(context.Background(), &sync.RWMutex{}, client, "example.com.", []libdns.Record{newRec})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(added) != 1 || added[0].RR().Name != "b" {
		t.Fatalf("expected only newly appended record 'b', got %+v", added)
	}

	if client.getCalls != 2 {
		t.Fatalf("expected 2 GetDNSList calls when SetDNSList returns nil, got %d", client.getCalls)
	}
}
