package provider

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestDeleteRecords(t *testing.T) {
	r1 := rr("www", "A", "1.1.1.1", time.Minute)
	r2 := rr("www", "TXT", "keep-me", time.Minute)

	client := &mockClient{
		records:     []libdns.Record{r1, r2},
		returnOnSet: true,
	}

	// Delete only A records on "www"
	toDelete := []libdns.Record{
		rr("www", "A", "", 0),
	}

	deleted, err := DeleteRecords(context.Background(), &sync.RWMutex{}, client, "example.com.", toDelete)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(deleted) != 1 || deleted[0].RR().Type != "A" {
		t.Fatalf("expected only A record to be deleted, got %+v", deleted)
	}

	if len(client.records) != 1 || client.records[0].RR().Type != "TXT" {
		t.Fatalf("expected TXT record to remain in client, got %+v", client.records)
	}
}
