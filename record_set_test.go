package provider

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestSetRecords_UpdateAndCreate(t *testing.T) {
	existing := rr("www", "A", "1.1.1.1", 60*time.Second)
	client := &mockClient{
		records:     []libdns.Record{existing},
		returnOnSet: true,
	}

	input := []libdns.Record{
		rr("www", "A", "2.2.2.2", 60*time.Second),
		rr("api", "A", "3.3.3.3", 60*time.Second),
	}

	res, err := SetRecords(context.Background(), &sync.RWMutex{}, client, "example.com.", input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(res) != 2 {
		t.Fatalf("expected 2 updated/created records, got %d", len(res))
	}
}

func TestSetRecords_NoTTLContext(t *testing.T) {
	existing := rr("www", "A", "1.1.1.1", 60*time.Second)
	client := &mockClient{
		records:     []libdns.Record{existing},
		returnOnSet: true,
	}

	ctx := context.WithValue(context.Background(), "nottl", true)
	input := []libdns.Record{
		rr("www", "A", "1.1.1.1", 300*time.Second), // only TTL differs
	}

	res, err := SetRecords(ctx, nil, client, "example.com.", input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(res) != 0 || client.setCalls != 0 {
		t.Fatalf("expected no changes when nottl=true, got %d records and %d set calls", len(res), client.setCalls)
	}
}

// TestSetRecords_MultipleSameNameAndType covers the scenario where multiple records
// share the same Name and Type (e.g., multiple TXT or round-robin A records).
func TestSetRecords_MultipleSameNameAndType(t *testing.T) {
	r1 := rr("_acme-challenge", "TXT", "token-1", 60*time.Second)
	r2 := rr("_acme-challenge", "TXT", "token-2", 60*time.Second)

	client := &mockClient{
		records:     []libdns.Record{r1, r2},
		returnOnSet: true,
	}

	// Updating with both existing records plus a new one should not delete r1 or r2
	input := []libdns.Record{
		r1,
		r2,
		rr("_acme-challenge", "TXT", "token-3", 60*time.Second),
	}

	_, err := SetRecords(context.Background(), nil, client, "example.com.", input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(client.lastChange.Deletes()) != 0 {
		t.Fatalf("expected 0 deletes when all existing TXT records are still present in input, got %d", len(client.lastChange.Deletes()))
	}
}
