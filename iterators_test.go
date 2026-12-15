package provider

import (
	"context"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestIteratorsAndLookups(t *testing.T) {
	records := []libdns.Record{
		rr("www", "A", "1.1.1.1", 60*time.Second),
		rr("mail", "MX", "10 https://example.com.", 300*time.Second),
	}

	target := rr("WWW", "A", "1.1.1.1", 120*time.Second)

	if found := lookupByNameAndType(&target, &records); found == nil {
		t.Fatal("expected case-insensitive match by name and type")
	}

	if !IsInList(&target, &records, false) {
		t.Fatal("expected IsInList to match ignoring TTL")
	}

	if IsInList(&target, &records, true) {
		t.Fatal("expected IsInList to fail when checking TTL")
	}

	partialDelete := []libdns.Record{
		rr("www", "", "", 0),
	}
	checkRec := records[0].RR()
	if !isEligibleForRemoval(&checkRec, &partialDelete) {
		t.Fatal("expected wildcard type/data/ttl to be eligible for removal")
	}
}

func TestSetRecords_ReplaceSubsetOfSameNameAndType(t *testing.T) {
	r1 := rr("_acme-challenge", "TXT", "keep-token", 60*time.Second)
	r2 := rr("_acme-challenge", "TXT", "old-token", 60*time.Second)

	client := &mockClient{
		records:     []libdns.Record{r1, r2},
		returnOnSet: true,
	}

	// Keep r1, replace r2 with r3
	r3 := rr("_acme-challenge", "TXT", "new-token", 60*time.Second)
	input := []libdns.Record{r1, r3}

	res, err := SetRecords(context.Background(), nil, client, "example.com.", input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	deletes := client.lastChange.Deletes()
	if len(deletes) != 1 || deletes[0].Data != "old-token" {
		t.Fatalf("expected only 'old-token' to be deleted, got %+v", deletes)
	}

	creates := client.lastChange.Creates()
	if len(creates) != 1 || creates[0].Data != "new-token" {
		t.Fatalf("expected only 'new-token' to be created, got %+v", creates)
	}

	if len(res) != 1 || res[0].RR().Data != "new-token" {
		t.Fatalf("expected returned records to contain only 'new-token', got %+v", res)
	}
}
