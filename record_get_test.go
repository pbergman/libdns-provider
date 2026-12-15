package provider

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestGetRecords(t *testing.T) {
	raw := rr("test", "TXT", "val", time.Minute)
	client := &mockClient{
		records: []libdns.Record{
			mockParserRecord{rr: raw},
		},
	}

	recs, err := GetRecords(context.Background(), &sync.RWMutex{}, client, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	if _, ok := recs[0].(libdns.RR); !ok {
		t.Fatalf("expected parsed record to be libdns.RR, got %T", recs[0])
	}

	client.records = []libdns.Record{
		mockParserRecord{parseErr: errors.New("parse failed")},
	}
	if _, err := GetRecords(context.Background(), nil, client, "example.com."); err == nil {
		t.Fatal("expected parse error")
	}
}
