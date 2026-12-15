package provider

import (
	"testing"
	"time"
)

func TestChangeList(t *testing.T) {
	r1 := rr("a", "A", "1.1.1.1", time.Minute)
	r2 := rr("b", "A", "2.2.2.2", time.Minute)
	r3 := rr("c", "TXT", "hello", time.Minute)

	cl := NewChangeList(1, 4)
	cl.addRecord(&r1, NoChange)
	cl.addRecord(&r2, Delete)
	cl.addRecord(&r3, Create)

	if !cl.Has(NoChange) || !cl.Has(Delete) || !cl.Has(Create) {
		t.Fatal("expected all states to be present")
	}

	if !cl.Has(Delete | Create) {
		t.Fatal("expected combined state check to succeed")
	}

	if len(cl.Creates()) != 1 || cl.Creates()[0].Name != "c" {
		t.Fatalf("unexpected Creates: %+v", cl.Creates())
	}

	if len(cl.Deletes()) != 1 || cl.Deletes()[0].Name != "b" {
		t.Fatalf("unexpected Deletes: %+v", cl.Deletes())
	}

	list := cl.GetList()
	if len(list) != 2 {
		t.Fatalf("expected 2 records in GetList (NoChange + Create), got %d", len(list))
	}
}
