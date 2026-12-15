package provider

import (
	"iter"
	"slices"
	"strings"

	"github.com/libdns/libdns"
)

func RecordIterator(records *[]libdns.Record) iter.Seq2[*libdns.Record, libdns.RR] {
	return func(yield func(*libdns.Record, libdns.RR) bool) {
		for i := range *records {
			if !yield(&(*records)[i], (*records)[i].RR()) {
				return
			}
		}
	}
}

func lookup(item *libdns.RR, records *[]libdns.Record, match func(a, b *libdns.RR) bool) iter.Seq[*libdns.Record] {
	return func(yield func(*libdns.Record) bool) {
		for origin, check := range RecordIterator(records) {
			if match(item, &check) {
				if !yield(origin) {
					return
				}
			}
		}
	}
}

func hasRecord(seq iter.Seq[*libdns.Record]) bool {
	for range seq {
		return true
	}

	return false
}

func lookupByNameAndType(item *libdns.RR, records *[]libdns.Record) []*libdns.Record {
	return slices.Collect(lookup(item, records, func(a, b *libdns.RR) bool {
		return strings.EqualFold(a.Name, b.Name) && a.Type == b.Type
	}))
}

func IsInList(item *libdns.RR, records *[]libdns.Record, ttl bool) bool {
	return hasRecord(lookup(item, records, func(a, b *libdns.RR) bool {
		return strings.EqualFold(a.Name, b.Name) && a.Type == b.Type && a.Data == b.Data && (!ttl || a.TTL == b.TTL)
	}))
}

func isEligibleForRemoval(item *libdns.RR, records *[]libdns.Record) bool {
	return hasRecord(lookup(item, records, func(a, b *libdns.RR) bool {
		return strings.EqualFold(a.Name, b.Name) && (b.Type == "" || a.Type == b.Type) && (b.Data == "" || a.Data == b.Data) && (b.TTL == 0 || a.TTL == b.TTL)
	}))
}
