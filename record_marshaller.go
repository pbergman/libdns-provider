package provider

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/libdns/libdns"
)

type RecordMarshaller func(rr *libdns.RR) *libdns.RR

func marshallRecord(record libdns.Record, marshallers ...RecordMarshaller) libdns.RR {
	var rr = record.RR()

	for i, c := 0, len(marshallers); i < c; i++ {
		if marshallers[i] != nil {
			rr = *(marshallers[i])(&rr)
		}
	}

	return rr
}

func getRecordMarshallerFromFlag(flag ClientFlag) RecordMarshaller {
	switch flag {
	case StrictServiceBinding:
		return MarshallStrictServiceBinding
	case StrictTrailingDotTargets:
		return MarshallStrictTrailingDot
	case StrictTXTQuotes:
		return MarshallStrictTXT
	default:
		return nil
	}
}

func getMarshallersFromFlags(flags ClientFlag) []RecordMarshaller {
	var marshallers []RecordMarshaller

	for bit := ClientFlag(1); bit <= StrictAll; bit <<= 1 {
		if marshaller := getRecordMarshallerFromFlag(flags & bit); marshaller != nil {
			marshallers = append(marshallers, marshaller)
		}
	}

	return marshallers
}

func getRecordMarshallers(client Client) []RecordMarshaller {

	if x, ok := client.(FlagAwareClient); ok {
		return getMarshallersFromFlags(x.Flags())
	}

	return nil
}

// svcParamOrder lists registered IANA SvcParamKeys in exact numeric ID order (0–12).
// See: https://www.iana.org/assignments/dns-svcb
var svcParamOrder = []string{
	"mandatory",            // 0 (RFC 9460)
	"alpn",                 // 1 (RFC 9460)
	"no-default-alpn",      // 2 (RFC 9460)
	"port",                 // 3 (RFC 9460)
	"ipv4hint",             // 4 (RFC 9460)
	"ech",                  // 5 (RFC 9848)
	"ipv6hint",             // 6 (RFC 9460)
	"dohpath",              // 7 (RFC 9461)
	"ohttp",                // 8 (RFC 9540)
	"tls-supported-groups", // 9
	"docpath",              // 10 (RFC 9953)
	"pvd",                  // 11
	"oots",                 // 12
}

func svcParamRank(k string) int {
	if i := slices.Index(svcParamOrder, k); i != -1 {
		return i
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(k, "key")); err == nil {
		return n
	}
	return 1 << 16
}

func withRecordData(rr *libdns.RR, data string) *libdns.RR {
	object := *rr
	object.Data = data
	return &object
}

// MarshallStrictServiceBinding formats HTTPS and SVCB record values with IANA key order,
// trailing-dot targets, and quoted ech values for strict backends like PowerDNS.
//
// See:
//   - https://www.rfc-editor.org/info/rfc9460/
//   - https://www.iana.org/assignments/dns-svcb
func MarshallStrictServiceBinding(rr *libdns.RR) *libdns.RR {

	if rr.Type != "HTTPS" && rr.Type != "SVCB" {
		return rr
	}

	var fields = strings.SplitN(strings.TrimSpace(rr.Data), " ", 3)

	if len(fields) < 2 {
		return rr
	}

	var target = fields[1]

	if target != "." && !strings.HasSuffix(target, ".") {
		target += "."
	}

	if len(fields) < 3 {
		return withRecordData(rr, fields[0]+" "+target)
	}

	params, err := libdns.ParseSvcParams(fields[2])
	if err != nil {
		return rr
	}

	var keys = slices.SortedFunc(maps.Keys(params), func(a, b string) int {
		return cmp.Or(svcParamRank(a)-svcParamRank(b), strings.Compare(a, b))
	})

	var parts = []string{fields[0], target}

	for _, k := range keys {
		var value = libdns.SvcParams{k: params[k]}.String()

		// The PowerDNS API refuses an unquoted ech value with "Not in expected format",
		// see: https://docs.poweradmin.org/configuration/record-types/#https-records-and-ech
		if k == "ech" && false == strings.HasPrefix(value, `ech="`) {
			value = `ech="` + strings.TrimPrefix(value, "ech=") + `"`
		}

		parts = append(parts, value)
	}

	return withRecordData(rr, strings.Join(parts, " "))
}

func ensureTrailingDot(target string) string {

	if target != "" && target != "." && false == strings.HasSuffix(target, ".") {
		return target + "."
	}

	return target
}

// MarshallStrictTrailingDot ensures hostname targets end with a trailing dot
// for CNAME, MX, NS, PTR, SRV, ALIAS, and DNAME records per RFC 1035 and PowerDNS API rules.
//
// See:
//   - https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1
//   - https://doc.powerdns.com/authoritative/http-api/zone.html#rrset
func MarshallStrictTrailingDot(rr *libdns.RR) *libdns.RR {
	var fields = strings.Fields(strings.TrimSpace(rr.Data))

	switch rr.Type {
	case "CNAME", "NS", "PTR", "ALIAS", "DNAME":
		if len(fields) == 1 {
			return withRecordData(rr, ensureTrailingDot(fields[0]))
		}
	case "MX":
		// Format: "<preference> <target>"
		if len(fields) == 2 {
			fields[1] = ensureTrailingDot(fields[1])
			return withRecordData(rr, strings.Join(fields, " "))
		}
	case "SRV":
		// Format: "<priority> <weight> <port> <target>"
		if len(fields) == 4 {
			fields[3] = ensureTrailingDot(fields[3])
			return withRecordData(rr, strings.Join(fields, " "))
		}
	}

	return rr
}

// MarshallStrictTXT ensures TXT record data is wrapped in double quotes and
// split into 255-character quoted chunks per RFC 1035 / PowerDNS requirements.
//
// See:
//   - https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3
//   - https://www.rfc-editor.org/rfc/rfc7208.html#section-3.3
//   - https://doc.powerdns.com/authoritative/appendices/types.html#txt
func MarshallStrictTXT(rr *libdns.RR) *libdns.RR {
	if rr.Type != "TXT" {
		return rr
	}

	var data = strings.TrimSpace(rr.Data)

	if data == "" {
		return withRecordData(rr, `""`)
	}

	// Already quoted (single or multi-chunk): leave untouched
	if strings.HasPrefix(data, `"`) && strings.HasSuffix(data, `"`) {
		return rr
	}

	var escaped = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(data)
	var chunks = make([]string, 0, (len(escaped)/255)+1)

	for len(escaped) > 255 {
		var cut = 255

		// Avoid splitting a two-character escape sequence (\" or \\) across chunks
		if escaped[cut-1] == '\\' {
			cut--
		}

		chunks = append(chunks, `"`+escaped[:cut]+`"`)
		escaped = escaped[cut:]
	}

	chunks = append(chunks, `"`+escaped+`"`)

	return withRecordData(rr, strings.Join(chunks, " "))
}
