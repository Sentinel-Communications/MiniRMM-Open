// Package snmptest is a small SNMP v2c agent on loopback for tests.
package snmptest

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// Agent answers GET, GETNEXT and GETBULK from Values.
type Agent struct {
	Port      int
	community string

	mu     sync.Mutex
	values map[string]gosnmp.SnmpPDU
	sets   int
}

// New starts an agent on 127.0.0.1 with the community "test".
func New(t testing.TB) *Agent {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{Port: c.LocalAddr().(*net.UDPAddr).Port, community: "test", values: map[string]gosnmp.SnmpPDU{}}
	done := make(chan struct{})
	go func() { defer close(done); a.serve(c) }()
	t.Cleanup(func() { c.Close(); <-done })
	return a
}

// Set sets values by OID: int (Integer), uint32 (Gauge32), uint64
// (Counter64), string (OctetString), nil (removed). Other types: SetPDU.
func (a *Agent) Set(kv map[string]any) {
	for oid, v := range kv {
		switch v := v.(type) {
		case nil:
			a.mu.Lock()
			delete(a.values, oid)
			a.mu.Unlock()
		case int:
			a.SetPDU(oid, gosnmp.Integer, v)
		case uint32:
			a.SetPDU(oid, gosnmp.Gauge32, v)
		case uint64:
			a.SetPDU(oid, gosnmp.Counter64, v)
		case string:
			a.SetPDU(oid, gosnmp.OctetString, v)
		default:
			panic("snmptest: unsupported type")
		}
	}
}

// SetPDU sets one value of any type.
func (a *Agent) SetPDU(oid string, typ gosnmp.Asn1BER, v any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.values[oid] = gosnmp.SnmpPDU{Name: "." + oid, Type: typ, Value: v}
}

// Sets is how many SET requests came in (the server must never send one).
func (a *Agent) Sets() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sets
}

func (a *Agent) serve(c net.PacketConn) {
	buf := make([]byte, 65535)
	g := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := g.SnmpDecodePacket(buf[:n])
		if err != nil || !a.accepts(req.Community) {
			continue // a real agent doesn't answer a wrong community
		}
		res := *req
		res.PDUType, res.Error, res.ErrorIndex = gosnmp.GetResponse, gosnmp.NoError, 0
		res.Variables = a.answer(req)
		res.NonRepeaters, res.MaxRepetitions = 0, 0
		if b, err := res.MarshalMsg(); err == nil {
			_, _ = c.WriteTo(b, from)
		}
	}
}

func (a *Agent) answer(req *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []gosnmp.SnmpPDU
	switch req.PDUType {
	case gosnmp.SetRequest:
		a.sets++
	case gosnmp.GetRequest:
		for _, v := range req.Variables {
			if x, ok := a.values[strings.TrimPrefix(v.Name, ".")]; ok {
				out = append(out, x)
			} else {
				out = append(out, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchInstance})
			}
		}
	case gosnmp.GetNextRequest, gosnmp.GetBulkRequest:
		oids := make([]string, 0, len(a.values))
		for k := range a.values {
			oids = append(oids, k)
		}
		slices.SortFunc(oids, compare)
		reps := 1
		if req.PDUType == gosnmp.GetBulkRequest {
			reps = int(req.MaxRepetitions)
		}
		for _, v := range req.Variables {
			at := strings.TrimPrefix(v.Name, ".")
			i, found := slices.BinarySearchFunc(oids, at, compare)
			if found {
				i++
			}
			for n := 0; n < reps; n++ {
				if i+n >= len(oids) {
					out = append(out, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.EndOfMibView})
					break
				}
				out = append(out, a.values[oids[i+n]])
			}
		}
	}
	return out
}

func compare(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.ParseUint(x[i], 10, 64)
		n, _ := strconv.ParseUint(y[i], 10, 64)
		if m != n {
			if m < n {
				return -1
			}
			return 1
		}
	}
	return len(x) - len(y)
}

// SetCommunity changes the community (first "test").
func (a *Agent) SetCommunity(c string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.community = c
}

func (a *Agent) accepts(c string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return c == a.community
}
