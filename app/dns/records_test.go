package dns

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// dohStub is a DoH server on loopback. It answers with rCode and the given
// records, or not at all when silent.
type dohStub struct {
	rCode   dnsmessage.RCode
	answers []dnsmessage.Resource
	silent  bool
	cut     bool
	asked   atomic.Int32
	last    atomic.Pointer[dnsmessage.Message]
}

func (d *dohStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var q dnsmessage.Message
	if err := q.Unpack(body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.asked.Add(1)
	d.last.Store(&q)
	if d.silent {
		<-r.Context().Done()
		return
	}
	resp, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RCode: d.rCode, Truncated: d.cut},
		Questions: q.Questions,
		Answers:   d.answers,
	}).Pack()
	if err != nil {
		panic(err)
	}
	w.Write(resp)
}

func (d *dohStub) client(t *testing.T) *Client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: d, Protocols: new(http.Protocols)}
	srv.Protocols.SetUnencryptedHTTP2(true)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	u, err := url.Parse("h2c+local://" + l.Addr().String() + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	return &Client{
		server:    NewDoHNameServer(u, nil, true, false, false, 0, nil),
		timeoutMs: 500 * time.Millisecond,
		ipOption:  &dns.IPOption{IPv4Enable: true, IPv6Enable: true},
	}
}

const srvName = "_sip._tcp.example.com."

func resource(name string, typ dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 77},
		Body:   body,
	}
}

func srvRecord(target string) dnsmessage.Resource {
	return resource(srvName, dnsmessage.TypeSRV, &dnsmessage.SRVResource{Priority: 1, Weight: 2, Port: 5060, Target: dnsmessage.MustNewName(target)})
}

// newRecordDNS gives the first server the domain example.com and keeps other
// names off it when ownDomains is set, as the apps do with the Russian one.
func newRecordDNS(t *testing.T, ownDomains bool, clients ...*Client) *DNS {
	t.Helper()
	s := &DNS{ctx: context.Background(), ipOption: &dns.IPOption{IPv4Enable: true, IPv6Enable: true}, hosts: &StaticHosts{}, clients: clients}
	if ownDomains {
		clients[0].skipFallback = true
		m, err := geodata.DomainReg.BuildDomainMatcher([]*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "example.com"}}}})
		if err != nil {
			t.Fatal(err)
		}
		s.domainMatcher, s.matcherInfos = m, []*DomainMatcherInfo{{clientIdx: 0}}
	}
	return s
}

// "No such name" from the server kept for its own domains is final only if
// the next server says the same or does not answer.
func TestLookupRecordsOrder(t *testing.T) {
	const noName, refused, failure = dnsmessage.RCodeNameError, dnsmessage.RCodeRefused, dnsmessage.RCodeServerFailure
	first, second := []dnsmessage.Resource{srvRecord("first.example.com.")}, []dnsmessage.Resource{srvRecord("second.example.com.")}
	for name, c := range map[string]struct {
		a, b       *dohStub
		ownDomains bool
		target     string // of the answer; "" = none
		rCode      uint16
		empty      bool
		asksSecond bool
	}{
		"first has it":                            {a: &dohStub{answers: first}, b: &dohStub{answers: second}, target: "first.example.com."},
		"first has no such name":                  {a: &dohStub{rCode: noName}, b: &dohStub{answers: second}, rCode: 3},
		"first has no record":                     {a: &dohStub{}, b: &dohStub{answers: second}, empty: true},
		"first refuses":                           {a: &dohStub{rCode: refused}, b: &dohStub{answers: second}, target: "second.example.com.", asksSecond: true},
		"first is silent":                         {a: &dohStub{silent: true}, b: &dohStub{answers: second}, target: "second.example.com.", asksSecond: true},
		"first cuts its answer":                   {a: &dohStub{answers: first, cut: true}, b: &dohStub{answers: second}, target: "second.example.com.", asksSecond: true},
		"first cuts it to nothing":                {a: &dohStub{cut: true}, b: &dohStub{rCode: refused}, rCode: 5, asksSecond: true},
		"both fail":                               {a: &dohStub{rCode: refused}, b: &dohStub{rCode: failure}, rCode: 2, asksSecond: true},
		"own domains: has it":                     {ownDomains: true, a: &dohStub{answers: first}, b: &dohStub{answers: second}, target: "first.example.com."},
		"own domains: no name, other has it":      {ownDomains: true, a: &dohStub{rCode: noName}, b: &dohStub{answers: second}, target: "second.example.com.", asksSecond: true},
		"own domains: no record, other has it":    {ownDomains: true, a: &dohStub{}, b: &dohStub{answers: second}, target: "second.example.com.", asksSecond: true},
		"own domains: no name, other says same":   {ownDomains: true, a: &dohStub{rCode: noName}, b: &dohStub{rCode: noName}, rCode: 3, asksSecond: true},
		"own domains: no name, other is silent":   {ownDomains: true, a: &dohStub{rCode: noName}, b: &dohStub{silent: true}, rCode: 3, asksSecond: true},
		"own domains: no record, other is broken": {ownDomains: true, a: &dohStub{}, b: &dohStub{rCode: failure}, empty: true, asksSecond: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRecordDNS(t, c.ownDomains, c.a.client(t), c.b.client(t))
			records, err := s.LookupRecords(srvName, dnsmessage.TypeSRV)
			if got := c.b.asked.Load() == 1; got != c.asksSecond {
				t.Errorf("asked the second server: %v, want %v", got, c.asksSecond)
			}
			if c.target != "" {
				if err != nil || len(records) != 1 || records[0].Body.(*dnsmessage.SRVResource).Target.String() != c.target {
					t.Fatalf("got %v, %v, want %s", records, err, c.target)
				}
				return
			}
			if err == nil || len(records) != 0 {
				t.Fatalf("got %v, %v, want no records", records, err)
			}
			if got := dns.RCodeFromError(err); got != c.rCode {
				t.Errorf("rcode %d, want %d (%v)", got, c.rCode, err)
			}
			if got := err == dns.ErrEmptyResponse; got != c.empty {
				t.Errorf("empty answer: %v, want %v (%v)", got, c.empty, err)
			}
		})
	}
}

// Signatures come along because our query has the DNSSEC bit set.
func TestLookupRecordsKeepsOnlyWhatWasAsked(t *testing.T) {
	alias := resource(srvName, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("sip.example.net.")})
	signature := resource(srvName, 46, &dnsmessage.UnknownResource{Type: 46, Data: []byte{1, 2, 3}})
	d := &dohStub{answers: []dnsmessage.Resource{alias, signature, srvRecord("a.example.com."), signature}}
	s := newRecordDNS(t, false, d.client(t))
	records, err := s.LookupRecords(srvName, dnsmessage.TypeSRV)
	if err != nil || len(records) != 2 || records[0].Header.Type != dnsmessage.TypeCNAME || records[1].Header.Type != dnsmessage.TypeSRV || records[1].Header.TTL != 77 {
		t.Fatalf("got %v, %v", records, err)
	}
	q := d.last.Load()
	if len(q.Questions) != 1 || q.Questions[0].Name.String() != srvName || q.Questions[0].Type != dnsmessage.TypeSRV || !q.RecursionDesired || len(q.Additionals) != 1 || q.Additionals[0].Header.Class != 65535 {
		t.Errorf("query on the wire: %v", q)
	}

	d.answers = []dnsmessage.Resource{alias, signature}
	if records, err := s.LookupRecords(srvName, dnsmessage.TypeSRV); err != dns.ErrEmptyResponse || records != nil {
		t.Errorf("alias without a target record: %v, %v", records, err)
	}
}

// A name kept for a plain server must not reach the others.
func TestLookupRecordsLeavesPlainServerNamesAlone(t *testing.T) {
	d := &dohStub{answers: []dnsmessage.Resource{srvRecord("a.example.com.")}}
	plain := &scriptedServer{name: "router"}
	s := newRecordDNS(t, true, &Client{server: plain, finalQuery: true}, d.client(t))
	if records, err := s.LookupRecords(srvName, dnsmessage.TypeSRV); err != dns.ErrEmptyResponse || records != nil {
		t.Errorf("got %v, %v", records, err)
	}
	if d.asked.Load() != 0 || plain.asked != 0 {
		t.Errorf("asked: DoH %d, plain %d", d.asked.Load(), plain.asked)
	}
}

func TestLookupRecordsHostsEntryWins(t *testing.T) {
	hosts, err := NewStaticHosts([]*Config_HostMapping{{
		Domain: &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: "example.com"}}},
		Ip:     [][]byte{{192, 0, 2, 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d := &dohStub{answers: []dnsmessage.Resource{srvRecord("a.example.com.")}}
	s := newRecordDNS(t, false, d.client(t))
	s.hosts = hosts
	if records, err := s.LookupRecords("example.com.", dnsmessage.TypeTXT); err != dns.ErrEmptyResponse || records != nil || d.asked.Load() != 0 {
		t.Errorf("got %v, %v, asked %d", records, err, d.asked.Load())
	}
}
