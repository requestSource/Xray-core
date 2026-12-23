package dns

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
)

type scriptedServer struct {
	name  string
	err   error
	asked int
}

func (s *scriptedServer) Name() string       { return s.name }
func (*scriptedServer) IsDisableCache() bool { return true }
func (s *scriptedServer) QueryIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	s.asked++
	if s.err != nil {
		return nil, 0, s.err
	}
	return []net.IP{{192, 0, 2, 1}}, 60, nil
}

type noIPs struct{ geodata.IPMatcher }

func (noIPs) FilterIPs(ips []net.IP) ([]net.IP, []net.IP) { return nil, ips }

// Only a definite "no such record" ends the walk through the servers.
func TestSerialQueryStopsAtDefiniteAnswer(t *testing.T) {
	both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	v4, v6 := dns.IPOption{IPv4Enable: true}, dns.IPOption{IPv6Enable: true}
	for name, c := range map[string]struct {
		err        error
		option     dns.IPOption
		ownDomains bool
		filter     geodata.IPMatcher
		only       *dns.IPOption // the server's own queryStrategy
		system     bool
		server     string
		next       string
		goesOn     bool
	}{
		"no record":                         {err: dns.ErrEmptyResponse, option: both},
		"no such name":                      {err: dns.RCodeError(3), option: both},
		"wrapped":                           {err: errors.New("x").Base(dns.RCodeError(3)), option: both},
		"SERVFAIL":                          {err: dns.RCodeError(2), option: both, goesOn: true},
		"REFUSED":                           {err: dns.RCodeError(5), option: both, goesOn: true},
		"timeout":                           {err: context.DeadlineExceeded, option: both, goesOn: true},
		"addresses filtered out":            {option: both, filter: noIPs{}, goesOn: true},
		"empty behind a filter":             {err: dns.ErrEmptyResponse, option: both, filter: noIPs{}, goesOn: true},
		"IPv4 server asked for AAAA":        {option: v6, only: &v4, goesOn: true},
		"IPv4 server, no A, both wanted":    {err: dns.ErrEmptyResponse, option: both, only: &v4, goesOn: true},
		"IPv4 server, no A, A wanted":       {err: dns.ErrEmptyResponse, option: v4, only: &v4},
		"strategy of the system":            {err: dns.ErrEmptyResponse, option: both, system: true, goesOn: true},
		"FakeDNS":                           {err: dns.ErrEmptyResponse, option: both, server: "FakeDNS", goesOn: true},
		"FakeDNS comes next":                {err: dns.RCodeError(3), option: dns.IPOption{IPv4Enable: true, FakeEnable: true}, next: "FakeDNS", goesOn: true},
		"FakeDNS comes next, not wanted":    {err: dns.RCodeError(3), option: v4, next: "FakeDNS"},
		"own domains, no such name":         {err: dns.RCodeError(3), option: both, ownDomains: true, goesOn: true},
		"own domains, no such name, no A":   {err: dns.RCodeError(3), option: v6, ownDomains: true},
		"own domains, no record, AAAA only": {err: dns.ErrEmptyResponse, option: v6, ownDomains: true},
	} {
		t.Run(name, func(t *testing.T) {
			first, second := &scriptedServer{name: c.server, err: c.err}, &scriptedServer{name: c.next}
			client := func(s Server) *Client { return &Client{server: s, timeoutMs: time.Second, ipOption: &both} }
			a, b := client(first), client(second)
			a.expectedIPs, a.checkSystem = c.filter, c.system
			if c.only != nil {
				a.ipOption = c.only
			}
			s := &DNS{ctx: context.Background(), ipOption: &both, clients: []*Client{a, b}}
			if c.ownDomains { // as if chosen by its domain list
				a.skipFallback = true
				m, err := geodata.DomainReg.BuildDomainMatcher([]*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: "example.com"}}}})
				if err != nil {
					t.Fatal(err)
				}
				s.domainMatcher, s.matcherInfos = m, []*DomainMatcherInfo{{clientIdx: 0}}
			}
			ips, _, err := s.serialQuery("example.com", c.option)
			if got := second.asked == 1; got != c.goesOn {
				t.Errorf("asked the next server: %v, want %v", got, c.goesOn)
			}
			if (len(ips) > 0) != c.goesOn || (err == nil) != c.goesOn {
				t.Errorf("result %v, %v", ips, err)
			}
			if !c.goesOn && dns.RCodeFromError(err) != dns.RCodeFromError(c.err) {
				t.Errorf("error %v lost the code of %v", err, c.err)
			}
		})
	}
}
