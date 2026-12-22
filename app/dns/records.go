package dns

import (
	"context"
	go_errors "errors"
	"time"

	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// LookupRecords implements proxy.dns.recordClient: the records of one type
// other than A/AAAA, asked in the order LookupIP would ask. Only DoH servers
// are asked. When the name has none to ask (a name kept for a plain server,
// for example), the answer is an empty record set.
//
// Nothing is cached here: the TTL is passed on, the asking system caches.
func (s *DNS) LookupRecords(domain string, qType dnsmessage.Type) ([]dnsmessage.Resource, error) {
	fqdn := Fqdn(domain)
	domain = fqdn[:len(fqdn)-1]
	if domain == "" {
		return nil, errors.New("empty domain name")
	}
	if s.script != nil { // it chooses servers for addresses only
		return nil, dns.ErrEmptyResponse
	}
	// A name with an entry in hosts has what stands there and nothing else.
	if addrs, err := s.hosts.Lookup(domain, dns.IPOption{IPv4Enable: true, IPv6Enable: true}); err != nil {
		return nil, err
	} else if addrs != nil {
		return nil, dns.ErrEmptyResponse
	}

	var denied, failed error
	for _, client := range s.sortClients(domain) {
		server, ok := client.server.(*DoHNameServer)
		if !ok {
			continue
		}
		records, err := client.queryRecords(s.ctx, server, fqdn, qType)
		if err == nil {
			return records, nil
		}
		errors.LogInfoInner(s.ctx, err, "failed to lookup ", qType, " for domain ", domain, " at server ", client.Name())
		if !go_errors.Is(err, dns.ErrEmptyResponse) && dns.RCodeFromError(err) != uint16(dnsmessage.RCodeNameError) {
			failed = err
			continue
		}
		if !client.skipFallback {
			return nil, err
		}
		// A server kept for its own domains may be bound to hide a name: its
		// "no" counts only if no other server knows better.
		if denied == nil {
			denied = err
		}
	}
	if denied != nil {
		return nil, denied
	}
	if failed != nil {
		return nil, failed
	}
	return nil, dns.ErrEmptyResponse
}

// queryRecords asks with the tag and the time limit of QueryIP: both share the
// server's connection, and the tag decides how it is routed.
func (c *Client) queryRecords(ctx context.Context, server *DoHNameServer, fqdn string, qType dnsmessage.Type) ([]dnsmessage.Resource, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeoutMs)
	defer cancel()
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: c.tag})
	return server.queryRecords(ctx, fqdn, qType)
}

func (s *DoHNameServer) queryRecords(ctx context.Context, fqdn string, qType dnsmessage.Type) ([]dnsmessage.Resource, error) {
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, err
	}
	msg := &dnsmessage.Message{
		Header:    dnsmessage.Header{ID: s.newReqID(), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qType, Class: dnsmessage.ClassINET}},
	}
	if opt := genEDNS0Options(s.clientIP, int(crypto.RandBetween(100, 300))); opt != nil {
		opt.Header.Class = 65535 // these answers can be long, and HTTPS has no datagram to fit into
		msg.Additionals = append(msg.Additionals, *opt)
	}
	b, err := dns_proto.PackMessage(msg)
	if err != nil {
		return nil, err
	}
	defer b.Release()

	start := time.Now()
	payload, err := s.dohHTTPSContext(session.ContextWithContent(ctx, &session.Content{
		Protocol:       "https",
		SkipDNSResolve: true,
	}), b.Bytes())
	if err != nil {
		return nil, err
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(payload); err != nil {
		return nil, errors.New("failed to parse DNS response").Base(err)
	}
	errors.LogDebug(ctx, s.Name(), " got answer: ", fqdn, " ", qType, " ", resp.RCode, " ", time.Since(start))
	if resp.RCode != dnsmessage.RCodeSuccess {
		return nil, dns.RCodeError(resp.RCode)
	}
	if resp.Truncated {
		return nil, errors.New("truncated answer for ", fqdn, " ", qType)
	}
	// Only the records asked for and the aliases that lead to them: our query
	// has the DNSSEC bit set, so signatures come along that nobody asked for.
	var records []dnsmessage.Resource
	found := false
	for _, r := range resp.Answers {
		if r.Header.Type == qType || r.Header.Type == dnsmessage.TypeCNAME {
			records = append(records, r)
			found = found || r.Header.Type == qType
		}
	}
	if !found {
		return nil, dns.ErrEmptyResponse
	}
	return records, nil
}
