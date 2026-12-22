package dns

import (
	"context"
	go_errors "errors"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// recordClient is a DNS client that can look up more than addresses.
type recordClient interface {
	LookupRecords(domain string, qType dnsmessage.Type) ([]dnsmessage.Resource, error)
}

// canHijackRecords: MX, TXT and SRV, and only where a rule says "hijack" for
// them. HTTPS/SVCB stays out on purpose, its answers carry addresses.
func (h *Handler) canHijackRecords(qType dnsmessage.Type) bool {
	switch qType {
	case dnsmessage.TypeMX, dnsmessage.TypeTXT, dnsmessage.TypeSRV:
		return h.recordClient != nil
	}
	return false
}

const (
	minUDPReply = 512  // what every client takes
	maxUDPReply = 1232 // fits into one packet on any path
)

// replyLimit returns the longest answer the client that sent query can take.
func replyLimit(query []byte, network net.Network) int {
	if network == net.Network_TCP {
		return buf.Size
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return minUDPReply
	}
	for _, r := range msg.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT { // its class is the size
			return min(max(int(r.Header.Class), minUDPReply), maxUDPReply)
		}
	}
	return minUDPReply
}

func (h *Handler) handleRecordQuery(id uint16, qType dnsmessage.Type, domain string, limit int, network net.Network, writer dns_proto.MessageWriter, timer *signal.ActivityTimer) {
	records, err := h.recordClient.LookupRecords(domain, qType)
	rCode := dnsmessage.RCode(dns.RCodeFromError(err))
	if err != nil && rCode == dnsmessage.RCodeSuccess && !go_errors.Is(err, dns.ErrEmptyResponse) {
		errors.LogInfoInner(context.Background(), err, "record query")
		rCode = dnsmessage.RCodeServerFailure
	}
	b, err := packRecords(id, qType, domain, rCode, records, limit, network)
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "pack record answer")
		return
	}
	if err := writer.WriteMessage(b); err != nil {
		errors.LogInfoInner(context.Background(), err, "write record answer")
		timer.SetTimeout(0)
	}
}

// packRecords builds the answer. One that is too long goes out without its
// records: over UDP marked as cut, so that the client asks again over TCP,
// and over TCP as a failure.
func packRecords(id uint16, qType dnsmessage.Type, domain string, rCode dnsmessage.RCode, records []dnsmessage.Resource, limit int, network net.Network) (*buf.Buffer, error) {
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			RCode:              rCode,
			RecursionAvailable: true,
			RecursionDesired:   true,
			Response:           true,
		},
		Questions: []dnsmessage.Question{{Name: name, Type: qType, Class: dnsmessage.ClassINET}},
		Answers:   records,
	}
	packed, err := msg.Pack()
	if err == nil && len(packed) > limit {
		msg.Answers = nil
		if network == net.Network_TCP {
			msg.RCode = dnsmessage.RCodeServerFailure
		} else {
			msg.Truncated = true
		}
		packed, err = msg.Pack()
	}
	if err != nil {
		return nil, err
	}
	b := buf.New()
	if _, err := b.Write(packed); err != nil {
		b.Release()
		return nil, err
	}
	return b, nil
}
