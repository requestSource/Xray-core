package dns_test

import (
	"io"
	gonet "net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	dns_proxy "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/testing/servers/udp"
)

// startRecordCore runs a core whose DNS outbound has the given rules and whose
// only server is a DoH one on loopback. It returns the port that takes
// questions and the number of questions the server got.
func startRecordCore(t *testing.T, rules ...*dns_proxy.DNSRuleConfig) (string, *atomic.Int32) {
	t.Helper()
	asked := new(atomic.Int32)
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	srv := &http.Server{Protocols: new(http.Protocols), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		common.Must(q.Unpack(body))
		ans := new(dns.Msg)
		ans.SetReply(q)
		add := func(s string) {
			rr, err := dns.NewRR(s)
			common.Must(err)
			ans.Answer = append(ans.Answer, rr)
		}
		long := `"` + strings.Repeat("x", 200) + `"`
		switch q.Question[0].Name {
		case "_sip._tcp.example.com.":
			add("_sip._tcp.example.com. 60 IN SRV 1 2 5060 sip.example.com.")
		case "example.com.":
			add("example.com. 60 IN MX 10 mail.example.com.")
		case "long.example.com.":
			for range 5 {
				add("long.example.com. 60 IN TXT " + long)
			}
		case "huge.example.com.":
			for range 50 {
				add("huge.example.com. 60 IN TXT " + long)
			}
		case "broken.example.com.":
			w.WriteHeader(http.StatusInternalServerError)
			return
		default:
			ans.Rcode = dns.RcodeNameError
		}
		b, err := ans.Pack()
		common.Must(err)
		w.Write(b)
	})}
	srv.Protocols.SetUnencryptedHTTP2(true)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	port := udp.PickPort()
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dnsapp.Config{NameServer: []*dnsapp.NameServer{{
				Address: &net.Endpoint{Address: &net.IPOrDomain{Address: &net.IPOrDomain_Domain{Domain: "h2c+local://" + l.Addr().String() + "/dns-query"}}},
			}}}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&policy.Config{}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress: net.NewIPOrDomain(net.LocalHostIP), RewritePort: 53,
				AllowedNetworks: []net.Network{net.Network_UDP, net.Network_TCP},
			}),
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{ProxySettings: serial.ToTypedMessage(&dns_proxy.Config{Rule: rules})}},
	})
	common.Must(err)
	common.Must(v.Start())
	t.Cleanup(func() { v.Close() })
	return "127.0.0.1:" + port.String(), asked
}

func ask(t *testing.T, network, addr, name string, qType uint16, ednsSize uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qType)
	if ednsSize > 0 {
		q.SetEdns0(ednsSize, false)
	}
	in, _, err := (&dns.Client{Net: network, UDPSize: 65535}).Exchange(q, addr)
	if err != nil {
		t.Fatalf("%s %s %d: %v", network, name, qType, err)
	}
	return in
}

func TestRecordHijack(t *testing.T) {
	addr, _ := startRecordCore(t, &dns_proxy.DNSRuleConfig{Action: dns_proxy.RuleAction_Hijack, QType: []int32{15, 16, 33}})

	for _, network := range []string{"udp", "tcp"} {
		in := ask(t, network, addr, "_sip._tcp.example.com.", dns.TypeSRV, 0)
		if len(in.Answer) != 1 || in.Answer[0].(*dns.SRV).Target != "sip.example.com." || in.Answer[0].Header().Ttl != 60 {
			t.Errorf("%s SRV: %v", network, in)
		}
		if in := ask(t, network, addr, "example.com.", dns.TypeMX, 0); len(in.Answer) != 1 || in.Answer[0].(*dns.MX).Mx != "mail.example.com." {
			t.Errorf("%s MX: %v", network, in)
		}
		if in := ask(t, network, addr, "none.example.com.", dns.TypeTXT, 0); in.Rcode != dns.RcodeNameError || len(in.Answer) != 0 {
			t.Errorf("%s no such name: %v", network, in)
		}
		if in := ask(t, network, addr, "broken.example.com.", dns.TypeTXT, 0); in.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s broken server: %v", network, in)
		}
	}

	// About 1100 bytes: cut for a client that takes 512, whole for one that
	// takes more, and over TCP.
	if in := ask(t, "udp", addr, "long.example.com.", dns.TypeTXT, 0); !in.Truncated || len(in.Answer) != 0 {
		t.Errorf("long answer, 512 bytes: %v", in)
	}
	if in := ask(t, "udp", addr, "long.example.com.", dns.TypeTXT, 4096); in.Truncated || len(in.Answer) != 5 {
		t.Errorf("long answer, 4096 bytes: %v", in)
	}
	if in := ask(t, "tcp", addr, "long.example.com.", dns.TypeTXT, 0); in.Truncated || len(in.Answer) != 5 {
		t.Errorf("long answer, TCP: %v", in)
	}
	// Longer than one packet, and longer than the core's buffer.
	if in := ask(t, "udp", addr, "huge.example.com.", dns.TypeTXT, 65535); !in.Truncated {
		t.Errorf("huge answer, UDP: %v", in)
	}
	if in := ask(t, "tcp", addr, "huge.example.com.", dns.TypeTXT, 0); in.Rcode != dns.RcodeServerFailure || in.Truncated {
		t.Errorf("huge answer, TCP: %v", in)
	}
}

// Without a rule nothing changes, and a rule cannot switch on other types.
func TestRecordHijackNeedsItsRule(t *testing.T) {
	for name, c := range map[string]struct {
		rules []*dns_proxy.DNSRuleConfig
		qType uint16
	}{
		"no rule":        {qType: dns.TypeSRV},
		"rule for HTTPS": {rules: []*dns_proxy.DNSRuleConfig{{Action: dns_proxy.RuleAction_Hijack, QType: []int32{65}}}, qType: dns.TypeHTTPS},
	} {
		t.Run(name, func(t *testing.T) {
			addr, asked := startRecordCore(t, c.rules...)
			in := ask(t, "udp", addr, "_sip._tcp.example.com.", c.qType, 0)
			if in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 || asked.Load() != 0 {
				t.Errorf("server asked %d times, answer %v", asked.Load(), in)
			}
		})
	}
}
