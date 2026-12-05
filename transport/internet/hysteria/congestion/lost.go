package congestion

import (
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/brutal"
)

// Lost counts the packets quic-go declares lost on a connection whose congestion controller was
// replaced: quic-go's ConnectionStats.PacketsLost moves only in its built-in cubic sender, so it
// stays 0 under BBR and Brutal. A nil *Lost counts nothing and leaves the controller unwrapped.
// It sees what this side sent; a packet the peer sent and the path dropped is not counted here.
type Lost struct{ n atomic.Uint64 }

type lostCounter struct {
	congestion.CongestionControlEx
	lost *Lost
}

// OnCongestionEvent runs once per lost ack-eliciting packet, where cubic counts its losses; an
// ECN congestion signal comes with lostBytes 0 and is not a loss.
func (c lostCounter) OnCongestionEvent(number congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount) {
	if lostBytes > 0 {
		c.lost.n.Add(1)
	}
	c.CongestionControlEx.OnCongestionEvent(number, lostBytes, priorInFlight)
}

func (l *Lost) set(conn *quic.Conn, cc congestion.CongestionControlEx) {
	if l != nil {
		cc = lostCounter{cc, l}
	}
	conn.SetCongestionControl(cc)
}

// UseBBRCounted is UseBBR with the losses counted in l.
func UseBBRCounted(conn *quic.Conn, profile bbr.Profile, l *Lost) {
	l.set(conn, newBBR(conn, profile))
}

// UseBrutalCounted is UseBrutal with the losses counted in l.
func UseBrutalCounted(conn *quic.Conn, tx uint64, disableLossCompensation bool, l *Lost) {
	l.set(conn, brutal.NewBrutalSender(tx, disableLossCompensation))
}

// Stats reads the packets the connection sent and lost and its smoothed RTT. lost adds what l
// counted to what quic-go's own sender counted (reno keeps cubic, and then l stays 0).
func (l *Lost) Stats(conn *quic.Conn) (sent, lost uint64, srtt time.Duration) {
	s := conn.ConnectionStats()
	lost = s.PacketsLost
	if l != nil {
		lost += l.n.Load()
	}
	return s.PacketsSent, lost, s.SmoothedRTT
}
