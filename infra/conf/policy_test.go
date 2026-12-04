package conf_test

import (
	"testing"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/infra/conf"
)

func TestBufferSize(t *testing.T) {
	cases := []struct {
		Input  int32
		Output int32
	}{
		{
			Input:  0,
			Output: 0,
		},
		{
			Input:  -1,
			Output: -1,
		},
		{
			Input:  1,
			Output: 1024,
		},
	}

	for _, c := range cases {
		bs := c.Input
		pConf := Policy{
			BufferSize: &bs,
		}
		p, err := pConf.Build()
		common.Must(err)
		if p.Buffer.Connection != c.Output {
			t.Error("expected buffer size ", c.Output, " but got ", p.Buffer.Connection)
		}
	}
}

func TestSystemPolicyStatsHealth(t *testing.T) {
	for _, on := range []bool{false, true} {
		p, err := (&SystemPolicy{StatsOutboundUplink: true, StatsHealth: on}).Build()
		common.Must(err)
		if p.Stats.Health != on || !p.Stats.OutboundUplink {
			t.Errorf("statsHealth %v built as %v", on, p.Stats.Health)
		}
		if got := p.ToCorePolicy().Stats.Health; got != on {
			t.Errorf("core policy Health = %v, want %v", got, on)
		}
	}
}
