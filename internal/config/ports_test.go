package config

import "testing"

func TestTransportPeerPort(t *testing.T) {
	cases := []struct {
		name string
		tc   TransportConfig
		udp  bool
		port string
	}{
		{"https default", TransportConfig{Active: "https-mimic"}, false, "8444"},
		{"https custom listener", TransportConfig{Active: "https-mimic", HTTPS: HTTPSTransportConfig{TransportListenAddr: ":9443"}}, false, "9443"},
		{"https ignores direct port", TransportConfig{Active: "https", Direct: DirectTransportConfig{ListenPort: 4000}}, false, "8444"},
		{"direct default", TransportConfig{Active: "direct"}, true, "51820"},
		{"direct custom", TransportConfig{Active: "direct", Direct: DirectTransportConfig{ListenPort: 4000}}, true, "4000"},
		{"direct ignores https listener", TransportConfig{Active: "direct", HTTPS: HTTPSTransportConfig{TransportListenAddr: ":9443"}}, true, "51820"},
		{"hybrid uses udp port", TransportConfig{Active: "hybrid", Direct: DirectTransportConfig{ListenPort: 4000}}, true, "4000"},
		{"empty is direct", TransportConfig{}, true, "51820"},
		{"udp-obfs uses the udp port", TransportConfig{Active: "udp-obfs", Direct: DirectTransportConfig{ListenPort: 4000}}, true, "4000"},
		{"quic uses the transport port, no punching", TransportConfig{Active: "quic", HTTPS: HTTPSTransportConfig{TransportListenAddr: ":9443"}}, false, "9443"},
	}
	for _, c := range cases {
		if got := c.tc.UsesDirectUDP(); got != c.udp {
			t.Errorf("%s: UsesDirectUDP = %v, want %v", c.name, got, c.udp)
		}
		if got := c.tc.PeerPort(); got != c.port {
			t.Errorf("%s: PeerPort = %q, want %q", c.name, got, c.port)
		}
	}
}
