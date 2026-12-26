package testutil

import "gopkg.d7z.net/waysplice/firewall"

// OpenFirewall lets transport tests exercise all authorized addresses.
func OpenFirewall() firewall.Config {
	return firewall.Config{
		Inbound: []firewall.Rule{{Proto: "any", Peer: "any", LocalCIDR: "any"}},
		Forward: []firewall.Rule{
			{Direction: firewall.ForwardIn, Proto: "any", Peer: "any"},
			{Direction: firewall.ForwardOut, Proto: "any", Peer: "any"},
		},
	}
}
