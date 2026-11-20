package ipset

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

func TestSetContainsMatchesIPSet(t *testing.T) {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	builder.AddPrefix(netip.MustParsePrefix("::/0"))
	builder.AddPrefix(netip.MustParsePrefix("fe80::/10"))
	ipSet, err := builder.IPSet()
	require.NoError(t, err)
	set := FromIPSet(ipSet)
	for _, addr := range []netip.Addr{
		{},
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("::"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:192.0.2.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fe80::1%en0"),
	} {
		require.Equal(t, ipSet.Contains(addr), set.Contains(addr), "Contains(%v)", addr)
	}
}
