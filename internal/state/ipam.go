package state

import (
	"errors"
	"fmt"
	"net/netip"
)

// DefaultInboundAddress returns the first usable host IP in an IPv4 CIDR subnet
// (e.g. "10.10.0.0/24" -> "10.10.0.1/24").
func DefaultInboundAddress(subnetCIDR string) (string, error) {
	prefix, err := netip.ParsePrefix(subnetCIDR)
	if err != nil {
		return "", fmt.Errorf("invalid subnet CIDR %q: %w", subnetCIDR, err)
	}
	if !prefix.Addr().Is4() {
		return "", fmt.Errorf("subnet %q must be IPv4", subnetCIDR)
	}
	if prefix.Bits() > 30 {
		return "", fmt.Errorf("subnet %q is too small (must be /30 or larger)", subnetCIDR)
	}
	firstHost := prefix.Masked().Addr().Next()
	return fmt.Sprintf("%s/%d", firstHost.String(), prefix.Bits()), nil
}

// AllocateInboundIP deterministically allocates the next unused /32 IPv4 address
// within the given server inbound's subnet. It considers the inbound interface IP,
// all clients on that inbound (active and revoked to prevent accidental IP reuse),
// and all incoming server_link outbounds targeting that inbound.
func (n *Network) AllocateInboundIP(serverID, inboundID string) (string, error) {
	srv, _ := n.FindServer(serverID)
	if srv == nil {
		return "", fmt.Errorf("server %q not found", serverID)
	}
	inb, _ := srv.FindInbound(inboundID)
	if inb == nil {
		return "", fmt.Errorf("inbound %q not found on server %q", inboundID, serverID)
	}

	subnet, err := netip.ParsePrefix(inb.Subnet)
	if err != nil {
		return "", fmt.Errorf("invalid inbound subnet %q: %w", inb.Subnet, err)
	}
	if !subnet.Addr().Is4() {
		return "", fmt.Errorf("inbound subnet %q must be IPv4", inb.Subnet)
	}
	subnet = subnet.Masked()

	used := make(map[netip.Addr]struct{})
	if addrPrefix, err := netip.ParsePrefix(inb.Address); err == nil {
		used[addrPrefix.Addr()] = struct{}{}
	}
	for _, c := range n.Clients {
		if c.ServerID == serverID && c.InboundID == inboundID {
			if p, err := netip.ParsePrefix(c.Address); err == nil {
				used[p.Addr()] = struct{}{}
			}
		}
	}
	for _, link := range n.IncomingLinksToInbound(serverID, inboundID) {
		for _, a := range link.Outbound.Address {
			if p, err := netip.ParsePrefix(a); err == nil {
				used[p.Addr()] = struct{}{}
			}
		}
	}

	// Calculate broadcast address to exclude it for prefixes < /31.
	broadcast := lastIPv4(subnet)
	networkAddr := subnet.Addr()

	for cur := networkAddr.Next(); subnet.Contains(cur); cur = cur.Next() {
		if subnet.Bits() < 31 && cur == broadcast {
			break
		}
		if _, taken := used[cur]; !taken {
			return cur.String() + "/32", nil
		}
		if cur == broadcast {
			break
		}
	}

	return "", errors.New("no free IP addresses available in subnet " + inb.Subnet)
}

// DefaultInboundAddressV6 returns the first usable host IP in an IPv6 CIDR subnet
// (e.g. "fd00:10:10::/64" -> "fd00:10:10::1/64").
func DefaultInboundAddressV6(subnetCIDR string) (string, error) {
	prefix, err := netip.ParsePrefix(subnetCIDR)
	if err != nil {
		return "", fmt.Errorf("invalid IPv6 subnet CIDR %q: %w", subnetCIDR, err)
	}
	if !prefix.Addr().Is6() {
		return "", fmt.Errorf("subnet_v6 %q must be IPv6", subnetCIDR)
	}
	if prefix.Bits() > 126 {
		return "", fmt.Errorf("subnet_v6 %q is too small (must be /126 or larger)", subnetCIDR)
	}
	firstHost := prefix.Masked().Addr().Next()
	return fmt.Sprintf("%s/%d", firstHost.String(), prefix.Bits()), nil
}

// AllocateInboundIPv6 deterministically allocates the next unused /128 IPv6 address
// within the given server inbound's optional IPv6 subnet. If the inbound has no
// SubnetV6 configured, it returns ("", nil).
func (n *Network) AllocateInboundIPv6(serverID, inboundID string) (string, error) {
	srv, _ := n.FindServer(serverID)
	if srv == nil {
		return "", fmt.Errorf("server %q not found", serverID)
	}
	inb, _ := srv.FindInbound(inboundID)
	if inb == nil {
		return "", fmt.Errorf("inbound %q not found on server %q", inboundID, serverID)
	}
	if trimSpaceASCII(inb.SubnetV6) == "" {
		return "", nil
	}

	subnet, err := netip.ParsePrefix(inb.SubnetV6)
	if err != nil {
		return "", fmt.Errorf("invalid inbound subnet_v6 %q: %w", inb.SubnetV6, err)
	}
	if !subnet.Addr().Is6() || subnet.Addr().Is4In6() {
		return "", fmt.Errorf("inbound subnet_v6 %q must be IPv6", inb.SubnetV6)
	}
	subnet = subnet.Masked()

	used := make(map[netip.Addr]struct{})
	if addrPrefix, err := netip.ParsePrefix(inb.AddressV6); err == nil && addrPrefix.Addr().Is6() && !addrPrefix.Addr().Is4In6() {
		used[addrPrefix.Addr()] = struct{}{}
	}
	for _, c := range n.Clients {
		if c.ServerID == serverID && c.InboundID == inboundID && c.AddressV6 != "" {
			if p, err := netip.ParsePrefix(c.AddressV6); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
				used[p.Addr()] = struct{}{}
			}
		}
	}
	for _, link := range n.IncomingLinksToInbound(serverID, inboundID) {
		for _, a := range link.Outbound.Address {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
				used[p.Addr()] = struct{}{}
			}
		}
	}

	networkAddr := subnet.Addr()
	// Scan sequentially starting at ::1 (terminates after at most len(used)+1 steps).
	for cur := networkAddr.Next(); cur.IsValid() && subnet.Contains(cur); cur = cur.Next() {
		if _, taken := used[cur]; !taken {
			return cur.String() + "/128", nil
		}
	}
	return "", errors.New("no free IPv6 addresses available in subnet " + inb.SubnetV6)
}

func lastIPv4(prefix netip.Prefix) netip.Addr {
	b := prefix.Masked().Addr().As4()
	hostBits := 32 - prefix.Bits()
	var mask uint32
	if hostBits == 32 {
		mask = 0xFFFFFFFF
	} else {
		mask = (uint32(1) << hostBits) - 1
	}
	ipVal := (uint32(b[0]) << 24) | (uint32(b[1]) << 16) | (uint32(b[2]) << 8) | uint32(b[3])
	bcast := ipVal | mask
	return netip.AddrFrom4([4]byte{
		byte(bcast >> 24),
		byte(bcast >> 16),
		byte(bcast >> 8),
		byte(bcast),
	})
}
