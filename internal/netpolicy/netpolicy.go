// Package netpolicy computes the nftables ruleset that limits what sandboxes
// and control rooms can reach (plan section 3.3, ADR 0001, ADR 0025).
//
// Rootless pods use pasta, so a pod's outbound traffic leaves the host from
// sockets owned by its user, and "meta skuid" matches it. The base table
// "inet wsm" filters the whole project UID range:
//
//  1. accept the host resolvers and the MCP server on wsm0;
//  2. accept uid . address . port elements in svc_allow4 (filled per grant
//     from M3 on; the base ruleset leaves the set empty);
//  3. reject loopback, private ranges, link-local and metadata (wsm0 on
//     other ports included), and every other address of the host itself;
//  4. leave everything else open.
//
// Before anything else, only root and the manager may open a connection to
// a control room's board port on loopback (ADR 0028).
//
// The control-room UID range goes to its own chain, which is closed by
// default (ADR 0025):
//
//  1. accept the host resolvers for the UIDs in cr_dns;
//  2. reject loopback, wsm0, link-local and every address of the host;
//  3. jump to the control room's own chain (cr_<uid>, through the verdict
//     map cr_chains), which accepts its egress allowlist;
//  4. reject everything else.
//
// Every reject rule has a named counter, so a test can tell "blocked by this
// rule" from "nothing listening".
package netpolicy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/projectuid"
)

// Table is the nftables table the base ruleset owns.
const Table = "inet wsm"

// Defaults from the plan.
const (
	DefaultWSM0Addr = "10.255.0.1"
	DefaultMCPPort  = 7443
)

// The ports shared service instances publish on wsm0 (ADR 0013). The
// manager hands them out, wsm-helper accepts only ports in this range, and
// the database repeats it in a CHECK constraint.
const (
	ServicePortMin = 20000
	ServicePortMax = 20999
)

// The board ports of control rooms on the host's loopback (ADR 0023): one
// per control-room UID, so the range follows the UID range. Only root and
// the manager may connect to them (ADR 0028).
const (
	BoardPortMin = 21000
	BoardPortMax = BoardPortMin + cruid.Max - cruid.Min
)

// ValidServicePort reports whether port is in the service port range.
func ValidServicePort(port int) bool { return port >= ServicePortMin && port <= ServicePortMax }

// Config is the input for the base ruleset.
type Config struct {
	UIDMin, UIDMax int // project users
	// CRUIDMin and CRUIDMax are the control-room users (ADR 0025).
	CRUIDMin, CRUIDMax int
	WSM0Addr           netip.Addr // IPv4 address of the wsm0 dummy interface
	MCPPort            uint16
	Resolvers          []netip.Addr // host DNS resolvers, IPv4 and IPv6
	// ManagerUID is the wsm user's UID: with root, the only one that may
	// connect to a control room's board port (ADR 0028).
	ManagerUID int
}

// DefaultConfig returns the plan's defaults with the given resolvers and
// the manager's UID.
func DefaultConfig(resolvers []netip.Addr, managerUID int) Config {
	return Config{
		ManagerUID: managerUID,
		UIDMin:     projectuid.Min,
		UIDMax:     projectuid.Max,
		CRUIDMin:   cruid.Min,
		CRUIDMax:   cruid.Max,
		WSM0Addr:   netip.MustParseAddr(DefaultWSM0Addr),
		MCPPort:    DefaultMCPPort,
		Resolvers:  resolvers,
	}
}

func validRange(lo, hi int) bool { return lo >= 1000 && hi >= lo && hi <= 1<<31-1 }

func (c Config) validate() error {
	if !validRange(c.UIDMin, c.UIDMax) {
		return fmt.Errorf("invalid uid range %d-%d", c.UIDMin, c.UIDMax)
	}
	if !validRange(c.CRUIDMin, c.CRUIDMax) {
		return fmt.Errorf("invalid control-room uid range %d-%d", c.CRUIDMin, c.CRUIDMax)
	}
	if c.CRUIDMin <= c.UIDMax && c.UIDMin <= c.CRUIDMax {
		return fmt.Errorf("control-room uid range %d-%d overlaps the project range %d-%d",
			c.CRUIDMin, c.CRUIDMax, c.UIDMin, c.UIDMax)
	}
	if !c.WSM0Addr.Is4() {
		return fmt.Errorf("wsm0 address %v is not IPv4", c.WSM0Addr)
	}
	if c.MCPPort == 0 {
		return errors.New("mcp port is 0")
	}
	if c.ManagerUID < 1 || c.ManagerUID > 1<<31-1 ||
		(c.ManagerUID >= c.UIDMin && c.ManagerUID <= c.UIDMax) || (c.ManagerUID >= c.CRUIDMin && c.ManagerUID <= c.CRUIDMax) {
		return fmt.Errorf("invalid manager uid %d", c.ManagerUID)
	}
	for _, r := range c.Resolvers {
		if !r.IsValid() || r.Zone() != "" {
			return fmt.Errorf("invalid resolver %v", r)
		}
	}
	return nil
}

// Base returns an nft script that atomically replaces table inet wsm with
// the base ruleset. Feed it to "nft -f -".
func Base(c Config) (string, error) {
	if err := c.validate(); err != nil {
		return "", fmt.Errorf("netpolicy: %w", err)
	}
	var dns4, dns6 []string
	for _, r := range c.Resolvers {
		r = r.Unmap()
		if r.Is4() {
			dns4 = append(dns4, r.String())
		} else {
			dns6 = append(dns6, r.String())
		}
	}
	slices.Sort(dns4)
	dns4 = slices.Compact(dns4)
	slices.Sort(dns6)
	dns6 = slices.Compact(dns6)

	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("# Generated by wsm (internal/netpolicy). Do not edit.")
	w("# Creating, then deleting the table makes the script replace it atomically.")
	w("table %s", Table)
	w("delete table %s", Table)
	w("")
	w("table %s {", Table)
	for _, name := range []string{"dns_allowed", "mcp_allowed", "svc_allowed", "loopback_blocked",
		"wsm0_blocked", "lan_blocked", "linklocal_blocked", "host_blocked",
		"cr_dns_allowed", "cr_allowed", "cr_loopback_blocked", "cr_wsm0_blocked",
		"cr_linklocal_blocked", "cr_host_blocked", "cr_blocked", "board_blocked"} {
		w("\tcounter %s {}", name)
	}
	w("")
	w("\tset dns4 {")
	w("\t\ttype ipv4_addr")
	if len(dns4) > 0 {
		w("\t\telements = { %s }", strings.Join(dns4, ", "))
	}
	w("\t}")
	w("")
	w("\tset dns6 {")
	w("\t\ttype ipv6_addr")
	if len(dns6) > 0 {
		w("\t\telements = { %s }", strings.Join(dns6, ", "))
	}
	w("\t}")
	w("")
	w("\t# uid . address . port, one element per enabled shared service (M3).")
	w("\tset svc_allow4 {")
	w("\t\ttypeof meta skuid . ip daddr . tcp dport")
	w("\t}")
	w("")
	w("\t# Control rooms that may use the host resolvers (ADR 0025).")
	w("\tset %s {", CRDNSSet)
	w("\t\ttype uid")
	w("\t}")
	w("")
	w("\t# uid : jump cr_<uid>, one element per control room with egress rules.")
	w("\tmap %s {", CRChainMap)
	w("\t\ttype uid : verdict")
	w("\t}")
	w("")
	w("\tchain output {")
	w("\t\ttype filter hook output priority filter; policy accept;")
	w("")
	w("\t\t# The board ports of control rooms: only root and the manager, whose")
	w("\t\t# front door sends the tenant token there (ADR 0028). Before every")
	w("\t\t# accept, so no other host user gets through.")
	w("\t\tct state new ip daddr 127.0.0.0/8 tcp dport %d-%d meta skuid != { 0, %d } counter name board_blocked reject",
		BoardPortMin, BoardPortMax, c.ManagerUID)
	w("\t\tct state new ip6 daddr ::1 tcp dport %d-%d meta skuid != { 0, %d } counter name board_blocked reject",
		BoardPortMin, BoardPortMax, c.ManagerUID)
	w("")
	w("\t\tmeta skuid %d-%d jump controlroom", c.CRUIDMin, c.CRUIDMax)
	w("\t\tmeta skuid != %d-%d accept", c.UIDMin, c.UIDMax)
	w("")
	w("\t\t# Replies on connections someone else opened, e.g. the manager")
	w("\t\t# connecting to a preview port that pasta publishes on 127.0.0.1.")
	w("\t\tct state established,related accept")
	w("")
	w("\t\t# 1. Always allowed: the host resolvers and the MCP server.")
	w("\t\tip daddr @dns4 meta l4proto { tcp, udp } th dport 53 counter name dns_allowed accept")
	w("\t\tip6 daddr @dns6 meta l4proto { tcp, udp } th dport 53 counter name dns_allowed accept")
	w("\t\tip daddr %s tcp dport %d counter name mcp_allowed accept", c.WSM0Addr, c.MCPPort)
	w("")
	w("\t\t# 2. Allowed per project after service_enable.")
	w("\t\tmeta skuid . ip daddr . tcp dport @svc_allow4 counter name svc_allowed accept")
	w("")
	w("\t\t# 3. Blocked for the whole project UID range.")
	w("\t\tip daddr 127.0.0.0/8 counter name loopback_blocked reject")
	w("\t\tip6 daddr ::1 counter name loopback_blocked reject")
	w("\t\tip daddr %s counter name wsm0_blocked reject", c.WSM0Addr)
	w("\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } counter name lan_blocked reject")
	w("\t\tip6 daddr fc00::/7 counter name lan_blocked reject")
	w("\t\tip daddr 169.254.0.0/16 counter name linklocal_blocked reject")
	w("\t\tip6 daddr fe80::/10 counter name linklocal_blocked reject")
	w("")
	w("\t\t# Any other address of the host itself, such as a public one. Podman")
	w("\t\t# maps 169.254.1.2 to it, so without this rule a sandbox reaches host")
	w("\t\t# services bound to all addresses.")
	w("\t\tfib daddr type local counter name host_blocked reject")
	w("")
	w("\t\t# 4. Everything else (internet) stays open: policy accept.")
	w("\t}")
	w("")
	w("\t# Control rooms: closed unless their allowlist opens it (ADR 0025).")
	w("\tchain controlroom {")
	w("\t\t# Replies, e.g. on the board port that pasta publishes on 127.0.0.1.")
	w("\t\tct state established,related accept")
	w("")
	w("\t\t# 1. The host resolvers, only for control rooms in cr_dns. A")
	w("\t\t# resolver can be on loopback, so this comes before rule 2.")
	w("\t\tmeta skuid @%s ip daddr @dns4 meta l4proto { tcp, udp } th dport 53 counter name cr_dns_allowed accept", CRDNSSet)
	w("\t\tmeta skuid @%s ip6 daddr @dns6 meta l4proto { tcp, udp } th dport 53 counter name cr_dns_allowed accept", CRDNSSet)
	w("")
	w("\t\t# 2. Never: the host, wsm0, loopback and link-local, whatever the")
	w("\t\t# allowlist says. A control room reaches wsm only through its")
	w("\t\t# tenant socket, and sandboxes not at all (plan-paperclip 6.2).")
	w("\t\tip daddr 127.0.0.0/8 counter name cr_loopback_blocked reject")
	w("\t\tip6 daddr ::1 counter name cr_loopback_blocked reject")
	w("\t\tip daddr %s counter name cr_wsm0_blocked reject", c.WSM0Addr)
	w("\t\tip daddr 169.254.0.0/16 counter name cr_linklocal_blocked reject")
	w("\t\tip6 daddr fe80::/10 counter name cr_linklocal_blocked reject")
	w("\t\tfib daddr type local counter name cr_host_blocked reject")
	w("")
	w("\t\t# 3. The control room's own allowlist.")
	w("\t\tmeta skuid vmap @%s", CRChainMap)
	w("")
	w("\t\t# 4. Everything else.")
	w("\t\tcounter name cr_blocked reject")
	w("\t}")
	w("}")
	return b.String(), nil
}

// maxResolvConf caps how much of resolv.conf is read.
const maxResolvConf = 64 << 10

// ParseResolvConf returns the nameserver addresses in a resolv.conf. Lines
// that are not valid nameserver entries are ignored; a nameserver line with an
// unparsable address is an error, so a broken file never silently drops DNS.
func ParseResolvConf(r io.Reader) ([]netip.Addr, error) {
	var out []netip.Addr
	sc := bufio.NewScanner(io.LimitReader(r, maxResolvConf))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		s := fields[1]
		// A zone (fe80::1%eth0) is dropped: nftables matches the address.
		if i := strings.IndexByte(s, '%'); i >= 0 {
			s = s[:i]
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("resolv.conf: nameserver %q: %w", fields[1], err)
		}
		out = append(out, a.Unmap())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("resolv.conf: %w", err)
	}
	return out, nil
}
