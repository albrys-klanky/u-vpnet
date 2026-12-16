package state

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
)

const (
	SchemaVersion       = 1
	EngineTypeUSingBox  = "u-sing-box"
	DefaultEngineRef    = "feat/amneziawg-3.1"
	DefaultEngineCommit = "c6a5c16cf42b9d086c8e090331c082b4281ce626"
)

type ObfuscationMode string

const (
	ObfuscationAWG31      ObfuscationMode = "awg31"
	ObfuscationClientOnly ObfuscationMode = "client_only"
	ObfuscationPlain      ObfuscationMode = "plain"
)

type OutboundKind string

const (
	OutboundKindWARP       OutboundKind = "warp"
	OutboundKindProton     OutboundKind = "proton"
	OutboundKindAmnezia    OutboundKind = "amnezia"
	OutboundKindCustom     OutboundKind = "custom"
	OutboundKindServerLink OutboundKind = "server_link"
)

type Network struct {
	SchemaVersion int            `json:"schema_version"`
	NetworkName   string         `json:"network_name"`
	Engine        EngineConfig   `json:"engine"`
	Defaults      DefaultsConfig `json:"defaults"`
	Servers       []Server       `json:"servers"`
	Clients       []Client       `json:"clients"`
}

type EngineConfig struct {
	Type   string `json:"type"`
	Ref    string `json:"ref,omitempty"`
	Commit string `json:"commit,omitempty"`
}

type DefaultsConfig struct {
	DNS                []string `json:"dns"`
	WARPMTU            int      `json:"warp_mtu"`
	LinkMTU            int      `json:"link_mtu"`
	ClientMTUSingleHop int      `json:"client_mtu_single_hop"`
	ClientMTUMultiHop  int      `json:"client_mtu_multi_hop"`
}

type Server struct {
	ID        string     `json:"id"`
	Role      string     `json:"role,omitempty"`
	Host      string     `json:"host"`
	SSH       SSHConfig  `json:"ssh"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Routes    []Route    `json:"routes"`
}

// SSHConfig stores SSH connection metadata.
// Passwords and private key contents are NEVER stored here.
type SSHConfig struct {
	Port               int    `json:"port"`
	User               string `json:"user"`
	KeyPath            string `json:"key_path,omitempty"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	ProxyJump          string `json:"proxy_jump,omitempty"`
	SOCKS5Proxy        string `json:"socks5_proxy,omitempty"`
}

type Inbound struct {
	ID              string           `json:"id"`
	ObfuscationMode ObfuscationMode  `json:"obfuscation_mode"`
	ListenPort      int              `json:"listen_port"`
	Subnet          string           `json:"subnet"`
	Address         string           `json:"address"`
	MTU             int              `json:"mtu"`
	PrivateKey      string           `json:"private_key"`
	PublicKey       string           `json:"public_key"`
	AWG             *AWGServerConfig `json:"awg,omitempty"`
}

type AWGServerConfig struct {
	S1                  int                `json:"s1"`
	S2                  int                `json:"s2"`
	S3                  int                `json:"s3"`
	S4                  int                `json:"s4"`
	H1                  string             `json:"h1"`
	H2                  string             `json:"h2"`
	H3                  string             `json:"h3"`
	H4                  string             `json:"h4"`
	HeaderProtectionKey string             `json:"header_protection_key,omitempty"`
	RandomTrailers      bool               `json:"random_trailers,omitempty"`
	DisableCookies      bool               `json:"disable_cookies,omitempty"`
	ClientDefaults      *AWGClientDefaults `json:"client_defaults,omitempty"`
}

type AWGClientDefaults struct {
	Jc                     int    `json:"jc,omitempty"`
	Jmin                   int    `json:"jmin,omitempty"`
	Jmax                   int    `json:"jmax,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         string `json:"rekey_after_time,omitempty"`
	RekeyTimeout           string `json:"rekey_timeout,omitempty"`
	RejectAfterTime        string `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   string `json:"max_handshake_attempts,omitempty"`
}

type Outbound struct {
	ID                  string           `json:"id"`
	Kind                OutboundKind     `json:"kind"`
	ObfuscationMode     ObfuscationMode  `json:"obfuscation_mode"`
	Detour              string           `json:"detour,omitempty"`
	MTU                 int              `json:"mtu"`
	PrivateKey          string           `json:"private_key"`
	PublicKey           string           `json:"public_key"`
	PreSharedKey        string           `json:"pre_shared_key,omitempty"`
	Address             []string         `json:"address"`
	PersistentKeepalive int              `json:"persistent_keepalive,omitempty"`
	Peer                *OutboundPeer    `json:"peer,omitempty"`
	AWGClient           *AWGClientConfig `json:"awg_client,omitempty"`
	AWGServer           *AWGServerConfig `json:"awg_server,omitempty"`
	WARPMeta            *WARPMeta        `json:"warp_meta,omitempty"`
	TargetServerID      string           `json:"target_server_id,omitempty"`
	TargetInboundID     string           `json:"target_inbound_id,omitempty"`
}

type ReservedBytes []uint8

func (r ReservedBytes) MarshalJSON() ([]byte, error) {
	if r == nil {
		return []byte("null"), nil
	}
	ints := make([]int, len(r))
	for i, b := range r {
		ints[i] = int(b)
	}
	return json.Marshal(ints)
}

func (r *ReservedBytes) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*r = nil
		return nil
	}
	var ints []uint8
	var nums []int
	if err := json.Unmarshal(data, &nums); err == nil {
		ints = make([]uint8, len(nums))
		for i, n := range nums {
			if n < 0 || n > 255 {
				return fmt.Errorf("reserved byte %d out of range 0..255", n)
			}
			ints[i] = uint8(n)
		}
		*r = ints
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(s)
			if err != nil {
				return fmt.Errorf("decode reserved base64: %w", err)
			}
		}
		*r = b
		return nil
	}
	return fmt.Errorf("invalid reserved field: %s", string(data))
}

type OutboundPeer struct {
	Address             string        `json:"address"`
	Port                int           `json:"port"`
	PublicKey           string        `json:"public_key"`
	PreSharedKey        string        `json:"pre_shared_key,omitempty"`
	AllowedIPs          []string      `json:"allowed_ips"`
	PersistentKeepalive int           `json:"persistent_keepalive,omitempty"`
	Reserved            ReservedBytes `json:"reserved,omitempty"`
}

type AWGClientConfig struct {
	Jc                     int    `json:"jc,omitempty"`
	Jmin                   int    `json:"jmin,omitempty"`
	Jmax                   int    `json:"jmax,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         string `json:"rekey_after_time,omitempty"`
	RekeyTimeout           string `json:"rekey_timeout,omitempty"`
	RejectAfterTime        string `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   string `json:"max_handshake_attempts,omitempty"`
}

type WARPMeta struct {
	AccountID string `json:"account_id"`
	Token     string `json:"token,omitempty"`
	ClientID  string `json:"client_id"`
	CreatedAt string `json:"created_at,omitempty"`
}

type Route struct {
	ID             string   `json:"id"`
	InboundID      string   `json:"inbound_id"`
	MatchProfiles  []string `json:"match_profiles,omitempty"`
	SourceIPCIDRs  []string `json:"source_ip_cidrs,omitempty"`
	TargetOutbound string   `json:"target_outbound"`
}

type Client struct {
	ID           string `json:"id"`
	User         string `json:"user"`
	Profile      string `json:"profile"`
	ServerID     string `json:"server_id"`
	InboundID    string `json:"inbound_id"`
	Address      string `json:"address"`
	MTU          int    `json:"mtu"`
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PreSharedKey string `json:"pre_shared_key,omitempty"`
	Revoked      bool   `json:"revoked"`
}

// IncomingLink represents a server_link outbound from another server targeting an inbound.
type IncomingLink struct {
	FromServerID string
	Outbound     Outbound
}

// NewNetwork initializes an empty Network state with verified defaults.
func NewNetwork(name, engineType string) *Network {
	if engineType == "" {
		engineType = EngineTypeUSingBox
	}
	return &Network{
		SchemaVersion: SchemaVersion,
		NetworkName:   name,
		Engine: EngineConfig{
			Type:   engineType,
			Ref:    DefaultEngineRef,
			Commit: DefaultEngineCommit,
		},
		Defaults: DefaultsConfig{
			DNS:                []string{"1.1.1.1", "8.8.8.8"},
			WARPMTU:            1280,
			LinkMTU:            1180,
			ClientMTUSingleHop: 1220,
			ClientMTUMultiHop:  1140,
		},
		Servers: []Server{},
		Clients: []Client{},
	}
}

func (n *Network) FindServer(id string) (*Server, int) {
	for i := range n.Servers {
		if n.Servers[i].ID == id {
			return &n.Servers[i], i
		}
	}
	return nil, -1
}

func (s *Server) FindInbound(id string) (*Inbound, int) {
	for i := range s.Inbounds {
		if s.Inbounds[i].ID == id {
			return &s.Inbounds[i], i
		}
	}
	return nil, -1
}

func (s *Server) FindOutbound(id string) (*Outbound, int) {
	for i := range s.Outbounds {
		if s.Outbounds[i].ID == id {
			return &s.Outbounds[i], i
		}
	}
	return nil, -1
}

func (s *Server) FindRoute(id string) (*Route, int) {
	for i := range s.Routes {
		if s.Routes[i].ID == id {
			return &s.Routes[i], i
		}
	}
	return nil, -1
}

func (n *Network) FindClient(id string) (*Client, int) {
	for i := range n.Clients {
		if n.Clients[i].ID == id {
			return &n.Clients[i], i
		}
	}
	return nil, -1
}

// IncomingLinksToInbound returns all server_link outbounds across the network
// pointing to (serverID, inboundID), deterministically sorted by (FromServerID, Outbound.ID).
func (n *Network) IncomingLinksToInbound(serverID, inboundID string) []IncomingLink {
	var links []IncomingLink
	for _, srv := range n.Servers {
		for _, ob := range srv.Outbounds {
			if ob.Kind == OutboundKindServerLink &&
				ob.TargetServerID == serverID &&
				ob.TargetInboundID == inboundID {
				links = append(links, IncomingLink{
					FromServerID: srv.ID,
					Outbound:     ob,
				})
			}
		}
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].FromServerID != links[j].FromServerID {
			return links[i].FromServerID < links[j].FromServerID
		}
		return links[i].Outbound.ID < links[j].Outbound.ID
	})
	return links
}

// ActiveClientsForInbound returns non-revoked clients bound to (serverID, inboundID),
// deterministically sorted by Client.ID.
func (n *Network) ActiveClientsForInbound(serverID, inboundID string) []Client {
	var out []Client
	for _, c := range n.Clients {
		if !c.Revoked && c.ServerID == serverID && c.InboundID == inboundID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// ActiveClientsForProfile returns non-revoked clients bound to (serverID, inboundID)
// matching any of the given profiles, deterministically sorted by Client.ID.
func (n *Network) ActiveClientsForProfile(serverID, inboundID string, profiles []string) []Client {
	set := make(map[string]struct{}, len(profiles))
	for _, p := range profiles {
		set[p] = struct{}{}
	}
	var out []Client
	for _, c := range n.Clients {
		if !c.Revoked && c.ServerID == serverID && c.InboundID == inboundID {
			if _, ok := set[c.Profile]; ok {
				out = append(out, c)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// EndpointAddr returns server address with port as host:port (bracketing IPv6 literals).
func (s *Server) EndpointAddr(port int) string {
	return net.JoinHostPort(s.Host, strconv.Itoa(port))
}
