/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

var (
	Version string
)

type Global struct {
	// UDP recovery is independent of quality. Enforce requires explicit scope;
	// off and observe preserve association identity.
	UDPReplyDroughtMode     string   `mapstructure:"udp_reply_drought_mode" default:"off"`
	UDPReplyDroughtGroup    string   `mapstructure:"udp_reply_drought_group"`
	UDPReplyDroughtClient   string   `mapstructure:"udp_reply_drought_client"`
	UDPReplyDroughtContract string   `mapstructure:"udp_reply_drought_contract" default:"unknown"`
	UDPReplyDroughtPeers    []string `mapstructure:"udp_reply_drought_peers"`

	// Passive capture is independent of model and local quality decisions.
	CaptureEnabled        bool   `mapstructure:"capture_enabled" default:"false"`
	CaptureSamplePermille uint16 `mapstructure:"capture_sample_permille" default:"100"`
	CaptureGroup          string `mapstructure:"capture_group"`

	// Laya remains opt-in. Credentials are file paths, never inline secrets.
	LayaEnabled        bool   `mapstructure:"laya_enabled" default:"false"`
	LayaMode           string `mapstructure:"laya_mode" default:"shadow"`
	LayaEndpoint       string `mapstructure:"laya_endpoint"`
	LayaCredentialFile string `mapstructure:"laya_credential_file"`
	LayaCAFile         string `mapstructure:"laya_ca_file"`

	UDPCrossFamilyMaxEntries int    `mapstructure:"udp_cross_family_max_entries" default:"32768"`
	UDPCrossFamilyInet4Range string `mapstructure:"udp_cross_family_inet4_range"`
	UDPCrossFamilyInet6Range string `mapstructure:"udp_cross_family_inet6_range"`
	UDPCrossFamilyPath       string `mapstructure:"udp_cross_family_path"`

	TproxyPort        uint16 `mapstructure:"tproxy_port" default:"12345"`
	TproxyPortProtect bool   `mapstructure:"tproxy_port_protect" default:"true"`
	SoMarkFromDae     uint32 `mapstructure:"so_mark_from_dae"`
	SoMarkFromDaeSet  bool   `mapstructure:"so_mark_from_dae_set"`
	// EgressGuardProofMark is the fwmark bit set on LAN packets whose final
	// routing decision is direct, for egress-guard's prerouting hook. 0 = off.
	EgressGuardProofMark uint32 `mapstructure:"egress_guard_proof_mark" default:"0"`
	LogLevel             string `mapstructure:"log_level" default:"info"`
	// We use DirectTcpCheckUrl to check (tcp)*(ipv4/ipv6) connectivity for direct.
	// DirectTcpCheckUrl string `mapstructure:"direct_tcp_check_url" default:"http://www.qualcomm.cn/generate_204"`
	TcpCheckUrl        []string      `mapstructure:"tcp_check_url" default:"http://cp.cloudflare.com,1.1.1.1,2606:4700:4700::1111"`
	TcpCheckHttpMethod string        `mapstructure:"tcp_check_http_method" default:"HEAD"` // Use 'HEAD' because some server implementations bypass accounting for this kind of traffic.
	UdpCheckDns        []string      `mapstructure:"udp_check_dns" default:"dns.google:53,8.8.8.8,2001:4860:4860::8888"`
	CheckInterval      time.Duration `mapstructure:"check_interval" default:"30s"`
	CheckTolerance     time.Duration `mapstructure:"check_tolerance" default:"0"`
	LanInterface       []string      `mapstructure:"lan_interface"`
	WanInterface       []string      `mapstructure:"wan_interface"`
	AllowInsecure      bool          `mapstructure:"allow_insecure" default:"false"`
	// BlockQuic, when true (default), REJECT-NO-DROP identified QUIC unless
	// the selected node's final chain is unreliable datagram UDP. false keeps
	// the historical "forward QUIC on whatever node was selected" behavior.
	BlockQuic             bool   `mapstructure:"block_quic" default:"true"`
	DialMode              string `mapstructure:"dial_mode" default:"domain"`
	DisableWaitingNetwork bool   `mapstructure:"disable_waiting_network" default:"false"`
	DisableTHP            bool   `mapstructure:"disable_thp" default:"false"`
	// Deprecated: not used as of https://github.com/daeuniverse/dae/pull/912.
	EnableLocalTcpFastRedirect bool `mapstructure:"enable_local_tcp_fast_redirect" default:"false"`
	AutoConfigKernelParameter  bool `mapstructure:"auto_config_kernel_parameter" default:"false"`
	// Deprecated: not used as of https://github.com/daeuniverse/dae/pull/458.
	AutoConfigFirewallRule bool          `mapstructure:"auto_config_firewall_rule" default:"false"`
	SniffingTimeout        time.Duration `mapstructure:"sniffing_timeout" default:"30ms"`
	TlsImplementation      string        `mapstructure:"tls_implementation" default:"tls"`
	UtlsImitate            string        `mapstructure:"utls_imitate" default:"chrome_auto"`
	TlsFragment            bool          `mapstructure:"tls_fragment" default:"false"`
	TlsFragmentLength      string        `mapstructure:"tls_fragment_length" default:"50-100"`
	TlsFragmentInterval    string        `mapstructure:"tls_fragment_interval" default:"10-20"`
	PprofPort              uint16        `mapstructure:"pprof_port" default:"0"`
	// AdminListen is the optional LAN-only HTTP management API (default off).
	// Bind a private address such as 192.168.124.223:2025. Unspecified
	// addresses (0.0.0.0, ::) and port 9090 are rejected so this is never
	// confused with a Clash-compatible API.
	AdminListen string `mapstructure:"admin_listen"`
	// AdminSecret is the Bearer token required by the management API.
	// The API stays disabled when this is empty, even if admin_listen is set.
	AdminSecret string `mapstructure:"admin_secret"`
	// AdminCorsOrigins lists additional exact origins (scheme://host[:port])
	// allowed to call the management API cross-origin. Empty keeps LAN-only defaults.
	AdminCorsOrigins []string `mapstructure:"admin_cors_origins"`
	// AdminWebDir is the optional local directory of static web panel assets
	// served by the admin HTTP server under /web/ (default empty/disabled).
	AdminWebDir string `mapstructure:"admin_web_dir"`
	// AutoSniffPunt injects kernel-space-only sniff-punt lines for
	// device-scoped whitelist shapes (selector && domain -> group with a
	// later selector -> direct/block fallback) so the whitelist still
	// applies when the client's DNS bypasses dae. Requires sniffing to be
	// enabled (sniffing_timeout > 0 and dial_mode != ip).
	AutoSniffPunt       bool          `mapstructure:"auto_sniff_punt" default:"false"`
	Mptcp               bool          `mapstructure:"mptcp" default:"false"`
	BootstrapResolver   string        `mapstructure:"bootstrap_resolver"`
	FallbackResolver    string        `mapstructure:"fallback_resolver" default:"8.8.8.8:53"`
	BandwidthMaxTx      string        `mapstructure:"bandwidth_max_tx" default:"0"`
	BandwidthMaxRx      string        `mapstructure:"bandwidth_max_rx" default:"0"`
	UDPHopInterval      time.Duration `mapstructure:"udphop_interval" default:"30s"`
	BpfConnStateMapSize uint32        `mapstructure:"bpf_conn_state_map_size" default:"65536"`

	// Optional ECMP source-port and IPv6 flow-label optimization for public
	// proxy landing nodes. Disabled by default so operators can opt in.
	EcmpSourcePortOpt   bool   `mapstructure:"ecmp_source_port_opt" default:"false"`
	EcmpSourcePortRange string `mapstructure:"ecmp_source_port_range" default:"20000-29999"`
	EcmpIPv6FlowLabel   bool   `mapstructure:"ecmp_ipv6_flow_label" default:"true"`

	// CrashFailsafePolicy controls kernel datapath behavior when the control
	// plane dies abruptly (SIGKILL/OOM): "direct" (default) continues traffic
	// directly; "block" drops traffic to prevent leaks.
	CrashFailsafePolicy string `mapstructure:"crash_failsafe_policy" default:"direct"`
}

type Utls struct {
	Imitate string `mapstructure:"imitate"`
}

type FunctionOrString any

// ParseFunctionOrString converts a config value that may be either a string or
// a function into a single function without panicking on invalid input.
func ParseFunctionOrString(fs FunctionOrString) (*config_parser.Function, error) {
	switch fs := fs.(type) {
	case string:
		return &config_parser.Function{Name: fs}, nil
	case *config_parser.Function:
		return fs, nil
	case []*config_parser.Function:
		if len(fs) == 1 {
			return fs[0], nil
		}
		return nil, fmt.Errorf("expected exactly 1 function in fallback, got %d", len(fs))
	default:
		return nil, fmt.Errorf("unsupported function-or-string value type: %T", fs)
	}
}

type FunctionListOrString any

// ParseFunctionListOrString converts a config value that may be either a string
// or functions into a function list without panicking on invalid input.
func ParseFunctionListOrString(fs FunctionListOrString) ([]*config_parser.Function, error) {
	switch fs := fs.(type) {
	case string:
		return []*config_parser.Function{{Name: fs}}, nil
	case *config_parser.Function:
		return []*config_parser.Function{fs}, nil
	case []*config_parser.Function:
		return fs, nil
	default:
		return nil, fmt.Errorf("unsupported function-list-or-string value type: %T", fs)
	}
}

type Group struct {
	// Local quality policy does not depend on Laya being enabled.
	QualityMinDownloadBytes      uint64        `mapstructure:"quality_min_download_bytes"`
	QualityRequiredDownloadBytes uint64        `mapstructure:"quality_required_download_bytes"`
	QualityMode                  string        `mapstructure:"quality_mode" default:"off"`
	SevereSpeedRatio             string        `mapstructure:"severe_speed_ratio" default:"0.30"`
	RecoverySpeedRatio           string        `mapstructure:"recovery_speed_ratio" default:"0.60"`
	QualityWindow                time.Duration `mapstructure:"quality_window" default:"15s"`
	SevereSpeedWindows           int           `mapstructure:"severe_speed_windows" default:"3"`
	RecoverySpeedWindows         int           `mapstructure:"recovery_speed_windows" default:"3"`
	QualityEvidenceTTL           time.Duration `mapstructure:"quality_evidence_ttl" default:"2m"`
	SpeedImprovementRatio        string        `mapstructure:"speed_improvement_ratio" default:"1.5"`
	SpeedImprovementBytes        uint64        `mapstructure:"speed_improvement_bytes" default:"262144"`

	// IsolateTransport gives this explicitly routed group a private proxy
	// transport per node. It does not infer realtime traffic from packet size.
	IsolateTransport bool   `mapstructure:"isolate_transport"`
	Name             string `mapstructure:"_"`

	Filter           [][]*config_parser.Function `mapstructure:"filter" repeatable:""`
	FilterAnnotation [][]*config_parser.Param    `mapstructure:"_"`
	Policy           FunctionListOrString        `mapstructure:"policy" required:""`
	// SelectionMembers is emitted by the Mihomo converter for select groups.
	// It is metadata, not a replacement for the ordinary fixed(index) policy;
	// native dae groups leave it empty and retain their historical semantics.
	SelectionMembers []string `mapstructure:"selection_members"`

	TcpCheckUrl        []string      `mapstructure:"tcp_check_url"`
	TcpCheckHttpMethod string        `mapstructure:"tcp_check_http_method"`
	UdpCheckDns        []string      `mapstructure:"udp_check_dns"`
	CheckInterval      time.Duration `mapstructure:"check_interval"`
	CheckTolerance     time.Duration `mapstructure:"check_tolerance"`
	Lazy               bool          `mapstructure:"lazy"`

	// The duration and lazy presence bits preserve the distinction between an
	// omitted Mihomo field and an explicit zero/false value after conversion to
	// dae's config model. They are parser metadata and are never marshalled.
	CheckIntervalSet  bool `mapstructure:"_"`
	CheckToleranceSet bool `mapstructure:"_"`
	LazySet           bool `mapstructure:"_"`
}

// HasHealthCheckOverride reports whether this group explicitly carries one of
// the health-check knobs. Lazy=false is still an explicit option for nested
// graph validation even though it does not enable health checks by itself.
func (g Group) HasHealthCheckOverride() bool {
	return g.TcpCheckUrl != nil ||
		g.TcpCheckHttpMethod != "" ||
		g.UdpCheckDns != nil ||
		g.CheckInterval != 0 ||
		g.CheckIntervalSet ||
		g.CheckTolerance != 0 ||
		g.CheckToleranceSet ||
		g.Lazy || g.LazySet
}

// EnablesHealthCheck reports whether this group has explicit probe settings
// that must run even when its selection policy is fixed. Lazy is only a
// scheduling flag (when to start those probes) and must not invent a health
// layer of its own: Mihomo select groups emit lazy: false without wanting
// another clone+probe loop on every leaf.
func (g Group) EnablesHealthCheck() bool {
	return g.TcpCheckUrl != nil ||
		g.TcpCheckHttpMethod != "" ||
		g.UdpCheckDns != nil ||
		g.CheckInterval != 0 ||
		g.CheckIntervalSet ||
		g.CheckTolerance != 0 ||
		g.CheckToleranceSet
}

type DnsRequestRouting struct {
	Rules    []*config_parser.RoutingRule `mapstructure:"_"`
	Fallback FunctionOrString             `mapstructure:"fallback" required:""`
}
type DnsResponseRouting struct {
	Rules    []*config_parser.RoutingRule `mapstructure:"_"`
	Fallback FunctionOrString             `mapstructure:"fallback" required:""`
}
type DnsRouting struct {
	Request  DnsRequestRouting  `mapstructure:"request"`
	Response DnsResponseRouting `mapstructure:"response"`
}
type KeyableString string

// Dns is intentionally mirrored by cmd.dnsConfigFingerprint for staged reload
// DNS reuse decisions. Only routing-affecting fields are covered by the
// fingerprint; runtime-tunable parameters (OptimisticCache, OptimisticCacheTtl,
// MaxCacheSize) are excluded because they are hot-updated via
// DnsController.UpdateRuntime. Keep the fingerprint in sync with any new
// routing-affecting top-level fields; TestDNSConfigFingerprintCoversAllDnsFields
// guards the contract.
type Dns struct {
	IpVersionPrefer    int             `mapstructure:"ipversion_prefer"`
	FixedDomainTtl     []KeyableString `mapstructure:"fixed_domain_ttl"`
	Upstream           []KeyableString `mapstructure:"upstream"`
	Routing            DnsRouting      `mapstructure:"routing"`
	Bind               string          `mapstructure:"bind"`
	OptimisticCache    bool            `mapstructure:"optimistic_cache" default:"true"`
	OptimisticCacheTtl int             `mapstructure:"optimistic_cache_ttl" default:"60"`
	MaxCacheSize       int             `mapstructure:"max_cache_size" default:"65536"`
	DomainRegistryPath string          `mapstructure:"domain_registry_path"`
	FakeIP             FakeIP          `mapstructure:"fakeip"`
}

type Routing struct {
	Rules []*config_parser.RoutingRule `mapstructure:"_"`
	// UnexpandedRules retains the pre-expansion rules when rule providers are
	// configured so background refreshes and legacy rollback can validate or
	// re-expand without keeping the expanded AST resident on active configs.
	UnexpandedRules []*config_parser.RoutingRule `mapstructure:"-"`
	Fallback        FunctionOrString             `mapstructure:"fallback" default:"direct"`
}

type Config struct {
	Global       Global          `mapstructure:"global" required:"" desc:"GlobalDesc"`
	Subscription []KeyableString `mapstructure:"subscription"`
	RuleProvider []RuleProvider  `mapstructure:"rule_provider"`
	Mihomo       Mihomo          `mapstructure:"mihomo"`
	Geodata      Geodata         `mapstructure:"geodata"`
	Node         []KeyableString `mapstructure:"node"`
	Group        []Group         `mapstructure:"group" desc:"GroupDesc"`
	Inbound      []Inbound       `mapstructure:"inbound" desc:"InboundDesc"`
	Routing      Routing         `mapstructure:"routing" required:""`
	Dns          Dns             `mapstructure:"dns" desc:"DnsDesc"`
}

func sectionHasParam(section *config_parser.Section, key string) bool {
	for _, item := range section.Items {
		param, ok := item.Value.(*config_parser.Param)
		if !ok {
			continue
		}
		if param.Key == key {
			return true
		}
	}
	return false
}

// New params from sections. This func assumes merging (section "include") and deduplication for section names has been executed.
func New(sections []*config_parser.Section) (conf *Config, err error) {
	// Set up name to section for further use.
	type Section struct {
		Val    *config_parser.Section
		Parsed bool
	}
	nameToSection := make(map[string]*Section)
	for _, section := range sections {
		nameToSection[section.Name] = &Section{Val: section}
	}

	conf = &Config{}
	if _, present := nameToSection["dns"]; !present {
		// Apply the same defaults as dns {}, preserving explicit zeroes.
		nameToSection["dns"] = &Section{Val: &config_parser.Section{Name: "dns"}}
	}
	for _, spec := range configSectionSpecs {
		if spec.required {
			if _, ok := nameToSection[spec.name]; !ok {
				return nil, fmt.Errorf("section %v is required but not provided", spec.name)
			}
		}
	}

	for _, spec := range configSectionSpecs {
		section, ok := nameToSection[spec.name]
		if !ok {
			continue
		}
		if err := decodeConfigSection(conf, spec.name, section.Val); err != nil {
			return nil, fmt.Errorf("failed to parse \"%v\": %w", spec.name, err)
		}
		section.Parsed = true
	}

	// Report unknown. Not "unused" because we assume section name deduplication has been executed before this func.
	for name, section := range nameToSection {
		if section.Val.Name == "include" {
			continue
		}
		if !section.Parsed {
			return nil, fmt.Errorf("unknown section: %v", name)
		}
	}

	// Apply config patches.
	for _, patch := range patches {
		if err = patch(conf); err != nil {
			return nil, err
		}
	}
	if _, _, err := conf.Global.UDPCrossFamilyPrefixes(conf.Dns.FakeIP); err != nil {
		return nil, err
	}
	if canonicalOrigins, err := ValidateAdminCorsOrigins(conf.Global.AdminCorsOrigins); err != nil {
		return nil, err
	} else {
		conf.Global.AdminCorsOrigins = canonicalOrigins
	}
	if cleanWebDir, err := ValidateAdminWebDir(conf.Global.AdminWebDir); err != nil {
		return nil, err
	} else {
		conf.Global.AdminWebDir = cleanWebDir
	}
	return conf, nil
}
