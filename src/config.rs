use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Duration,
};

use anyhow::{bail, Context};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;

fn default_listen() -> String {
    "0.0.0.0:8080".to_owned()
}

fn default_docker_socket() -> String {
    "http://169.254.254.2:2375".to_owned()
}

fn default_network() -> String {
    "vpn-egress".to_owned()
}

fn default_subnet() -> Ipv4Net {
    "172.30.0.0/24".parse().expect("static subnet is valid")
}

fn default_gateway_ip() -> Ipv4Addr {
    Ipv4Addr::new(172, 30, 0, 2)
}

fn default_ipv6_subnet() -> Ipv6Net {
    "fd30:172:30::/64"
        .parse()
        .expect("valid default IPv6 subnet")
}

fn default_ipv6_gateway_ip() -> Ipv6Addr {
    "fd30:172:30::2"
        .parse()
        .expect("valid default IPv6 gateway")
}

fn default_bridge() -> String {
    "br-vpn-egress".to_owned()
}

fn default_table() -> u32 {
    200
}

fn default_tunnel() -> String {
    "wg0".to_owned()
}

fn default_wg_config() -> String {
    "/run/secrets/wg0.conf".to_owned()
}

fn default_port_forward_gateway() -> Ipv4Addr {
    Ipv4Addr::new(10, 2, 0, 1)
}

fn default_refresh_seconds() -> u64 {
    45
}

fn default_lifetime_seconds() -> u32 {
    60
}

fn default_dns_listen() -> String {
    "172.30.0.2:53".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_dns_timeout_ms() -> u64 {
    2_000
}

fn default_dns_concurrency() -> usize {
    512
}

fn default_dns_udp_attempts() -> u32 {
    2
}

fn default_dns_failure_threshold() -> u32 {
    3
}

fn default_dns_success_threshold() -> u32 {
    2
}

fn default_probe_url() -> String {
    "http://172.30.0.5:8081/status".to_owned()
}

fn default_external_probe_enabled() -> bool {
    false
}

fn default_external_probe_instance_id() -> String {
    "egressy".to_owned()
}

fn default_external_probe_interval_seconds() -> u64 {
    10
}

fn default_external_probe_timeout_seconds() -> u64 {
    5
}

fn default_history_path() -> String {
    "/var/lib/egressy/egressy.sqlite3".to_owned()
}

fn default_history_retention_days() -> u32 {
    365
}

fn default_history_bucket_seconds() -> u64 {
    60
}

fn default_history_writer_capacity() -> usize {
    1_024
}

fn default_otel_timeout_seconds() -> u64 {
    10
}

fn default_otel_service_name() -> String {
    "egressy".to_owned()
}

fn default_vpn_server_probe_interval_seconds() -> u64 {
    30
}

fn default_vpn_server_probe_timeout_ms() -> u64 {
    1_500
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_docker_socket")]
    pub docker_socket: String,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub wireguard: WireGuardConfig,
    #[serde(default)]
    pub port_forwarding: PortForwardingConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default)]
    pub external_probe: ExternalProbeConfig,
    #[serde(default)]
    pub validation: ValidationConfig,
    #[serde(default)]
    pub persistence: PersistenceConfig,
    #[serde(default)]
    pub otel: OtelConfig,
    #[serde(default)]
    pub vpn_server: VpnServerConfig,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub reconcile: ReconcileConfig,
    #[serde(default)]
    pub kubernetes: KubernetesConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub name: String,
    pub subnet: Ipv4Net,
    pub gateway_ip: Ipv4Addr,
    pub host_bridge: String,
    pub route_table: u32,
    pub ipv6: Ipv6Config,
    /// The gateway's own shared-bridge identity, for a gateway that is not a
    /// Docker container (a Kubernetes pod attached by Multus). A Docker
    /// container that also holds `gateway_ip` is then a conflict.
    pub gateway_isolation: Option<crate::isolation::GatewayIsolationConfig>,
}

impl NetworkConfig {
    /// The IPv6 enrollment settings, when IPv6 routing is switched on.
    pub fn ipv6_routing(&self) -> Option<&Ipv6Config> {
        self.ipv6.enabled.then_some(&self.ipv6)
    }
}

/// IPv6 enrollment. Off by default: enrolled IPv6 is then rejected outright, on
/// both the host and the gateway, rather than routed.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ipv6Config {
    pub enabled: bool,
    pub subnet: Ipv6Net,
    pub gateway_ip: Ipv6Addr,
}

impl Default for Ipv6Config {
    fn default() -> Self {
        Self {
            enabled: false,
            subnet: default_ipv6_subnet(),
            gateway_ip: default_ipv6_gateway_ip(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            name: default_network(),
            subnet: default_subnet(),
            gateway_ip: default_gateway_ip(),
            host_bridge: default_bridge(),
            route_table: default_table(),
            ipv6: Ipv6Config::default(),
            gateway_isolation: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireGuardConfig {
    pub interface: String,
    pub source: ProfileSource,
    pub config_path: Option<String>,
    pub config_base64_path: Option<String>,
    pub manage: bool,
    pub profile_database_path: String,
    pub storage_key_path: Option<String>,
    pub admin_token_path: Option<String>,
    pub trusted_origins: Vec<String>,
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            interface: default_tunnel(),
            source: ProfileSource::Mounted,
            config_path: Some(default_wg_config()),
            config_base64_path: None,
            manage: true,
            profile_database_path: "/var/lib/egressy/profiles.sqlite3".to_owned(),
            storage_key_path: None,
            admin_token_path: None,
            trusted_origins: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    #[default]
    Mounted,
    GuiManaged,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PortForwardingBackend {
    #[default]
    Disabled,
    NatPmp,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortForwardingConfig {
    pub backend: PortForwardingBackend,
    pub gateway: Ipv4Addr,
    pub refresh_seconds: u64,
    pub lifetime_seconds: u32,
    pub max_leases: usize,
    pub primary_usage_id: Option<String>,
}

impl Default for PortForwardingConfig {
    fn default() -> Self {
        Self {
            backend: PortForwardingBackend::Disabled,
            gateway: default_port_forward_gateway(),
            refresh_seconds: default_refresh_seconds(),
            lifetime_seconds: default_lifetime_seconds(),
            max_leases: 5,
            primary_usage_id: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen: String,
    pub upstream: DnsUpstreamConfig,
    pub timeout_ms: u64,
    pub max_concurrent_queries: usize,
    /// A fixed per-client ceiling, so one client cannot consume the whole
    /// global budget and deny service to every other enrolled client.
    ///
    /// Unset by default, in which case each client's bound is derived from the
    /// global budget and the number of clients using the forwarder. A fixed
    /// value cannot express a share: set against a global budget it does not
    /// know, it either caps a single-tenant gateway far below its configured
    /// capacity or fails to bound anything on a crowded one.
    pub max_concurrent_queries_per_client: Option<usize>,
    pub udp_attempts: u32,
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub local_zones: LocalZonesConfig,
    pub cache: DnsCacheConfig,
}

/// Bounded cache of upstream responses, expiring on the answer's own TTL.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsCacheConfig {
    pub enabled: bool,
    pub capacity: usize,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: 4_096,
        }
    }
}

/// Answering enrolled-bridge container names from Docker discovery instead of
/// forwarding them to the provider resolver. Off by default: it changes what
/// the forwarder answers, so it is opt-in.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalZonesConfig {
    pub enabled: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_dns_listen(),
            upstream: DnsUpstreamConfig::default(),
            timeout_ms: default_dns_timeout_ms(),
            local_zones: LocalZonesConfig::default(),
            cache: DnsCacheConfig::default(),
            max_concurrent_queries: default_dns_concurrency(),
            max_concurrent_queries_per_client: None,
            udp_attempts: default_dns_udp_attempts(),
            failure_threshold: default_dns_failure_threshold(),
            success_threshold: default_dns_success_threshold(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DnsUpstreamSource {
    #[default]
    Profile,
    Explicit,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsUpstreamConfig {
    pub source: DnsUpstreamSource,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub url: String,
    pub interval_seconds: u64,
    pub token_path: Option<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: default_probe_url(),
            interval_seconds: 30,
            token_path: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValidationConfig {
    pub identity: IdentityValidationConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityValidationConfig {
    pub enabled: bool,
    pub url: String,
    pub matcher: IdentityMatcher,
}

impl Default for IdentityValidationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            matcher: IdentityMatcher::PlainTextContains {
                value: String::new(),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IdentityMatcher {
    PlainTextContains { value: String },
    JsonStringContains { fields: Vec<String>, value: String },
    JsonBoolean { field: String, value: bool },
}

impl IdentityMatcher {
    pub fn expected_value(&self) -> String {
        match self {
            Self::PlainTextContains { value } | Self::JsonStringContains { value, .. } => {
                value.clone()
            }
            Self::JsonBoolean { value, .. } => value.to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExternalProbeConfig {
    pub enabled: bool,
    pub instance_id: String,
    pub url: String,
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub token_path: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PersistenceConfig {
    pub enabled: bool,
    pub path: String,
    pub retention_days: u32,
    pub bucket_seconds: u64,
    pub writer_capacity: usize,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: default_history_path(),
            retention_days: default_history_retention_days(),
            bucket_seconds: default_history_bucket_seconds(),
            writer_capacity: default_history_writer_capacity(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OtelConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub protocol: String,
    pub timeout_seconds: u64,
    pub service_name: String,
    pub headers_path: Option<String>,
    pub insecure: bool,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            protocol: "http/protobuf".to_owned(),
            timeout_seconds: default_otel_timeout_seconds(),
            service_name: default_otel_service_name(),
            headers_path: None,
            insecure: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VpnServerConfig {
    pub latency_probe_enabled: bool,
    pub interval_seconds: u64,
    pub timeout_ms: u64,
}

impl Default for VpnServerConfig {
    fn default() -> Self {
        Self {
            latency_probe_enabled: true,
            interval_seconds: default_vpn_server_probe_interval_seconds(),
            timeout_ms: default_vpn_server_probe_timeout_ms(),
        }
    }
}

impl Default for ExternalProbeConfig {
    fn default() -> Self {
        Self {
            enabled: default_external_probe_enabled(),
            instance_id: default_external_probe_instance_id(),
            url: String::new(),
            interval_seconds: default_external_probe_interval_seconds(),
            timeout_seconds: default_external_probe_timeout_seconds(),
            token_path: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryConfig {
    pub enabled: bool,
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub maximum_backoff_seconds: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 3,
            success_threshold: 2,
            maximum_backoff_seconds: 300,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReconcileConfig {
    pub interval_seconds: u64,
    pub apply_gateway_firewall: bool,
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            interval_seconds: 5,
            apply_gateway_firewall: default_true(),
        }
    }
}

/// Optional read-only discovery of Kubernetes pods attached to the enrolled
/// bridge through a Multus network attachment. Off by default.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum NetworkAttachmentConfig {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KubernetesConfig {
    pub enabled: bool,
    /// The node whose pods are listed (`spec.nodeName` field selector).
    pub node_name: String,
    /// The Multus attachment or attachments, as `namespace/name`, whose
    /// entries in the pod's `k8s.v1.cni.cncf.io/network-status` annotation
    /// carry its address. A pod is only ever matched against an attachment in
    /// its own namespace. A string remains accepted for compatibility.
    pub network_attachment: Option<NetworkAttachmentConfig>,
    /// Compatibility alias for configurations that used the plural key.
    pub network_attachments: Option<Vec<String>>,
    /// The only namespaces whose pods are listed. Required: a pod's own
    /// annotations decide its enrolment, so only trusted namespaces may
    /// carry them. Usually just the attachment's namespace.
    pub namespaces: Vec<String>,
    /// The static IPAM range pods are given. Must sit inside `network.subnet`
    /// and exclude the bridge and gateway addresses. Every source address in
    /// it must belong to a discovered pod, or the host agent drops it.
    pub address_range: Option<Ipv4Net>,
    /// Pods that keep a static address outside `address_range` (for example
    /// the probe) but still need an isolation identity. A pod outside the
    /// range is an isolation candidate only when its namespace, its
    /// `egressy.isolation-id` annotation and its address all match one entry.
    pub isolation_static_clients: Vec<IsolationStaticClient>,
    /// API server URL. Empty means in-cluster (`KUBERNETES_SERVICE_HOST`).
    pub api_url: Option<String>,
    pub token_path: String,
    pub ca_path: String,
    pub timeout_seconds: u64,
    /// How long the last good pod listing is kept while the API server is
    /// unreachable. Past this every pod is dropped, which fails closed.
    pub max_stale_seconds: u64,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_name: String::new(),
            network_attachment: None,
            network_attachments: None,
            namespaces: Vec::new(),
            address_range: None,
            isolation_static_clients: Vec::new(),
            api_url: None,
            token_path: "/var/run/secrets/kubernetes.io/serviceaccount/token".to_owned(),
            ca_path: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".to_owned(),
            timeout_seconds: 10,
            max_stale_seconds: 300,
        }
    }
}

/// One pod allowed an isolation identity at a static address outside
/// `kubernetes.address_range`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolationStaticClient {
    pub namespace: String,
    pub isolation_id: String,
    pub address: Ipv4Addr,
}

/// The single attachment used when neither configuration key is set.
pub const DEFAULT_NETWORK_ATTACHMENT: &str = "personal-arr/vpn-egress";

impl KubernetesConfig {
    /// The effective attachments: the list form when set, otherwise the
    /// legacy single key, otherwise the built-in default.
    pub fn attachments(&self) -> Vec<String> {
        match (&self.network_attachment, &self.network_attachments) {
            (Some(NetworkAttachmentConfig::Single(attachment)), None) => vec![attachment.clone()],
            (Some(NetworkAttachmentConfig::Multiple(attachments)), None) => attachments.clone(),
            (None, Some(attachments)) => attachments.clone(),
            (None, None) => vec![DEFAULT_NETWORK_ATTACHMENT.to_owned()],
            (Some(_), Some(attachments)) => attachments.clone(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path)?;
        let mut config: Self = serde_yaml::from_str(&raw).context("parsing YAML")?;
        config.apply_otel_environment()?;
        Ok(config)
    }

    fn apply_otel_environment(&mut self) -> anyhow::Result<()> {
        if let Some(value) = env_var("EGRESSY_OTEL_ENABLED") {
            self.otel.enabled = parse_env_bool("EGRESSY_OTEL_ENABLED", &value)?;
        }
        if let Some(value) = env_var("OTEL_EXPORTER_OTLP_ENDPOINT") {
            self.otel.endpoint = value;
        }
        if let Some(value) = env_var("OTEL_EXPORTER_OTLP_PROTOCOL") {
            self.otel.protocol = value;
        }
        if let Some(value) = env_var("OTEL_EXPORTER_OTLP_TIMEOUT") {
            self.otel.timeout_seconds = parse_otel_timeout(&value)?;
        }
        if let Some(value) = env_var("OTEL_SERVICE_NAME") {
            self.otel.service_name = value;
        }
        if let Some(value) = env_var("EGRESSY_OTEL_HEADERS_PATH") {
            self.otel.headers_path = (!value.is_empty()).then_some(value);
        }
        if let Some(value) = env_var("EGRESSY_OTEL_INSECURE") {
            self.otel.insecure = parse_env_bool("EGRESSY_OTEL_INSECURE", &value)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !(self.docker_socket.starts_with("http://")
            || self.docker_socket.starts_with("tcp://")
            || self.docker_socket.starts_with("unix://")
            || self.docker_socket.starts_with('/'))
        {
            bail!("docker_socket must be an http:// proxy endpoint or Unix socket path");
        }
        if !self.network.subnet.contains(&self.network.gateway_ip) {
            bail!("network.gateway_ip must be inside network.subnet");
        }
        if let Some(gateway) = &self.network.gateway_isolation {
            if !crate::isolation::valid_identity(&gateway.id) {
                bail!("network.gateway_isolation.id is not a valid isolation identity");
            }
            if gateway
                .mac
                .as_deref()
                .is_some_and(|mac| crate::isolation::normalize_mac(mac).is_none())
            {
                bail!("network.gateway_isolation.mac is not a unicast MAC address");
            }
        }
        if self.network.gateway_ip == self.network.subnet.network()
            || self.network.gateway_ip == self.network.subnet.broadcast()
        {
            bail!("network.gateway_ip cannot be the network or broadcast address");
        }
        if self.network.route_table == 0 || self.network.route_table == 253 {
            bail!("network.route_table must be a dedicated non-zero policy table");
        }
        if let Some(ipv6) = self.network.ipv6_routing() {
            if !ipv6.subnet.contains(&ipv6.gateway_ip) {
                bail!("network.ipv6.gateway_ip must be inside network.ipv6.subnet");
            }
            if ipv6.gateway_ip == ipv6.subnet.network() {
                bail!("network.ipv6.gateway_ip cannot be the subnet-router address");
            }
            if ipv6.subnet.prefix_len() > 120 {
                bail!("network.ipv6.subnet must be /120 or shorter");
            }
            if ipv6.gateway_ip.is_multicast()
                || ipv6.gateway_ip.is_loopback()
                || ipv6.gateway_ip.is_unspecified()
                || ipv6.gateway_ip.is_unicast_link_local()
            {
                bail!("network.ipv6.gateway_ip must be a routable unicast address");
            }
        }
        if self.port_forwarding.backend == PortForwardingBackend::NatPmp {
            if self.port_forwarding.refresh_seconds == 0 {
                bail!("port_forwarding.refresh_seconds must be greater than zero");
            }
            if self.port_forwarding.refresh_seconds
                >= u64::from(self.port_forwarding.lifetime_seconds)
            {
                bail!("port_forwarding.refresh_seconds must be shorter than port_forwarding.lifetime_seconds");
            }
        }
        if self.port_forwarding.max_leases == 0 || self.port_forwarding.max_leases > 5 {
            bail!("port_forwarding.max_leases must be between 1 and 5");
        }
        if self
            .port_forwarding
            .primary_usage_id
            .as_deref()
            .is_some_and(|usage_id| usage_id.trim().is_empty())
        {
            bail!("port_forwarding.primary_usage_id must not be empty");
        }
        if self.reconcile.interval_seconds == 0 {
            bail!("reconcile.interval_seconds must be greater than zero");
        }
        if !self.reconcile.apply_gateway_firewall {
            bail!(
                "reconcile.apply_gateway_firewall=false is unsafe: Egressy must own the fail-closed gateway firewall"
            );
        }
        if self.dns.timeout_ms == 0
            || self.dns.max_concurrent_queries == 0
            || matches!(self.dns.max_concurrent_queries_per_client, Some(0))
            || self.dns.udp_attempts == 0
            || self.dns.failure_threshold == 0
            || self.dns.success_threshold == 0
        {
            bail!("dns timeout, concurrency, attempts, and thresholds must be greater than zero");
        }
        if self.recovery.failure_threshold == 0 || self.recovery.success_threshold == 0 {
            bail!("recovery thresholds must be greater than zero");
        }
        if self.probe.enabled {
            reqwest::Url::parse(&self.probe.url).context("invalid probe.url")?;
            if self.probe.interval_seconds == 0 {
                bail!("probe.interval_seconds must be greater than zero");
            }
        }
        if self.external_probe.enabled {
            let url = reqwest::Url::parse(&self.external_probe.url)
                .context("invalid external_probe.url")?;
            if url.scheme() != "https" {
                bail!("external_probe.url must use https");
            }
            let host = url
                .host_str()
                .context("external_probe.url must include a hostname")?;
            if host.parse::<IpAddr>().is_ok() {
                bail!("external_probe.url must use a DNS hostname, not a raw IP");
            }
            if host.ends_with(".ts.net") {
                bail!("external_probe.url must not use a Tailscale hostname");
            }
            if self.external_probe.instance_id.trim().is_empty() {
                bail!("external_probe.instance_id must not be empty");
            }
            if self.external_probe.interval_seconds == 0 {
                bail!("external_probe.interval_seconds must be greater than zero");
            }
            if self.external_probe.timeout_seconds == 0 {
                bail!("external_probe.timeout_seconds must be greater than zero");
            }
            if self.external_probe.timeout_seconds >= self.external_probe.interval_seconds {
                bail!(
                    "external_probe.timeout_seconds must be shorter than external_probe.interval_seconds"
                );
            }
            if self.port_forwarding.backend == PortForwardingBackend::NatPmp
                && self
                    .external_probe
                    .interval_seconds
                    .saturating_add(self.external_probe.timeout_seconds)
                    .saturating_add(self.probe.interval_seconds)
                    >= self.port_forwarding.refresh_seconds
            {
                bail!(
                    "external probe interval, timeout, and daemon poll interval must total less than port_forwarding.refresh_seconds"
                );
            }
        }
        if self.kubernetes.enabled {
            self.validate_kubernetes()?;
        }
        if self.validation.identity.enabled {
            let url = reqwest::Url::parse(&self.validation.identity.url)
                .context("invalid validation.identity.url")?;
            if url.scheme() != "https" || url.host_str().is_none() {
                bail!("validation.identity.url must be an HTTPS URL with a hostname");
            }
            const FIELDS: &[&str] = &["asn_org", "as_name", "org", "mullvad_exit_ip"];
            match &self.validation.identity.matcher {
                IdentityMatcher::PlainTextContains { value } => validate_match_value(value)?,
                IdentityMatcher::JsonStringContains { fields, value } => {
                    validate_match_value(value)?;
                    if fields.is_empty()
                        || fields.len() > 8
                        || fields.iter().any(|field| !FIELDS.contains(&field.as_str()))
                    {
                        bail!("validation identity JSON fields must use the bounded allowlist");
                    }
                }
                IdentityMatcher::JsonBoolean { field, .. } if !FIELDS.contains(&field.as_str()) => {
                    bail!("validation identity JSON boolean field must use the bounded allowlist");
                }
                IdentityMatcher::JsonBoolean { .. } => {}
            }
        }
        if self.persistence.enabled {
            if self.persistence.path.trim().is_empty() {
                bail!("persistence.path must not be empty when persistence is enabled");
            }
            if self.persistence.retention_days == 0 {
                bail!("persistence.retention_days must be greater than zero");
            }
            if self.persistence.bucket_seconds == 0 || 86_400 % self.persistence.bucket_seconds != 0
            {
                bail!("persistence.bucket_seconds must be a non-zero divisor of 86400");
            }
            if self.persistence.writer_capacity < 16 {
                bail!("persistence.writer_capacity must be at least 16");
            }
        }
        if self.otel.enabled {
            let endpoint = reqwest::Url::parse(&self.otel.endpoint)
                .context("OTEL_EXPORTER_OTLP_ENDPOINT must be a valid URL when OTEL is enabled")?;
            if self.otel.protocol != "http/protobuf" {
                bail!("OTEL_EXPORTER_OTLP_PROTOCOL currently supports only http/protobuf");
            }
            if endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && self.otel.insecure)
            {
                bail!("OTEL endpoint must use https unless EGRESSY_OTEL_INSECURE=true");
            }
            if endpoint.host_str().is_none() {
                bail!("OTEL endpoint must include a hostname");
            }
            if self.otel.timeout_seconds == 0 || self.otel.timeout_seconds > 60 {
                bail!("OTEL timeout must be between 1 and 60 seconds");
            }
            if self.otel.service_name.is_empty()
                || self.otel.service_name.len() > 64
                || !self.otel.service_name.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
                })
            {
                bail!("OTEL service name must be 1-64 safe ASCII characters");
            }
            if let Some(path) = &self.otel.headers_path {
                let metadata = fs::metadata(path)
                    .with_context(|| "reading protected OTEL headers file metadata")?;
                if !metadata.is_file() || metadata.len() > 16_384 {
                    bail!("OTEL headers path must be a regular file no larger than 16 KiB");
                }
            }
        }
        if self.vpn_server.interval_seconds == 0
            || self.vpn_server.timeout_ms == 0
            || self.vpn_server.timeout_ms >= self.vpn_server.interval_seconds * 1_000
        {
            bail!("vpn_server timeout must be non-zero and shorter than its interval");
        }
        for value in [
            &self.network.name,
            &self.network.host_bridge,
            &self.wireguard.interface,
        ] {
            if value.is_empty()
                || !value
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || "-_.".contains(character))
            {
                bail!("network and interface names may only contain ASCII letters, digits, -, _, and .");
            }
        }
        self.listen
            .parse::<std::net::SocketAddr>()
            .context("invalid listen address")?;
        self.dns
            .listen
            .parse::<std::net::SocketAddr>()
            .context("invalid dns.listen")?;
        if self.dns.enabled && self.dns.upstream.source == DnsUpstreamSource::Explicit {
            if self.dns.upstream.addresses.is_empty() {
                bail!("dns.upstream.addresses must not be empty for an explicit upstream");
            }
            for address in &self.dns.upstream.addresses {
                address
                    .parse::<std::net::SocketAddr>()
                    .context("invalid dns.upstream.addresses entry")?;
            }
        }
        if self.wireguard.source == ProfileSource::Mounted
            && self.wireguard.config_path.is_some()
            && self.wireguard.config_base64_path.is_some()
        {
            bail!(
                "wireguard mounted source must select config_path or config_base64_path, not both"
            );
        }
        if self.wireguard.source == ProfileSource::GuiManaged {
            if self.wireguard.profile_database_path.trim().is_empty() {
                bail!("wireguard.profile_database_path must not be empty");
            }
            if self.wireguard.config_base64_path.is_some() {
                bail!("wireguard.config_base64_path is only valid for mounted source");
            }
        }
        for origin in &self.wireguard.trusted_origins {
            let url =
                reqwest::Url::parse(origin).context("invalid wireguard.trusted_origins entry")?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                bail!("wireguard.trusted_origins entries must be HTTP(S) origins");
            }
        }
        Ok(())
    }

    pub fn reconcile_interval(&self) -> Duration {
        Duration::from_secs(self.reconcile.interval_seconds)
    }
}

impl Config {
    fn validate_kubernetes(&self) -> anyhow::Result<()> {
        let kubernetes = &self.kubernetes;
        if kubernetes.node_name.trim().is_empty() {
            bail!("kubernetes.node_name must name the node whose pods are discovered");
        }
        if kubernetes.network_attachment.is_some() && kubernetes.network_attachments.is_some() {
            bail!(
            "kubernetes.network_attachment and kubernetes.network_attachments are mutually exclusive; set only network_attachment"
            );
        }
        if kubernetes.namespaces.is_empty() {
            bail!(
                "kubernetes.namespaces must list the trusted namespaces whose pods are discovered"
            );
        }
        for namespace in &kubernetes.namespaces {
            if !valid_namespace(namespace) {
                bail!("kubernetes.namespaces entry {namespace:?} is not a valid namespace name");
            }
        }
        let attachments = kubernetes.attachments();
        if attachments.is_empty() {
            bail!("kubernetes.network_attachment must list at least one namespace/name attachment");
        }
        for attachment in &attachments {
            let namespace = match attachment.split_once('/') {
                Some((namespace, name)) if valid_namespace(namespace) && !name.is_empty() => {
                    namespace
                }
                _ => bail!("kubernetes network attachment {attachment:?} must be namespace/name"),
            };
            if !kubernetes
                .namespaces
                .iter()
                .any(|trusted| trusted == namespace)
            {
                bail!(
                    "kubernetes network attachment {attachment:?} is in namespace {namespace:?}, which is not in kubernetes.namespaces"
                );
            }
        }
        let range = kubernetes
            .address_range
            .context("kubernetes.address_range is required when kubernetes.enabled")?;
        let subnet = self.network.subnet;
        if range.prefix_len() < subnet.prefix_len() || !subnet.contains(&range.network()) {
            bail!("kubernetes.address_range must sit inside network.subnet");
        }
        let bridge_gateway = subnet.hosts().next();
        if range.contains(&self.network.gateway_ip)
            || bridge_gateway.is_some_and(|address| range.contains(&address))
        {
            bail!("kubernetes.address_range must exclude the bridge and gateway addresses");
        }
        let mut static_addresses = std::collections::BTreeSet::new();
        let mut static_ids = std::collections::BTreeSet::new();
        for entry in &kubernetes.isolation_static_clients {
            let address = entry.address;
            if !kubernetes.namespaces.contains(&entry.namespace) {
                bail!(
                    "kubernetes.isolation_static_clients entry {address}: namespace {:?} is not in kubernetes.namespaces",
                    entry.namespace
                );
            }
            if !crate::isolation::valid_identity(&entry.isolation_id) {
                bail!(
                    "kubernetes.isolation_static_clients entry {address}: isolation_id {:?} is not a valid identity",
                    entry.isolation_id
                );
            }
            if !subnet.contains(&address)
                || address == subnet.network()
                || address == subnet.broadcast()
            {
                bail!(
                    "kubernetes.isolation_static_clients entry {address} must be a host address inside network.subnet"
                );
            }
            if address == self.network.gateway_ip || Some(address) == bridge_gateway {
                bail!(
                    "kubernetes.isolation_static_clients entry {address} must not be the bridge or gateway address"
                );
            }
            if range.contains(&address) {
                bail!(
                    "kubernetes.isolation_static_clients entry {address} is inside kubernetes.address_range, which is discovered without an entry"
                );
            }
            if !static_addresses.insert(address) {
                bail!("kubernetes.isolation_static_clients lists address {address} more than once");
            }
            if !static_ids.insert((&entry.namespace, &entry.isolation_id)) {
                bail!(
                    "kubernetes.isolation_static_clients lists isolation_id {:?} in namespace {:?} more than once",
                    entry.isolation_id,
                    entry.namespace
                );
            }
        }
        if let Some(url) = &kubernetes.api_url {
            let url = reqwest::Url::parse(url).context("invalid kubernetes.api_url")?;
            if url.scheme() != "https" {
                bail!("kubernetes.api_url must use https");
            }
        }
        if kubernetes.token_path.trim().is_empty() || kubernetes.ca_path.trim().is_empty() {
            bail!("kubernetes.token_path and kubernetes.ca_path must not be empty");
        }
        if kubernetes.timeout_seconds == 0 || kubernetes.timeout_seconds > 60 {
            bail!("kubernetes.timeout_seconds must be between 1 and 60");
        }
        if kubernetes.max_stale_seconds == 0 || kubernetes.max_stale_seconds > 3600 {
            bail!("kubernetes.max_stale_seconds must be between 1 and 3600");
        }
        Ok(())
    }
}

/// An RFC 1123 label, as Kubernetes requires of namespace names. It is
/// placed in an API path, so nothing else gets through.
fn valid_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
        && !value.starts_with('-')
        && !value.ends_with('-')
}

fn validate_match_value(value: &str) -> anyhow::Result<()> {
    if value.trim().is_empty() || value.len() > 128 {
        bail!("validation identity match values must contain 1-128 characters");
    }
    Ok(())
}

fn env_var(name: &str) -> Option<String> {
    env::var_os(name).map(|value| value.to_string_lossy().into_owned())
}

fn parse_env_bool(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        _ => bail!("{name} must be true or false"),
    }
}

fn parse_otel_timeout(value: &str) -> anyhow::Result<u64> {
    let trimmed = value.trim();
    let seconds = if let Some(milliseconds) = trimmed.strip_suffix("ms") {
        milliseconds
            .parse::<u64>()
            .map(|value| value.div_ceil(1_000))
    } else if let Some(seconds) = trimmed.strip_suffix('s') {
        seconds.parse::<u64>()
    } else {
        // The OpenTelemetry environment-variable specification defines bare
        // timeout integers as milliseconds. Accept explicit suffixes as a
        // convenience for Compose users, but keep the standard form exact.
        trimmed.parse::<u64>().map(|value| value.div_ceil(1_000))
    }
    .context("OTEL_EXPORTER_OTLP_TIMEOUT must be milliseconds, Ns, or Nms")?;
    Ok(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn gateway_isolation_is_absent_by_default_and_checked_when_present() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(config.network.gateway_isolation.is_none());

        let config: Config = serde_yaml::from_str(
            "network:\n  gateway_isolation:\n    id: gateway\n    accept: qbit\n    mac: 0A:58:AC:1E:00:02\n",
        )
        .unwrap();
        config.validate().unwrap();
        let gateway = config.network.gateway_isolation.unwrap();
        assert_eq!(gateway.id, "gateway");
        assert_eq!(gateway.allow, None);
        assert_eq!(gateway.accept.as_deref(), Some("qbit"));

        // The id is required; allow, accept and mac are not.
        assert!(serde_yaml::from_str::<Config>(
            "network:\n  gateway_isolation:\n    accept: qbit\n"
        )
        .is_err());
        assert!(serde_yaml::from_str::<Config>(
            "network:\n  gateway_isolation:\n    id: gateway\n    bogus: 1\n"
        )
        .is_err());
        for invalid in [
            "    id: \"bad id\"\n",
            "    id: gateway\n    mac: ff:ff:ff:ff:ff:ff\n",
            "    id: gateway\n    mac: nonsense\n",
        ] {
            let config: Config =
                serde_yaml::from_str(&format!("network:\n  gateway_isolation:\n{invalid}"))
                    .unwrap();
            assert!(config.validate().is_err(), "{invalid}");
        }
    }

    #[test]
    fn kubernetes_isolation_static_clients_are_validated() {
        let base = "kubernetes:\n  enabled: true\n  node_name: node-b\n  namespaces: [egressy]\n  network_attachment: egressy/vpn-egress-probe\n  address_range: 172.30.0.192/26\n  isolation_static_clients:\n";
        let entry = |namespace: &str, id: &str, address: &str| {
            format!("    - {{namespace: {namespace}, isolation_id: {id}, address: {address}}}\n")
        };
        let parse = |entries: &str| -> Config {
            serde_yaml::from_str(&format!("{base}{entries}")).unwrap()
        };
        let absent: Config = serde_yaml::from_str("{}").unwrap();
        assert!(absent.kubernetes.isolation_static_clients.is_empty());
        let probe = parse(&entry("egressy", "egressy-probe", "172.30.0.5"));
        probe.validate().unwrap();
        assert_eq!(
            probe.kubernetes.isolation_static_clients,
            vec![IsolationStaticClient {
                namespace: "egressy".to_owned(),
                isolation_id: "egressy-probe".to_owned(),
                address: "172.30.0.5".parse().unwrap(),
            }]
        );
        for invalid in [
            entry("egressy", "egressy-probe", "172.30.0.2"),
            entry("egressy", "egressy-probe", "172.30.0.1"),
            entry("egressy", "egressy-probe", "172.31.0.5"),
            entry("egressy", "egressy-probe", "172.30.0.0"),
            entry("egressy", "egressy-probe", "172.30.0.255"),
            entry("egressy", "egressy-probe", "172.30.0.200"),
            entry("media", "egressy-probe", "172.30.0.5"),
            entry("egressy", "\"bad id\"", "172.30.0.5"),
            entry("egressy", "egressy-probe", "172.30.0.5")
                + &entry("egressy", "other", "172.30.0.5"),
            entry("egressy", "egressy-probe", "172.30.0.5")
                + &entry("egressy", "egressy-probe", "172.30.0.6"),
        ] {
            assert!(parse(&invalid).validate().is_err(), "{invalid}");
        }
        assert!(serde_yaml::from_str::<Config>(&format!(
            "{base}    - {{namespace: egressy, isolation_id: p, address: 172.30.0.5, mac: x}}\n"
        ))
        .is_err());
    }

    #[test]
    fn kubernetes_discovery_is_off_by_default() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(!config.kubernetes.enabled);
        assert_eq!(
            config.kubernetes.attachments(),
            vec!["personal-arr/vpn-egress".to_owned()]
        );
    }

    #[test]
    fn kubernetes_accepts_one_attachment_or_a_list_but_not_both() {
        let base = "kubernetes:\n  enabled: true\n  node_name: node-b\n  namespaces: [personal-arr, crw]\n  address_range: 172.30.0.192/26\n";
        // The old single key still parses and validates as before.
        let old: Config = serde_yaml::from_str(&format!(
            "{base}  network_attachment: personal-arr/vpn-egress\n"
        ))
        .unwrap();
        old.validate().unwrap();
        assert_eq!(
            old.kubernetes.attachments(),
            vec!["personal-arr/vpn-egress".to_owned()]
        );
        // The list form covers each trusted namespace's own attachment.
        let list: Config = serde_yaml::from_str(&format!(
            "{base}  network_attachment: [personal-arr/vpn-egress, crw/vpn-egress]\n"
        ))
        .unwrap();
        list.validate().unwrap();
        assert_eq!(
            list.kubernetes.attachments(),
            vec![
                "personal-arr/vpn-egress".to_owned(),
                "crw/vpn-egress".to_owned()
            ]
        );
        for extra in [
            "  network_attachment: personal-arr/vpn-egress\n  network_attachments: [crw/vpn-egress]\n",
            "  network_attachment: []\n",
            // An attachment in a namespace that is not trusted never lists.
            "  network_attachment: [media/vpn-egress]\n",
            "  network_attachment: [personal-arr]\n",
        ] {
            let config: Config = serde_yaml::from_str(&format!("{base}{extra}")).unwrap();
            assert!(config.validate().is_err(), "{extra}");
        }
    }

    #[test]
    fn enabled_kubernetes_discovery_needs_a_node_and_a_range_clear_of_the_gateway() {
        let base =
            "kubernetes:\n  enabled: true\n  node_name: node-b\n  namespaces: [personal-arr]\n";
        let config: Config =
            serde_yaml::from_str(&format!("{base}  address_range: 172.30.0.192/26\n")).unwrap();
        config.validate().unwrap();
        for extra in [
            "",
            "  address_range: 172.30.0.0/26\n",
            "  address_range: 172.31.0.192/26\n",
            "  address_range: 172.30.0.0/16\n",
            "  address_range: 172.30.0.192/26\n  network_attachment: vpn-egress\n",
            "  address_range: 172.30.0.192/26\n  api_url: http://10.0.0.1\n",
            "  address_range: 172.30.0.192/26\n  timeout_seconds: 0\n",
            "  address_range: 172.30.0.192/26\n  max_stale_seconds: 0\n",
        ] {
            let config: Config = serde_yaml::from_str(&format!("{base}{extra}")).unwrap();
            assert!(config.validate().is_err(), "{extra}");
        }
        let config: Config = serde_yaml::from_str(
            "kubernetes:\n  enabled: true\n  address_range: 172.30.0.192/26\n",
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn kubernetes_discovery_refuses_to_start_without_a_namespace_allowlist() {
        let base =
            "kubernetes:\n  enabled: true\n  node_name: node-b\n  address_range: 172.30.0.192/26\n";
        for namespaces in [
            "",
            "  namespaces: []\n",
            "  namespaces: [\"../x\"]\n",
            "  namespaces: [Arr]\n",
            "  namespaces: [-a]\n",
        ] {
            let config: Config = serde_yaml::from_str(&format!("{base}{namespaces}")).unwrap();
            assert!(config.validate().is_err(), "{namespaces}");
        }
        let config: Config =
            serde_yaml::from_str(&format!("{base}  namespaces: [personal-arr]\n")).unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn ipv6_routing_is_opt_in() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(config.network.ipv6_routing().is_none());
        let config: Config =
            serde_yaml::from_str("network:\n  ipv6:\n    enabled: true\n").unwrap();
        config.validate().unwrap();
        assert!(config.network.ipv6_routing().is_some());
    }

    #[test]
    fn ipv6_gateway_must_be_a_usable_address_in_the_subnet() {
        for (subnet, gateway) in [
            ("fd30:172:30::/64", "fd30:172:31::2"),
            ("fd30:172:30::/64", "fd30:172:30::"),
            ("fd30:172:30::/124", "fd30:172:30::2"),
            ("fe80::/64", "fe80::2"),
        ] {
            let config: Config = serde_yaml::from_str(&format!(
                "network:\n  ipv6:\n    enabled: true\n    subnet: \"{subnet}\"\n    gateway_ip: \"{gateway}\"\n"
            ))
            .unwrap();
            assert!(config.validate().is_err(), "{subnet} {gateway}");
        }
    }

    #[test]
    fn an_invalid_ipv6_gateway_is_ignored_while_ipv6_is_off() {
        let config: Config = serde_yaml::from_str(
            "network:\n  ipv6:\n    enabled: false\n    gateway_ip: \"fe80::2\"\n",
        )
        .unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn rejects_gateway_outside_subnet() {
        let config: Config =
            serde_yaml::from_str("network:\n  subnet: 172.30.0.0/24\n  gateway_ip: 172.31.0.2\n")
                .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn defaults_to_restricted_docker_proxy() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert_eq!(config.docker_socket, "http://169.254.254.2:2375");
    }

    #[test]
    fn rejects_unsupported_docker_endpoint_scheme() {
        let config: Config = serde_yaml::from_str("docker_socket: ftp://docker.example\n").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_managed_runtime_without_gateway_firewall_owner() {
        let config: Config = serde_yaml::from_str(
            "wireguard:\n  manage: true\nreconcile:\n  apply_gateway_firewall: false\n",
        )
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("must own the fail-closed gateway firewall"));
    }

    #[test]
    fn external_probe_is_disabled_by_default() {
        // Guardrail: the external probe sends deployment identity to an
        // external endpoint and must stay strictly opt-in. Do not change this
        // default without explicit operator sign-off.
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(!config.external_probe.enabled);
        assert_eq!(config.external_probe.interval_seconds, 10);
        assert_eq!(config.external_probe.timeout_seconds, 5);
    }

    #[test]
    fn persistence_is_enabled_with_durable_defaults() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(config.persistence.enabled);
        assert_eq!(config.persistence.path, "/var/lib/egressy/egressy.sqlite3");
        assert_eq!(config.persistence.retention_days, 365);
        config.validate().unwrap();
    }

    #[test]
    fn port_forwarding_defaults_bound_concurrent_leases() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert_eq!(config.port_forwarding.max_leases, 5);
        assert_eq!(config.port_forwarding.primary_usage_id, None);
        config.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_port_forwarding_lease_limits_and_primary() {
        for yaml in [
            "port_forwarding:\n  max_leases: 0\n",
            "port_forwarding:\n  max_leases: 6\n",
            "port_forwarding:\n  primary_usage_id: ''\n",
        ] {
            let config: Config = serde_yaml::from_str(yaml).unwrap();
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn rejects_invalid_enabled_persistence_settings() {
        let config: Config = serde_yaml::from_str(
            "persistence:\n  enabled: true\n  retention_days: 0\n  bucket_seconds: 7\n",
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn otel_is_disabled_by_default_and_ignores_empty_endpoint() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(!config.otel.enabled);
        config.validate().unwrap();
    }

    #[test]
    fn validates_enabled_otel_and_requires_explicit_insecure_http() {
        let secure: Config = serde_yaml::from_str(
            "otel:\n  enabled: true\n  endpoint: https://collector.example.com:4318\n",
        )
        .unwrap();
        secure.validate().unwrap();
        let insecure: Config =
            serde_yaml::from_str("otel:\n  enabled: true\n  endpoint: http://collector:4318\n")
                .unwrap();
        assert!(insecure.validate().is_err());
        let allowed: Config = serde_yaml::from_str(
            "otel:\n  enabled: true\n  endpoint: http://collector:4318\n  insecure: true\n",
        )
        .unwrap();
        allowed.validate().unwrap();
    }

    #[test]
    fn otel_timeout_uses_standard_millisecond_units() {
        assert_eq!(parse_otel_timeout("10000").unwrap(), 10);
        assert_eq!(parse_otel_timeout("1500").unwrap(), 2);
        assert_eq!(parse_otel_timeout("10s").unwrap(), 10);
        assert_eq!(parse_otel_timeout("1500ms").unwrap(), 2);
    }

    #[test]
    fn rejects_external_probe_raw_ip_host() {
        let config: Config = serde_yaml::from_str(
            "external_probe:\n  enabled: true\n  url: https://100.92.4.57/api/v1/check\n",
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_external_probe_tailscale_hostname() {
        let config: Config = serde_yaml::from_str(
            "external_probe:\n  enabled: true\n  url: https://probe.tailc7d3c.ts.net/api/v1/check\n",
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_external_probe_non_https_url() {
        let config: Config = serde_yaml::from_str(
            "external_probe:\n  enabled: true\n  url: http://probe.example.com/api/v1/check\n",
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn external_verification_cycle_must_fit_before_natpmp_renewal() {
        let valid: Config = serde_yaml::from_str(
            "port_forwarding:\n  backend: nat_pmp\n  refresh_seconds: 45\nexternal_probe:\n  enabled: true\n  url: https://probe.example.com/api/v1/check\n  interval_seconds: 10\n  timeout_seconds: 5\nprobe:\n  interval_seconds: 10\n",
        )
        .unwrap();
        valid.validate().unwrap();

        let invalid: Config = serde_yaml::from_str(
            "port_forwarding:\n  backend: nat_pmp\n  refresh_seconds: 45\nexternal_probe:\n  enabled: true\n  url: https://probe.example.com/api/v1/check\n  interval_seconds: 20\n  timeout_seconds: 10\nprobe:\n  interval_seconds: 15\n",
        )
        .unwrap();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn identity_validation_is_disabled_by_default_and_matchers_are_bounded() {
        let disabled: Config = serde_yaml::from_str("{}").unwrap();
        assert!(!disabled.validation.identity.enabled);
        let mullvad: Config = serde_yaml::from_str(
            "validation:\n  identity:\n    enabled: true\n    url: https://am.i.mullvad.net/json\n    matcher:\n      type: json_boolean\n      field: mullvad_exit_ip\n      value: true\n",
        )
        .unwrap();
        mullvad.validate().unwrap();
        let arbitrary: Config = serde_yaml::from_str(
            "validation:\n  identity:\n    enabled: true\n    url: https://example.test/json\n    matcher:\n      type: json_string_contains\n      fields: [password]\n      value: secret\n",
        )
        .unwrap();
        assert!(arbitrary.validate().is_err());
    }

    #[test]
    fn nat_pmp_refresh_must_be_positive_and_precede_expiry() {
        let mut config: Config = serde_yaml::from_str("{}").unwrap();
        config.port_forwarding.backend = PortForwardingBackend::NatPmp;
        config.port_forwarding.refresh_seconds = 0;
        assert!(config.validate().is_err());
        config.port_forwarding.refresh_seconds = 45;
        config.validate().unwrap();
        config.port_forwarding.refresh_seconds = u64::from(config.port_forwarding.lifetime_seconds);
        assert!(config.validate().is_err());
    }
}
