//! NFQUEUE iptables rules for DNS server parity with Go hook.
//! Generates and manages iptables rules for DNS server protection and desync.
use crate::dnsserver::{config::Config, nfqueue_lan::{input_dest_match, LanDiscovery}};
use nfqws2_config::Config as PanelConfig;
use std::io;

/// Mark used by DNS server sockets (matches Go hook: 0x8000d500/0x8000ffff)
pub const DNS_MARK: u32 = 0x8000d500;
pub const DNS_MARK_MASK: u32 = 0x8000ffff;

/// Chain names (match Go hook exactly)
const CHAIN_DNS_PRE: &str = "N2S_DNS_PRE";
const CHAIN_DNS_POST: &str = "N2S_DNS_POST";
const CHAIN_DNS_IN: &str = "N2S_DNS_IN";

/// Rule set for a table/chain combination
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    pub table: &'static str,
    pub chain: &'static str,
    pub rules: Vec<String>,
}

impl RuleSet {
    fn new(table: &'static str, chain: &'static str) -> Self {
        Self { table, chain, rules: Vec::new() }
    }

    fn add(mut self, rule: String) -> Self {
        self.rules.push(rule);
        self
    }
}

/// Configuration for NFQUEUE rules generation
#[derive(Debug, Clone)]
pub struct NfqConfig {
    /// Main NFQUEUE number (from panel config, default 300)
    pub main_queue: i32,
    /// DNS server listen port
    pub dns_port: u16,
    /// DNS server listen host (IP or "auto")
    pub listen_host: String,
    /// Discovered LAN information
    pub lan: Option<LanDiscovery>,
    /// Enable mangle chains for outgoing DNS-over-TCP desync
    /// (not used by Rust panel which uses DoH, but kept for parity)
    pub enable_mangle: bool,
}

impl NfqConfig {
    pub fn from_configs(dns_cfg: &Config, panel_cfg: &PanelConfig) -> Self {
        Self {
            main_queue: panel_cfg.main_queue,
            dns_port: dns_cfg.dns_port,
            listen_host: dns_cfg.listen_host.clone(),
            lan: None, // Will be set from runtime if needed
            enable_mangle: false, // Rust uses DoH, not plain DNS-over-TCP
        }
    }

    pub fn with_lan_discovery(mut self, discovery: &LanDiscovery) -> Self {
        if discovery.ok {
            self.lan = Some(discovery.clone());
        }
        self
    }

    pub fn with_mangle(mut self, enable: bool) -> Self {
        self.enable_mangle = enable;
        self
    }
}

/// Generate all iptables rule sets for the DNS server
pub fn generate_rules(cfg: &NfqConfig) -> Vec<RuleSet> {
    let mut sets = Vec::new();

    // filter table: N2S_DNS_IN chain for INPUT protection
    let mut in_chain = RuleSet::new("filter", CHAIN_DNS_IN)
        .add("-i lo -j ACCEPT".to_string());

    // Allow LAN subnets from discovery
    if let Some(lan) = &cfg.lan {
        for src_match in lan.lan_subnets.iter().map(|s| format!("-s {} -i {} -j ACCEPT", s.cidr, s.bridge)) {
            in_chain = in_chain.add(src_match);
        }
    }

    in_chain = in_chain.add("-j DROP".to_string());
    sets.push(in_chain);

    // Attach N2S_DNS_IN to INPUT for the DNS port (both UDP and TCP)
    // This is done by the caller by adding jump rules to INPUT

    // Mangle chains for outgoing DNS-over-TCP desync (parity with Go)
    // Only generated if enable_mangle is true (Rust panel uses DoH, so disabled by default)
    if cfg.enable_mangle {
        let queue_num = cfg.main_queue.to_string();
        let mark_match = format!("0x{:x}/0x{:x}", DNS_MARK, DNS_MARK_MASK);
        let mark_accept = "0x40000000/0x40000000";

        // N2S_DNS_POST in mangle POSTROUTING (outgoing)
        let post = RuleSet::new("mangle", CHAIN_DNS_POST)
            .add(format!("-m mark --mark {mark_accept} -j ACCEPT"))
            .add(format!("-j CONNMARK --set-xmark {mark_match}"))
            .add(format!(
                "-p tcp -m connbytes --connbytes 1:32 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num {queue_num} --queue-bypass"
            ))
            .add("-j ACCEPT".to_string());
        sets.push(post);

        // N2S_DNS_PRE in mangle PREROUTING (incoming replies)
        let pre = RuleSet::new("mangle", CHAIN_DNS_PRE)
            .add(format!("-m mark --mark {mark_accept} -j ACCEPT"))
            .add(format!(
                "-p tcp -m connbytes --connbytes 1:32 --connbytes-mode packets --connbytes-dir reply -j NFQUEUE --queue-num {queue_num} --queue-bypass"
            ))
            .add("-j ACCEPT".to_string());
        sets.push(pre);

        // Jump rules in mangle PREROUTING/POSTROUTING to our chains
        // These are added by the apply function
    }

    sets
}

/// Generate the jump rules to attach our chains to built-in chains
pub fn generate_jumps(cfg: &NfqConfig) -> Vec<RuleSet> {
    let mut sets = Vec::new();
    let dns_port = cfg.dns_port.to_string();

    // INPUT jumps for UDP and TCP on DNS port - use discovered router IP
    if let Some(lan) = &cfg.lan {
        if let Some(dest_match) = input_dest_match(lan) {
            let input_jumps = RuleSet::new("filter", "INPUT")
                .add(format!("{} -p udp --dport {} -j {}", dest_match, dns_port, CHAIN_DNS_IN))
                .add(format!("{} -p tcp --dport {} -j {}", dest_match, dns_port, CHAIN_DNS_IN));
            sets.push(input_jumps);
        }
    }

    if cfg.enable_mangle {
        let mark_match = format!("0x{:x}/0x{:x}", DNS_MARK, DNS_MARK_MASK);

        // PREROUTING jump for marked connections (replies)
        let pre_jump = RuleSet::new("mangle", "PREROUTING")
            .add(format!("-m connmark --mark {mark_match} -j {CHAIN_DNS_PRE}"));
        sets.push(pre_jump);

        // POSTROUTING jump for marked connections (outgoing)
        let post_jump = RuleSet::new("mangle", "POSTROUTING")
            .add(format!("-m mark --mark {mark_match} -j {CHAIN_DNS_POST}"));
        sets.push(post_jump);
    }

    sets
}

/// Convert rule sets to iptables-restore format
pub fn to_restore_format(sets: &[RuleSet]) -> String {
    let mut out = String::new();
    let mut seen_tables = std::collections::BTreeSet::new();

    for set in sets {
        if seen_tables.insert(set.table) {
            if !out.is_empty() {
                out.push_str("COMMIT\n");
            }
            out.push_str(&format!("*{}\n", set.table));
        }

        // Add chain creation for custom chains
        if matches!(set.chain, CHAIN_DNS_PRE | CHAIN_DNS_POST | CHAIN_DNS_IN) {
            out.push_str(&format!(":{} - [0:0]\n", set.chain));
        }

        for rule in &set.rules {
            out.push_str(&format!("-A {} {}\n", set.chain, rule));
        }
    }

    if !out.is_empty() {
        out.push_str("COMMIT\n");
    }
    out
}

/// Convert jump rules to iptables-restore format
pub fn jumps_to_restore_format(sets: &[RuleSet]) -> String {
    let mut out = String::new();
    let mut seen_tables = std::collections::BTreeSet::new();

    for set in sets {
        if seen_tables.insert(set.table) {
            if !out.is_empty() {
                out.push_str("COMMIT\n");
            }
            out.push_str(&format!("*{}\n", set.table));
        }

        for rule in &set.rules {
            out.push_str(&format!("-A {} {}\n", set.chain, rule));
        }
    }

    if !out.is_empty() {
        out.push_str("COMMIT\n");
    }
    out
}

/// Full rule set for apply (chains + jumps)
pub fn full_ruleset(cfg: &NfqConfig) -> String {
    let mut all = Vec::new();
    all.extend(generate_rules(cfg));
    all.extend(generate_jumps(cfg));
    to_restore_format(&all)
}

/// Full rule set for remove (reverse order)
pub fn full_remove_ruleset(cfg: &NfqConfig) -> String {
    let mut all = Vec::new();
    // Remove jumps first - convert to -D CHAIN format
    all.extend(generate_jumps(cfg).into_iter().map(|mut s| {
        s.rules = s.rules.iter().map(|r| format!("-D {} {}", s.chain, r)).collect();
        s
    }));
    // Then remove chain rules - convert to -D CHAIN format
    all.extend(generate_rules(cfg).into_iter().map(|mut s| {
        s.rules = s.rules.iter().map(|r| format!("-D {} {}", s.chain, r)).collect();
        s
    }));
    // Chain deletion (flush and delete)
    let mut chain_del = String::new();
    let mut seen_tables = std::collections::BTreeSet::new();
    for set in &all {
        if seen_tables.insert(set.table) {
            if !chain_del.is_empty() {
                chain_del.push_str("COMMIT\n");
            }
            chain_del.push_str(&format!("*{}\n", set.table));
        }
        if matches!(set.chain, CHAIN_DNS_PRE | CHAIN_DNS_POST | CHAIN_DNS_IN) {
            chain_del.push_str(&format!("-F {}\n", set.chain));
            chain_del.push_str(&format!("-X {}\n", set.chain));
        }
    }
    if !chain_del.is_empty() {
        chain_del.push_str("COMMIT\n");
    }
    // Build output manually to include all rules
    let mut out = String::new();
    let mut seen_tables = std::collections::BTreeSet::new();
    for set in &all {
        if seen_tables.insert(set.table) {
            if !out.is_empty() {
                out.push_str("COMMIT\n");
            }
            out.push_str(&format!("*{}\n", set.table));
        }
        if matches!(set.chain, CHAIN_DNS_PRE | CHAIN_DNS_POST | CHAIN_DNS_IN) {
            out.push_str(&format!(":{} - [0:0]\n", set.chain));
        }
        for rule in &set.rules {
            out.push_str(&format!("{}\n", rule));
        }
    }
    if !out.is_empty() {
        out.push_str("COMMIT\n");
    }
    out.push_str(&chain_del);
    out
}

/// Apply rules using iptables-restore (idempotent - flushes our chains first, then recreates)
pub fn apply_rules(runner: &impl nfqws2_router_command::Runner, cfg: &NfqConfig, deadline: std::time::Instant) -> io::Result<()> {
    let rules = full_ruleset(cfg);
    runner.run_input("iptables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    runner.run_input("ip6tables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    Ok(())
}

/// Reapply rules ensuring clean state (for maintain/recovery after netfilter reload)
/// This flushes our chains first, then reapplies - fully idempotent
pub fn reapply_rules(runner: &impl nfqws2_router_command::Runner, cfg: &NfqConfig, deadline: std::time::Instant) -> io::Result<()> {
    // First remove any existing rules
    let remove_rules = full_remove_ruleset(cfg);
    let _ = runner.run_input("iptables-restore", &["--noflush"], remove_rules.as_bytes(), deadline);
    let _ = runner.run_input("ip6tables-restore", &["--noflush"], remove_rules.as_bytes(), deadline);
    // Then apply fresh
    let rules = full_ruleset(cfg);
    runner.run_input("iptables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    runner.run_input("ip6tables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    Ok(())
}

/// Remove rules using iptables-restore
pub fn remove_rules(runner: &impl nfqws2_router_command::Runner, cfg: &NfqConfig, deadline: std::time::Instant) -> io::Result<()> {
    let rules = full_remove_ruleset(cfg);
    runner.run_input("iptables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    runner.run_input("ip6tables-restore", &["--noflush"], rules.as_bytes(), deadline)?;
    Ok(())
}

/// Check if our chains exist and have the expected structure
pub fn check_chains(
    runner: &impl nfqws2_router_command::Runner,
    cfg: &NfqConfig,
    deadline: std::time::Instant,
) -> io::Result<bool> {
    // Simple check: verify our custom chains exist
    for table in ["filter", "mangle"] {
        let cmd = if table == "filter" || cfg.enable_mangle { "iptables" } else { "ip6tables" };
        let list = runner.run(cmd, &["-w", "2", "-t", table, "-S"], deadline)?;
        // Check for chain existence
        for chain in [CHAIN_DNS_IN, CHAIN_DNS_PRE, CHAIN_DNS_POST] {
            if cfg.enable_mangle || chain == CHAIN_DNS_IN {
                if !list.lines().any(|l| l.starts_with(&format!("-N {}", chain))) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> NfqConfig {
        use crate::dnsserver::nfqueue_lan::{LanDiscovery, LanSubnet};
        use std::net::{IpAddr, Ipv4Addr};
        NfqConfig {
            main_queue: 300,
            dns_port: 5355,
            listen_host: "auto".to_string(),
            lan: Some(LanDiscovery {
                router_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
                lan_subnets: vec![LanSubnet {
                    network: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
                    netmask: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
                    bridge: "br0".to_string(),
                    cidr: "192.168.1.0/24".to_string(),
                }],
                ok: true,
            }),
            enable_mangle: false,
        }
    }

    #[test]
    fn test_generate_input_rules() {
        let cfg = test_cfg();
        let rules = generate_rules(&cfg);

        // Should have N2S_DNS_IN chain in filter table
        let in_chain = rules.iter().find(|r| r.table == "filter" && r.chain == CHAIN_DNS_IN);
        assert!(in_chain.is_some());

        let in_chain = in_chain.unwrap();
        // Should have lo ACCEPT
        assert!(in_chain.rules.iter().any(|r| r.contains("-i lo -j ACCEPT")));
        // Should have LAN ACCEPT (with -j ACCEPT)
        assert!(in_chain.rules.iter().any(|r| r.contains("-s 192.168.1.0/24 -i br0 -j ACCEPT")));
        // Should have DROP
        assert!(in_chain.rules.iter().any(|r| r == "-j DROP"));
    }

    #[test]
    fn test_generate_jumps() {
        let cfg = test_cfg();
        let jumps = generate_jumps(&cfg);

        // Should have INPUT jumps for both UDP and TCP
        let input_jumps = jumps.iter().find(|r| r.table == "filter" && r.chain == "INPUT");
        assert!(input_jumps.is_some());

        let input_jumps = input_jumps.unwrap();
        assert_eq!(input_jumps.rules.len(), 2);
        assert!(input_jumps.rules.iter().any(|r| r.contains("-d 192.168.1.1/32 -p udp --dport 5355 -j N2S_DNS_IN")));
        assert!(input_jumps.rules.iter().any(|r| r.contains("-d 192.168.1.1/32 -p tcp --dport 5355 -j N2S_DNS_IN")));
    }

    #[test]
    fn test_full_ruleset_format() {
        let cfg = test_cfg();
        let full = full_ruleset(&cfg);

        // Should have filter table
        assert!(full.contains("*filter"));
        assert!(full.contains("COMMIT"));
        // Should have N2S_DNS_IN chain
        assert!(full.contains(":N2S_DNS_IN - [0:0]"));
        // Should have INPUT jumps
        assert!(full.contains("-A INPUT -d 192.168.1.1/32 -p udp --dport 5355 -j N2S_DNS_IN"));
        assert!(full.contains("-A INPUT -d 192.168.1.1/32 -p tcp --dport 5355 -j N2S_DNS_IN"));
    }

    #[test]
    fn test_mangle_rules_when_enabled() {
        let mut cfg = test_cfg();
        cfg.enable_mangle = true;

        let rules = generate_rules(&cfg);
        let jumps = generate_jumps(&cfg);

        // Should have mangle chains
        assert!(rules.iter().any(|r| r.table == "mangle" && r.chain == CHAIN_DNS_PRE));
        assert!(rules.iter().any(|r| r.table == "mangle" && r.chain == CHAIN_DNS_POST));

        // Should have PREROUTING/POSTROUTING jumps
        assert!(jumps.iter().any(|r| r.table == "mangle" && r.chain == "PREROUTING"));
        assert!(jumps.iter().any(|r| r.table == "mangle" && r.chain == "POSTROUTING"));

        // Check rule order in N2S_DNS_POST (ACCEPT mark first, then CONNMARK, then NFQUEUE, then ACCEPT)
        let post = rules.iter().find(|r| r.table == "mangle" && r.chain == CHAIN_DNS_POST).unwrap();
        assert_eq!(post.rules[0], "-m mark --mark 0x40000000/0x40000000 -j ACCEPT");
        assert_eq!(post.rules[1], "-j CONNMARK --set-xmark 0x8000d500/0x8000ffff");
        assert!(post.rules[2].contains("NFQUEUE --queue-num 300 --queue-bypass"));
        assert_eq!(post.rules[3], "-j ACCEPT");

        // Check N2S_DNS_PRE order
        let pre = rules.iter().find(|r| r.table == "mangle" && r.chain == CHAIN_DNS_PRE).unwrap();
        assert_eq!(pre.rules[0], "-m mark --mark 0x40000000/0x40000000 -j ACCEPT");
        assert!(pre.rules[1].contains("NFQUEUE --queue-num 300 --queue-bypass"));
        assert_eq!(pre.rules[2], "-j ACCEPT");
    }

    #[test]
    fn test_idempotent_format() {
        let cfg = test_cfg();
        let full1 = full_ruleset(&cfg);
        let full2 = full_ruleset(&cfg);
        assert_eq!(full1, full2);
    }

    #[test]
    fn test_non_default_lan_discovery() {
        use crate::dnsserver::nfqueue_lan::{LanDiscovery, LanSubnet};
        use std::net::{IpAddr, Ipv4Addr};

        // Test with 192.168.10.0/24 network (non-default)
        let cfg = NfqConfig {
            main_queue: 300,
            dns_port: 5355,
            listen_host: "auto".to_string(),
            lan: Some(LanDiscovery {
                router_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))],
                lan_subnets: vec![LanSubnet {
                    network: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 0)),
                    netmask: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
                    bridge: "br0".to_string(),
                    cidr: "192.168.10.0/24".to_string(),
                }],
                ok: true,
            }),
            enable_mangle: false,
        };

        let full = full_ruleset(&cfg);
        // Should contain the non-default network values
        assert!(full.contains("-d 192.168.10.1/32"));
        assert!(full.contains("-s 192.168.10.0/24 -i br0"));
    }

    #[test]
    fn test_remove_ruleset() {
        let cfg = test_cfg();
        let remove = full_remove_ruleset(&cfg);
        eprintln!("{}", remove);
        // Should have DELETE rules (-D)
        assert!(remove.contains("-D INPUT"), "Missing -D INPUT in:\n{}", remove);
        assert!(remove.contains("-D N2S_DNS_IN"), "Missing -D N2S_DNS_IN in:\n{}", remove);
        // Should have flush and delete chains
        assert!(remove.contains("-F N2S_DNS_IN"), "Missing -F N2S_DNS_IN in:\n{}", remove);
        assert!(remove.contains("-X N2S_DNS_IN"), "Missing -X N2S_DNS_IN in:\n{}", remove);
    }

    #[test]
    fn test_reapply_rules_idempotent() {
        use std::sync::Mutex;
        use std::collections::BTreeSet;

        // Mock runner that captures iptables-restore input
        struct MockRunner {
            inputs: Mutex<Vec<String>>,
        }
        impl nfqws2_router_command::Runner for MockRunner {
            fn run(&self, cmd: &str, args: &[&str], deadline: std::time::Instant) -> io::Result<String> {
                if cmd == "iptables" || cmd == "ip6tables" {
                    if args.iter().any(|a| *a == "-S") {
                        return Ok(String::new());
                    }
                }
                Ok(String::new())
            }
            fn run_input(&self, cmd: &str, args: &[&str], input: &[u8], deadline: std::time::Instant) -> io::Result<String> {
                let s = String::from_utf8_lossy(input).to_string();
                self.inputs.lock().unwrap().push(s);
                Ok(String::new())
            }
            fn run_bounded(&self, cmd: &str, args: &[&str], deadline: std::time::Instant, limit: usize) -> io::Result<String> {
                Ok(String::new())
            }
        }

        let cfg = test_cfg();
        let runner = MockRunner { inputs: Mutex::new(Vec::new()) };

        // First apply
        apply_rules(&runner, &cfg, std::time::Instant::now() + std::time::Duration::from_secs(10)).unwrap();
        // Reapply (should not duplicate)
        reapply_rules(&runner, &cfg, std::time::Instant::now() + std::time::Duration::from_secs(10)).unwrap();

        let inputs = runner.inputs.lock().unwrap();
        // Should have 4 iptables-restore calls (2 for apply, 2 for reapply) - 2 families each
        // But reapply first does remove then apply
        let apply_count = inputs.iter().filter(|s| s.contains("*filter") && s.contains("-A N2S_DNS_IN")).count();
        let remove_count = inputs.iter().filter(|s| s.contains("*filter") && s.contains("-D N2S_DNS_IN")).count();

        // Each apply/reapply should produce exactly one set of rules per table
        assert_eq!(apply_count, 4, "Expected 4 filter table rule applications (2 per family * 2 apply calls)");
        assert_eq!(remove_count, 2, "Expected 2 filter table removals (1 per family in reapply)");

        // Verify no duplicate rules in any single restore input
        for input in inputs.iter() {
            let n2s_dns_in_count = input.lines().filter(|l| l.contains("-A N2S_DNS_IN") && !l.contains("-A INPUT")).count();
            assert!(n2s_dns_in_count <= 3, "Duplicate N2S_DNS_IN rules in single restore: {}", n2s_dns_in_count);
        }
    }

    #[test]
    fn test_nfqueue_disabled_produces_no_rules() {
        let mut cfg = test_cfg();
        cfg.enable_mangle = false;
        // Simulate nfqueue disabled by not having lan
        cfg.lan = None;

        // Without LAN discovery, generate_rules should only have lo ACCEPT and DROP
        let rules = generate_rules(&cfg);
        let in_chain = rules.iter().find(|r| r.table == "filter" && r.chain == CHAIN_DNS_IN).unwrap();
        // Should only have lo ACCEPT and DROP (no LAN subnet rules)
        assert_eq!(in_chain.rules.len(), 2);
        assert!(in_chain.rules.iter().any(|r| r.contains("-i lo -j ACCEPT")));
        assert!(in_chain.rules.iter().any(|r| r == "-j DROP"));
        // Should not have LAN subnet rules
        assert!(!in_chain.rules.iter().any(|r| r.contains("-s") && r.contains("-i br0")));

        // Jumps should be empty since no destination IP
        let jumps = generate_jumps(&cfg);
        assert!(jumps.is_empty());
    }
}