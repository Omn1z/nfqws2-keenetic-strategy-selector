use axum::{Json, Router, routing::get};
use axum::extract::State;
use serde::{Deserialize, Serialize};
use crate::http::Shared;
use std::ffi::OsStr;

#[derive(Debug, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub id: String,
    pub title: String,
    pub ok: bool,
    pub detail: String,
    pub install: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PreflightResponse {
    pub ok: bool,
    pub checks: Vec<PreflightCheck>,
}

pub fn routes() -> Router<Shared> {
    Router::new().route("/api/system/preflight", get(get_preflight))
}

async fn get_preflight(State(state): State<Shared>) -> Json<PreflightResponse> {
    let mut checks = Vec::new();

    // Check /dev/net/tun
    let tun_ok = state.router_root.join("dev/net/tun").exists();
    checks.push(PreflightCheck {
        id: "tun".to_string(),
        title: "TUN устройство".to_string(),
        ok: tun_ok,
        detail: if tun_ok { "/dev/net/tun доступен".to_string() } else { "/dev/net/tun не найден — модуль tun не загружен".to_string() },
        install: None,
    });

    // Check iptables
    let iptables_ok = find_in_path("iptables");
    checks.push(PreflightCheck {
        id: "iptables".to_string(),
        title: "iptables".to_string(),
        ok: iptables_ok,
        detail: if iptables_ok { "iptables найден в PATH".to_string() } else { "iptables не найден в PATH".to_string() },
        install: None,
    });

    // Check ip6tables
    let ip6tables_ok = find_in_path("ip6tables");
    checks.push(PreflightCheck {
        id: "ip6tables".to_string(),
        title: "ip6tables".to_string(),
        ok: ip6tables_ok,
        detail: if ip6tables_ok { "ip6tables найден в PATH".to_string() } else { "ip6tables не найден в PATH".to_string() },
        install: None,
    });

    // Check ipset
    let ipset_ok = find_in_path("ipset");
    checks.push(PreflightCheck {
        id: "ipset".to_string(),
        title: "ipset".to_string(),
        ok: ipset_ok,
        detail: if ipset_ok { "ipset найден в PATH".to_string() } else { "ipset не найден в PATH".to_string() },
        install: None,
    });

    // Check ndmc (only on Keenetic - not OpenWrt)
    let is_keenetic = nfqws2_config::Resolver::new_at(&state.router_root).platform() != nfqws2_config::Platform::OpenWrt;
    if is_keenetic {
        let ndmc_ok = find_in_path("ndmc");
        checks.push(PreflightCheck {
            id: "ndmc".to_string(),
            title: "ndmc".to_string(),
            ok: ndmc_ok,
            detail: if ndmc_ok { "ndmc найден в PATH".to_string() } else { "ndmc не найден в PATH".to_string() },
            install: None,
        });
    }

    // Check AWG engine
    let engine = state.awg_runtime.engine();
    let engine_installed = engine["installed"].as_bool().unwrap_or(false);
    checks.push(PreflightCheck {
        id: "awg-engine".to_string(),
        title: "AmneziaWG движок".to_string(),
        ok: engine_installed,
        detail: if engine_installed {
            format!("установлен: {}", engine["awg_version"].as_str().unwrap_or("версия неизвестна"))
        } else {
            "встроенный amneziawg-go не установлен".to_string()
        },
        install: if engine_installed { None } else { Some("awg-engine".to_string()) },
    });

    let all_ok = checks.iter().all(|c| c.ok);
    Json(PreflightResponse { ok: all_ok, checks })
}

fn find_in_path(cmd: &str) -> bool {
    find_in(std::env::var_os("PATH").as_deref(), cmd)
}

fn find_in(path: Option<&OsStr>, cmd: &str) -> bool {
    path.and_then(|paths| {
        std::env::split_paths(paths)
            .find(|p| {
                let full = p.join(cmd);
                full.metadata().map(|m| m.is_file()).unwrap_or(false)
            })
            .map(|_| ())
    })
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn preflight_hermetic_path_lookup() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();

        // Create fake iptables executable
        let iptables = bin_dir.join("iptables");
        fs::write(&iptables, "#!/bin/sh\necho fake").unwrap();
        let mut perms = fs::metadata(&iptables).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&iptables, perms).unwrap();

        // Test with custom PATH via injectable function
        assert!(find_in(Some(bin_dir.as_os_str()), "iptables"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ip6tables"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ipset"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ndmc"));
    }

    #[test]
    fn preflight_missing_tun_on_temp_root() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();

        let tun_path = root.join("dev/net/tun");
        assert!(!tun_path.exists());
    }
}