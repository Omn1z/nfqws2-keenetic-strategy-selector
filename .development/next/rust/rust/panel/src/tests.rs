use crate::awg_rules::dependency_for;
use crate::awg_rules::kernel;
use crate::data::List;
use axum::{
    body::{to_bytes, Body},
    http::Request,
    Router,
};
use serde_json::{json, Value};
use std::fs::File;
use std::io::Write;
use tower::ServiceExt;
#[tokio::test]
async fn routing_http_off_noop_legacy_refusal_and_idle_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let state = crate::http::AppState::open(
        nfqws2_config::Config {
            data_dir: tmp.path().join("db").display().to_string(),
            ..Default::default()
        },
        tmp.path(),
        true,
    )
    .unwrap();
    kernel::restore(&state).await;
    let app = crate::http::router(state.clone());
    query(&app, "POST", "apply", String::new(), 200).await;
    query(&app, "POST", "commit", String::new(), 400).await;
    query(&app, "POST", "teardown", String::new(), 200).await;
    nfqws2_awg_profile::edit_document(&state.store, |doc| {
        doc["routing"] = json!({"mode":"full"});
        doc["servers"][0]["config"]["routing"]["active"] = json!(true);
        Ok(())
    })
    .unwrap();
    query(&app, "POST", "apply", String::new(), 400).await;
    query(&app, "POST", "teardown", String::new(), 400).await;
    assert_eq!(
        nfqws2_awg_profile::read(&state.store).unwrap()["servers"][0]["config"]["routing"]
            ["active"],
        true
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), kernel::shutdown(&state))
        .await
        .unwrap();
}
async fn query(app: &Router, method: &str, path: &str, body: String, code: u16) -> Value {
    let req = Request::builder()
        .method(method)
        .uri(format!("/api/awg2/routing/{path}"))
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let actual = response.status();
    let bytes = to_bytes(response.into_body(), 3 << 20).await.unwrap();
    assert_eq!(actual.as_u16(), code, "{}", String::from_utf8_lossy(&bytes));
    if code == 413 {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn apply_with_no_configured_dns_preserves_the_saved_policy() {
    let root = tempfile::tempdir().unwrap();
    let state = crate::http::AppState::open(
        nfqws2_config::Config {
            data_dir: root.path().join("db").display().to_string(),
            ..Default::default()
        },
        root.path(),
        true,
    )
    .unwrap();
    let app = crate::http::router(state.clone());
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/resolv.conf"), "# empty\n").unwrap();
    query(
        &app,
        "POST",
        "config",
        json!({"mode":"zones","domain_source":"resolve","zones":[{
            "name":"office","tunnel_id":"awg0","order":1,"route":"tunnel","mode":"include",
            "domains":["office.example"],"include_subdomains":false,"enabled":true
        }]})
        .to_string(),
        200,
    )
    .await;
    let previous = nfqws2_awg_profile::read(&state.store).unwrap();
    let error = query(&app, "POST", "apply", String::new(), 400).await;
    assert!(error.to_string().contains("resolv.conf"), "{error}");
    assert_eq!(nfqws2_awg_profile::read(&state.store).unwrap(), previous);
    let status =
        nfqws2_awg_rules::kernel::inspect(&state.store, &nfqws2_router_command::System).unwrap();
    assert!(!status.active && !status.pending_commit);
    query(
        &app,
        "POST",
        "config",
        json!({"mode":"zones","domain_source":"dnsproxy","zones":[{
            "name":"office","enabled":true,"tunnel_id":"awg0","domains":["*.office.example"]
        }]})
        .to_string(),
        200,
    )
    .await;
    let error = query(&app, "POST", "apply", String::new(), 400).await;
    assert!(error.to_string().contains("DNS-сервер панели"), "{error}");
    let status =
        nfqws2_awg_rules::kernel::inspect(&state.store, &nfqws2_router_command::System).unwrap();
    assert!(!status.active && !status.pending_commit);
    kernel::shutdown(&state).await;
}
#[tokio::test]
async fn http_routing_snapshot_import_and_concurrent_editor_edits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    let mut gz = flate2::write::GzEncoder::new(
        File::create(root.join("lists/my.list.gz")).unwrap(),
        flate2::Compression::fast(),
    );
    gz.write_all(b"# note\nexample.test\n192.0.2.15\n").unwrap();
    gz.finish().unwrap();
    let state = crate::http::AppState::open(
        nfqws2_config::Config {
            data_dir: root.join("db").display().to_string(),
            nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
            ..Default::default()
        },
        root,
        true,
    )
    .unwrap();
    let app = crate::http::router(state);
    let st = query(
        &app,
        "POST",
        "rules/insert-top",
        json!({"domain":"list:my","route":"direct"}).to_string(),
        200,
    )
    .await;
    assert_eq!(st["routing_rules"][0]["domains"], json!(["list:my"]));
    assert_eq!(st["routing_state"]["ready"], false);
    let exported = query(&app, "GET", "rules/export", String::new(), 200).await;
    assert_eq!(
        exported["routing"]["zones"][0]["domains"],
        json!(["example.test"])
    );
    assert_eq!(
        exported["routing"]["zones"][0]["ips"],
        json!(["192.0.2.15"])
    );
    let st = query(
        &app,
        "POST",
        "rules/import/preview",
        json!({"document":exported.to_string()}).to_string(),
        200,
    )
    .await;
    let hash = &st["policy_hash"];
    let req=json!({"document":exported,"expected_policy_hash":hash,"mode":"replace","mappings":{"awg0":""}}).to_string();
    query(
        &app,
        "POST",
        "rules/insert-top",
        json!({"domain":"critical.test","route":"tunnel"}).to_string(),
        200,
    )
    .await;
    query(&app, "POST", "rules/import", req, 409).await;
    query(
        &app,
        "POST",
        "rules/import",
        r#"{"document":{},"mappings":{"a":"1","a":"2"}}"#.into(),
        400,
    )
    .await;
    query(&app, "POST", "rules/import", " ".repeat((8 << 20) + 1), 413).await;
    let src = query(&app, "GET", "rules/export", String::new(), 200).await;
    let st = query(
        &app,
        "POST",
        "rules/import/preview",
        json!({"document":src}).to_string(),
        200,
    )
    .await;
    let imported=query(&app,"POST","rules/import",json!({"document":src,"expected_policy_hash":st["policy_hash"],"mode":"replace","mappings":{"awg0":""}}).to_string(),200).await;
    assert_eq!(imported["waiting_rule_count"], 2);
}

#[tokio::test]
async fn deleted_optional_list_preserves_other_entries_in_discovery_history() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let app = crate::http::router(crate::http::AppState::open(config, root, true).unwrap());
    let zone = json!({"enabled":true,"name":"office","tunnel_id":"awg0","domains":["office.example","list:deleted"],"include_subdomains":false});
    query(
        &app,
        "POST",
        "config",
        json!({"mode":"zones","zones":[zone]}).to_string(),
        200,
    )
    .await;
    let initial = query(&app, "GET", "discovered", String::new(), 200).await;
    let key = &initial["rules"][0]["rule_key"];
    let rows: Vec<_> = ["office.example", "unrelated.example"].into_iter().map(|name|
        json!({"rule_key":key,"domain":name,"ips":["192.0.2.8"],"source":"dns","first_seen":1,"last_seen":2,"additional":false})
    ).collect();
    std::fs::write(
        root.join("db/awg-routing-learned.json"),
        json!({"version":1,"entries":rows}).to_string(),
    )
    .unwrap();
    let result = query(&app, "GET", "discovered", String::new(), 200).await;
    let entries = result["rules"][0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["domain"], "office.example");
    assert_eq!(entries[0]["confirmed"], false);
}

#[tokio::test]
async fn panel_list_resolves_by_name_and_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let state = crate::http::AppState::open(config.clone(), root, true).unwrap();
    // Create a panel list named "GeoBlock"
    let list = crate::data::save_list(
        &state.store,
        crate::data::List {
            name: "GeoBlock".into(),
            domains: Some(vec!["example.test".into(), "other.test".into()]),
            ips: Some(vec!["192.0.2.10".into()]),
            ..Default::default()
        },
    )
    .unwrap();
    let list_id = list.id.clone();
    // Resolve by name (case-insensitive)
    let entries = dependency_for(&config, &state.store, "list", "geoblock").unwrap();
    assert_eq!(entries, vec!["example.test", "other.test", "192.0.2.10"]);
    // Resolve by exact id
    let entries = dependency_for(&config, &state.store, "list", &list_id).unwrap();
    assert_eq!(entries, vec!["example.test", "other.test", "192.0.2.10"]);
}

#[tokio::test]
async fn panel_list_name_match_is_case_insensitive_and_trimmed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let state = crate::http::AppState::open(config.clone(), root, true).unwrap();
    crate::data::save_list(
        &state.store,
        crate::data::List {
            name: "  MyList  ".into(),
            domains: Some(vec!["a.test".into()]),
            ips: None,
            ..Default::default()
        },
    )
    .unwrap();
    // Case-insensitive + trimmed
    let entries = dependency_for(&config, &state.store, "list", "mylist").unwrap();
    assert_eq!(entries, vec!["a.test"]);
    let entries = dependency_for(&config, &state.store, "list", "MYLIST").unwrap();
    assert_eq!(entries, vec!["a.test"]);
    let entries = dependency_for(&config, &state.store, "list", "  MyList  ").unwrap();
    assert_eq!(entries, vec!["a.test"]);
}

#[tokio::test]
async fn file_list_still_works_when_no_panel_list() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    // Create a .list file (not a panel list)
    std::fs::write(root.join("lists/auto.list"), "file.example\n192.0.2.5\n").unwrap();
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let state = crate::http::AppState::open(config.clone(), root, true).unwrap();
    let entries = dependency_for(&config, &state.store, "list", "auto").unwrap();
    assert_eq!(entries, vec!["file.example", "192.0.2.5"]);
}

#[tokio::test]
async fn missing_list_errors_mentions_both_places() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let state = crate::http::AppState::open(config.clone(), root, true).unwrap();
    let err = dependency_for(&config, &state.store, "list", "nonexistent").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("не найден"));
    assert!(msg.contains("списка панели"));
    assert!(msg.contains("файла nonexistent.list"));
}

#[tokio::test]
async fn explicit_list_file_skips_panel_lists() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("lists")).unwrap();
    // Create both a panel list and a .list file with different content
    let config = nfqws2_config::Config {
        data_dir: root.join("db").display().to_string(),
        nfqws2_conf: root.join("nfqws2.conf").display().to_string(),
        ..Default::default()
    };
    let state = crate::http::AppState::open(config.clone(), root, true).unwrap();
    crate::data::save_list(
        &state.store,
        crate::data::List {
            name: "foo".into(),
            domains: Some(vec!["panel.example".into()]),
            ips: None,
            ..Default::default()
        },
    )
    .unwrap();
    std::fs::write(root.join("lists/foo.list"), "file.example\n").unwrap();
    // Explicit .list extension should read the file, not the panel list
    let entries = dependency_for(&config, &state.store, "list", "foo.list").unwrap();
    assert_eq!(entries, vec!["file.example"]);
    // Same for .gz
    let mut gz = flate2::write::GzEncoder::new(
        File::create(root.join("lists/foo.list.gz")).unwrap(),
        flate2::Compression::fast(),
    );
    gz.write_all(b"gz.example\n").unwrap();
    gz.finish().unwrap();
    let entries = dependency_for(&config, &state.store, "list", "foo.list.gz").unwrap();
    assert_eq!(entries, vec!["gz.example"]);
}
