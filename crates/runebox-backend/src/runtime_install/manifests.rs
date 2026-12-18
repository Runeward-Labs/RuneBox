//! RuntimeClass manifests and the daemon.json merge.

use std::collections::BTreeMap;

use k8s_openapi::api::node::v1::{Overhead, RuntimeClass, Scheduling};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use super::{DOCKER_DAEMON_JSON, VmRuntime};

/// The minimal RuntimeClass manifest the Go installer printed.
pub fn runtime_class_manifest(name: &str, handler: &str) -> String {
    format!(
        "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata:\n  name: {name}\nhandler: {handler}\n"
    )
}

/// The RuntimeClass object for `runtime` named `name`. Kata with
/// Firecracker carries kata-deploy's pod overhead and node selector.
pub fn runtime_class_object(runtime: VmRuntime, name: &str) -> RuntimeClass {
    let mut rc = RuntimeClass {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            ..ObjectMeta::default()
        },
        handler: runtime.handler().to_owned(),
        ..RuntimeClass::default()
    };
    if runtime == VmRuntime::KataFc {
        rc.overhead = Some(Overhead {
            pod_fixed: Some(BTreeMap::from([
                ("memory".to_owned(), Quantity("130Mi".into())),
                ("cpu".to_owned(), Quantity("250m".into())),
            ])),
        });
        rc.scheduling = Some(Scheduling {
            node_selector: Some(BTreeMap::from([(
                "katacontainers.io/kata-runtime".to_owned(),
                "true".to_owned(),
            )])),
            tolerations: None,
        });
    }
    rc
}

/// Renders [`runtime_class_object`] as a manifest (YAML for the Go-parity
/// minimal classes, JSON, which kubectl also accepts, otherwise).
pub fn runtime_class_document(runtime: VmRuntime, name: &str) -> String {
    let rc = runtime_class_object(runtime, name);
    if rc.overhead.is_none() && rc.scheduling.is_none() {
        return runtime_class_manifest(name, &rc.handler);
    }
    let mut v = serde_json::to_value(&rc).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.insert("apiVersion".into(), "node.k8s.io/v1".into());
        o.insert("kind".into(), "RuntimeClass".into());
    }
    let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
    s.push('\n');
    s
}

/// Merges one runtime entry into a daemon.json document, keeping every other
/// key and runtime. `existing` is the current file (`None` when absent).
pub fn merge_docker_runtime(
    existing: Option<&str>,
    name: &str,
    entry: serde_json::Value,
) -> std::result::Result<String, String> {
    let mut top = match existing.map(str::trim) {
        Some(s) if !s.is_empty() => match serde_json::from_str::<serde_json::Value>(s) {
            Ok(serde_json::Value::Object(m)) => m,
            Ok(_) => return Err(format!("parse {DOCKER_DAEMON_JSON}: not a JSON object")),
            Err(e) => return Err(format!("parse {DOCKER_DAEMON_JSON}: {e}")),
        },
        _ => serde_json::Map::new(),
    };
    let runtimes = top
        .entry("runtimes")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(runtimes) = runtimes.as_object_mut() else {
        return Err(format!(
            "parse runtimes in {DOCKER_DAEMON_JSON}: not a JSON object"
        ));
    };
    runtimes.insert(name.to_owned(), entry);
    serde_json::to_string_pretty(&top).map_err(|e| e.to_string())
}
