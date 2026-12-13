//! Lint of the `[[credential]]` and `[[endpoint]]` (egress broker) stanzas.

use crate::governance::{Endpoint, RequestRule};
use crate::runtimes::RuntimeFamily;
use crate::schema::Charter;

use super::{Linter, Severity, hostname_pattern_covers, is_allow_verdict, is_interpreter};

impl Linter {
    /// Flags credential and endpoint stanzas that validate but will not do
    /// what the author probably meant.
    pub(super) fn broker(&mut self, p: &Charter) {
        for (i, c) in p.credentials.iter().enumerate() {
            if !p.endpoints.iter().any(|e| e.credential == c.name) {
                self.add(
                    Severity::Warn,
                    format!("credential[{i}]"),
                    format!(
                        "credential {:?} is not referenced by any [[endpoint]]; it is never injected",
                        c.name
                    ),
                );
            }
        }
        for (i, e) in p.endpoints.iter().enumerate() {
            self.endpoint(p, i, e);
        }
    }

    /// Endpoint `binaries` are enforced by the in-sandbox supervisor
    /// attributing each connection to the executable holding it, so they
    /// need what that takes, and they fail closed without it: a Charter that
    /// cannot get attribution is refused at create, like `landlock =
    /// "required"` on a kernel without Landlock.
    fn binaries(&mut self, p: &Charter, field: &str, label: &str, e: &Endpoint) {
        let f = format!("{field}.binaries");
        if !p.network.strict_egress() {
            self.add(
                Severity::Error,
                f.clone(),
                format!(
                    "endpoint {label:?} lists binaries, which are only enforced with strict egress ([network] default = \"deny\"): the broker must share the Citadel's network namespace to ask the in-sandbox supervisor which executable opened each connection. Without it the Citadel is refused at create"
                ),
            );
        }
        for b in &e.binaries {
            if !b.starts_with('/') {
                self.add(
                    Severity::Error,
                    f.clone(),
                    format!(
                        "endpoint {label:?} binary {b:?} must be an absolute path (it is matched by file identity, not looked up on PATH)"
                    ),
                );
            } else if is_interpreter(b) {
                self.add(
                    Severity::Warn,
                    f.clone(),
                    format!(
                        "endpoint {label:?} allows {b:?}, an interpreter or launcher: every program it runs (any script, `{b} -c ...`) counts as {b:?} and can use the endpoint"
                    ),
                );
            }
        }
        let oci = p.host.oci_runtime();
        if !oci.is_empty() && RuntimeFamily::of(oci) != RuntimeFamily::Container {
            self.add(
                Severity::Warn,
                f.clone(),
                format!(
                    "endpoint {label:?} lists binaries but the runtime is {oci:?}: Docker and Podman refuse that (the egress sidecar cannot see a gVisor or VM sandbox's sockets); on Kubernetes the sidecar shares the Pod (inside the guest for Kata), and binaries are verified there under runc, gVisor and Kata with QEMU (Kata with Firecracker has not been run)"
                ),
            );
        }
        let has_identity = !p.host.user.trim().is_empty()
            || p.process
                .as_ref()
                .is_some_and(|pr| !pr.run_as_user.trim().is_empty());
        if !has_identity {
            self.add(
                Severity::Warn,
                f,
                format!(
                    "endpoint {label:?} lists binaries, which run the in-sandbox supervisor; it needs a non-root agent identity: set [process] run_as_user or host.user, or use an image whose USER is not root"
                ),
            );
        }
    }

    fn endpoint(&mut self, p: &Charter, i: usize, e: &Endpoint) {
        let field = format!("endpoint[{i}]");
        let label = endpoint_label(e);
        let port = endpoint_port(e);
        let inspected = !matches!(e.protocol.as_str(), "" | "tcp");

        if let Some(j) = p.endpoints[..i].iter().position(|earlier| {
            endpoint_port(earlier) == port && earlier.host.eq_ignore_ascii_case(&e.host)
        }) {
            self.add(
                Severity::Warn,
                field.clone(),
                format!(
                    "unreachable: endpoint[{j}] already covers {}:{port} (first match wins)",
                    e.host
                ),
            );
        }
        if !e.credential.is_empty() && !inspected {
            self.add(
                Severity::Error,
                format!("{field}.credential"),
                format!(
                    "endpoint {label:?} injects credential {:?} but protocol is tcp; credentials are only attached to inspected protocols (rest, websocket, mcp, json-rpc)",
                    e.credential
                ),
            );
        }
        if !e.binaries.is_empty() {
            self.binaries(p, &field, label, e);
        }
        if e.mode == "audit" {
            self.add(
                Severity::Warn,
                format!("{field}.mode"),
                format!(
                    "endpoint {label:?} is in audit mode; requests that would be denied are recorded and still forwarded"
                ),
            );
        }
        // The egress gate lets the first matching hostname rule veto an
        // endpoint, mirroring how it decides plain hostnames.
        if p.network
            .rules
            .iter()
            .find(|r| hostname_pattern_covers(&r.hostname, &e.host))
            .is_some_and(|r| !is_allow_verdict(&r.verdict))
        {
            self.add(
                Severity::Warn,
                field.clone(),
                format!(
                    "endpoint {label:?}: host {:?} is denied by a [[network.rule]]; the explicit network deny wins and the endpoint is unreachable",
                    e.host
                ),
            );
        }
        if e.health_path.contains("..") || e.health_path.to_ascii_lowercase().contains("%2f") {
            self.add(
                Severity::Error,
                format!("{field}.health_path"),
                format!(
                    "health_path {:?} contains \"..\" or an encoded \"/\"; the broker refuses such paths, so the breaker never closes early",
                    e.health_path
                ),
            );
        } else if !e.health_path.is_empty() && e.health_path.contains('?') {
            self.add(
                Severity::Warn,
                format!("{field}.health_path"),
                "health_path carries a query string; it is sent verbatim on every probe",
            );
        }
        for (kind, rules) in [("allow", &e.allow), ("deny", &e.deny)] {
            for (j, r) in rules.iter().enumerate() {
                self.request_rule(e, &format!("{field}.{kind}[{j}]"), kind, r);
            }
        }
    }

    fn request_rule(&mut self, e: &Endpoint, field: &str, kind: &str, r: &RequestRule) {
        if r.path.contains("..") || r.path.to_ascii_lowercase().contains("%2f") {
            self.add(
                Severity::Error,
                format!("{field}.path"),
                format!(
                    "path {:?} contains \"..\" or an encoded \"/\"; such requests are always refused, so this rule never matches",
                    r.path
                ),
            );
        }
        if kind == "deny" {
            if r.method.is_empty() && r.path.is_empty() && r.tool.is_empty() {
                self.add(
                    Severity::Warn,
                    field.to_owned(),
                    "deny rule sets no method, path or tool; it matches every request to this endpoint",
                );
            }
            if r.max_calls > 0 {
                self.add(
                    Severity::Warn,
                    format!("{field}.max_calls"),
                    "max_calls on a deny rule has no effect; budgets apply to allow rules",
                );
            }
            return;
        }
        if e.protocol == "mcp" {
            if !r.tool.is_empty() && !r.method.is_empty() && r.method != "tools/call" {
                self.add(
                    Severity::Warn,
                    format!("{field}.tool"),
                    format!(
                        "tool {:?} only matches method \"tools/call\", but the rule's method is {:?}; it never matches",
                        r.tool, r.method
                    ),
                );
            }
            let calls_tools = !r.tool.is_empty() || r.method == "tools/call";
            if calls_tools && matches!(r.effect.as_str(), "" | "irreversible") {
                self.add(
                    Severity::Warn,
                    format!("{field}.effect"),
                    "MCP tool calls matched by this rule are untagged or irreversible and require approval; tag effect = \"read\" or \"write\" to allow them directly",
                );
            }
        }
    }
}

pub(super) fn endpoint_label(e: &Endpoint) -> &str {
    if e.name.is_empty() { &e.host } else { &e.name }
}

pub(super) fn endpoint_port(e: &Endpoint) -> u16 {
    if e.port == 0 { 443 } else { e.port }
}
