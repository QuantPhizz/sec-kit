//! Agency FinOps cost-leak rules (Spec 04 §4).

use std::path::Path;

use sec_kit_core::{Finding, Profile, Severity};

/// Frontier model identifiers that dominate token spend.
const FRONTIER_MODELS: &[&str] = &[
    "gpt-4o",
    "gpt-4-turbo",
    "gpt-4.1",
    "o1",
    "o1-preview",
    "o1-mini",
    "o3",
    "o3-mini",
    "o4-mini",
    "claude-3-opus",
    "claude-3-5-sonnet",
    "claude-3.5-sonnet",
    "claude-3-7-sonnet",
    "claude-sonnet-4",
    "claude-opus-4",
    "gemini-1.5-pro",
    "gemini-2.5-pro",
];

/// Cache / routing hints that neutralise a frontier-call finding.
const CACHE_HINTS: &[&str] = &[
    "cache_control",
    "prompt_caching",
    "cachedcontent",
    "cache_creation",
    "ephemeral",
    "cache=true",
    "cachedinputtokens",
];

/// Cheap-model routing hints.
const CHEAP_MODEL_HINTS: &[&str] = &[
    "gpt-4o-mini",
    "o4-mini",
    "o3-mini",
    "claude-haiku",
    "gemini-flash",
    "gemini-2.0-flash",
    "llama-3.1-8b",
    "mistral-small",
];

/// Result of scanning one file for FinOps issues.
pub fn scan_file(relative: &Path, contents: &str) -> Vec<Finding> {
    let lower = contents.to_ascii_lowercase();
    let name = relative
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_cron_like = is_cron_file(relative, &name);
    let mut findings = Vec::new();

    if is_cron_like && has_every_minute_schedule(&lower) && lacks_concurrency_guard(&lower) {
        findings.push(
            Finding::named(
                "FINOPS-001",
                "Unbounded one-minute schedule",
                Severity::High,
            )
            .with_min_profile(Profile::Agency)
            .with_plain_summary(
                "A job runs every minute without a lock or backoff. If the work takes longer than a minute, runs overlap and multiply cloud spend.",
            )
            .with_technical_detail(format!(
                "{}: every-minute schedule with no concurrency guard",
                relative.display()
            ))
            .with_location(relative.display().to_string())
            .with_remediation(
                "Increase the interval, add an idempotency/lock guard, or switch to an event-driven trigger.",
            )
            .with_compliance_tag("FINOPS-COST-LEAK"),
        );
    }

    if let Some(model) = frontier_call_without_cache(&lower) {
        findings.push(
            Finding::named(
                "FINOPS-002",
                "Uncached frontier LLM call",
                Severity::High,
            )
            .with_min_profile(Profile::Agency)
            .with_plain_summary(
                "A frontier model is called without prompt caching or routing. Repeated bulk work at this tier is usually the largest line on an AI bill.",
            )
            .with_technical_detail(format!(
                "{}: frontier model `{model}` with no cache or cheap-model routing",
                relative.display()
            ))
            .with_location(relative.display().to_string())
            .with_remediation(
                "Enable prompt caching, add response caching, or route bulk/classification tasks to mini/flash models.",
            )
            .with_compliance_tag("FINOPS-COST-LEAK"),
        );
    }

    if let Some(pattern) = unbounded_subscription(&lower) {
        findings.push(
            Finding::named(
                "FINOPS-003",
                "Unbounded realtime listener",
                Severity::Medium,
            )
            .with_min_profile(Profile::Agency)
            .with_plain_summary(
                "A realtime subscription streams an unbounded collection, or reconnects in a tight loop. Both drive runaway read volume and connection charges.",
            )
            .with_technical_detail(format!(
                "{}: {pattern}",
                relative.display()
            ))
            .with_location(relative.display().to_string())
            .with_remediation(
                "Add a query `.limit()` or server-side filter and use capped exponential backoff with jitter.",
            )
            .with_compliance_tag("FINOPS-COST-LEAK"),
        );
    }

    if let Some(pattern) = untimed_network_loop(&lower) {
        findings.push(
            Finding::named(
                "FINOPS-004",
                "Serial network loop without timeouts",
                Severity::Medium,
            )
            .with_min_profile(Profile::Agency)
            .with_plain_summary(
                "A loop performs serial network calls with no timeout. A single stalled request holds the worker and inflates billed compute time.",
            )
            .with_technical_detail(format!("{}: {pattern}", relative.display()))
            .with_location(relative.display().to_string())
            .with_remediation(
                "Set explicit connect/read timeouts and bound concurrency (`buffer_unordered` or a bounded pool).",
            )
            .with_compliance_tag("FINOPS-COST-LEAK"),
        );
    }

    findings
}

/// Cron-style files and CI/YAML configs that can carry schedules.
fn is_cron_file(relative: &Path, name: &str) -> bool {
    let text = relative.to_string_lossy().to_ascii_lowercase();
    name == "crontab"
        || text.contains("cron")
        || name.ends_with(".yml")
        || name.ends_with(".yaml")
        || name == "vercel.json"
        || name == "wrangler.toml"
}

fn has_every_minute_schedule(lower: &str) -> bool {
    lower.contains("* * * * *")
        || lower.contains("every 1 minutes")
        || lower.contains("every 1 minute")
        || lower.contains("schedule: '* * * * *'")
        || lower.contains("schedule: \"* * * * *\"")
}

fn lacks_concurrency_guard(lower: &str) -> bool {
    !(lower.contains("concurrency")
        || lower.contains("lock")
        || lower.contains("mutex")
        || lower.contains("idempot")
        || lower.contains("backoff"))
}

/// Detect a frontier model reference without caching or cheap routing.
fn frontier_call_without_cache(lower: &str) -> Option<&'static str> {
    let model = FRONTIER_MODELS
        .iter()
        .find(|model| lower.contains(&model.to_ascii_lowercase()))?;
    let cached = CACHE_HINTS.iter().any(|hint| lower.contains(hint));
    let routed = CHEAP_MODEL_HINTS.iter().any(|hint| lower.contains(hint));
    if cached || routed { None } else { Some(model) }
}

/// Detect unbounded realtime subscriptions.
fn unbounded_subscription(lower: &str) -> Option<&'static str> {
    if lower.contains("onsnapshot(") && !lower.contains("limit(") {
        return Some("Firestore onSnapshot without limit()");
    }
    if lower.contains("postgres_changes") && !lower.contains("filter:") {
        return Some("Supabase postgres_changes subscription without filter");
    }
    if lower.contains("onclose")
        && lower.contains("websocket")
        && !(lower.contains("backoff") || lower.contains("jitter") || lower.contains("settimeout"))
    {
        return Some("WebSocket reconnect without exponential backoff");
    }
    None
}

/// Detect serial network loops without explicit timeouts.
fn untimed_network_loop(lower: &str) -> Option<&'static str> {
    let in_loop = lower.contains("for ") || lower.contains("while ") || lower.contains(".map(");
    if !in_loop {
        return None;
    }
    if lower.contains("reqwest::client::new()") && !lower.contains(".timeout(") {
        return Some("reqwest client without .timeout()");
    }
    if (lower.contains("requests.get(") || lower.contains("requests.post("))
        && !lower.contains("timeout=")
    {
        return Some("python requests call without timeout=");
    }
    if (lower.contains("await fetch(") || lower.contains("return fetch("))
        && !lower.contains("abortsignal.timeout")
    {
        return Some("fetch() without AbortSignal.timeout");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::Domain;

    #[test]
    fn detects_every_minute_cron_without_lock() {
        let findings = scan_file(Path::new("ops/crontab"), "* * * * * /usr/bin/run-sync\n");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "FINOPS-001");
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn concurrency_guard_suppresses_cron() {
        let findings = scan_file(
            Path::new("ops/crontab"),
            "* * * * * flake8 . # concurrency: single-flight lock\n",
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn friendly_cron_interval_is_clean() {
        let findings = scan_file(Path::new("wrangler.toml"), "crons = [\"*/15 * * * *\"]\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_uncached_frontier_call() {
        let findings = scan_file(
            Path::new("src/llm.ts"),
            "const res = await openai.chat.completions.create({ model: \"gpt-4o\" });\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "FINOPS-002"));
    }

    #[test]
    fn caching_or_routing_suppresses_frontier_finding() {
        let cached = scan_file(
            Path::new("src/llm.ts"),
            "model: 'claude-sonnet-4', cache_control: { type: 'ephemeral' }\n",
        );
        assert!(cached.is_empty());

        let routed = scan_file(
            Path::new("src/llm.py"),
            "model='gpt-4o' if complex else 'gpt-4o-mini'\n",
        );
        assert!(routed.is_empty());
    }

    #[test]
    fn detects_unbounded_firestore_listener() {
        let findings = scan_file(
            Path::new("src/db.ts"),
            "db.collection('m').onSnapshot(snap => handle(snap));\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "FINOPS-003"));
    }

    #[test]
    fn limited_listener_is_clean() {
        let findings = scan_file(
            Path::new("src/db.ts"),
            "db.collection('m').limit(50).onSnapshot(snap => handle(snap));\n",
        );
        assert!(!findings.iter().any(|f| f.rule_id == "FINOPS-003"));
    }

    #[test]
    fn detects_supabase_subscription_without_filter() {
        let findings = scan_file(
            Path::new("src/realtime.ts"),
            "supabase.channel('x').on('postgres_changes', handler);\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "FINOPS-003"));
    }

    #[test]
    fn detects_untimed_reqwest_loop() {
        let findings = scan_file(
            Path::new("src/sync.rs"),
            "for url in urls {\n    let c = reqwest::Client::new();\n    c.get(url).send().await?;\n}\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "FINOPS-004"));
    }

    #[test]
    fn timeout_suppresses_network_loop() {
        let findings = scan_file(
            Path::new("src/sync.rs"),
            "for url in urls {\n    let c = reqwest::Client::builder().timeout(d).build()?;\n}\n",
        );
        assert!(!findings.iter().any(|f| f.rule_id == "FINOPS-004"));
    }

    #[test]
    fn detects_python_requests_without_timeout() {
        let findings = scan_file(
            Path::new("jobs/sync.py"),
            "for row in rows:\n    requests.get(row['url'])\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "FINOPS-004"));
    }

    #[test]
    fn timed_python_requests_are_clean() {
        let findings = scan_file(
            Path::new("jobs/sync.py"),
            "for row in rows:\n    requests.get(row['url'], timeout=5)\n",
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn detector_needles_do_not_self_match() {
        // A rule table containing the literal "fetch(" is not a network call.
        let findings = scan_file(
            Path::new("src/rules.rs"),
            "needles: &[\"fetch(\"], for candidate in NEEDLES { }",
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn findings_are_agency_gated() {
        let findings = scan_file(Path::new("crontab"), "* * * * * job\n");
        assert_eq!(findings[0].min_profile, Profile::Agency);
        assert_eq!(findings[0].domain, Domain::FinOpsEfficiency);
    }

    #[test]
    fn bounded_code_has_zero_false_positives() {
        let clean =
            "for item in items { client.get(url).timeout(d).send()?; }\nmodel: 'gpt-4o-mini'\n";
        assert!(scan_file(Path::new("src/ok.rs"), clean).is_empty());
    }
}
