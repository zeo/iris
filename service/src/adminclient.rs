//! the elevated one-shot that performs rule mutations over the admin pipe, then
//! exits with 0 on success or non-zero on failure. the UI launches it with a
//! UAC prompt; the admin pipe's DACL means only an elevated process can reach
//! the engine here, so changing a firewall rule requires elevation.

use anyhow::{bail, Context};
use iris_core::{AppId, BackupRule, Direction, FirewallMode, Rule, RuleAction, BACKUP_MAX_BYTES};
use iris_ipc::message::{ClientMessage, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport;
use std::path::Path;

/// what one elevated run performs: a single mutation, or a whole backup file
enum Op {
    Single(ClientMessage),
    Import(Vec<BackupRule>),
}

/// `args` begins with the rule flag (e.g. `--rule-add`) and its operands.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let op = build_op(args)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(exec(op))
}

/// every flag `build_op` understands, so `main` routes all of them here
pub const FLAGS: &[&str] = &[
    "--rule-add",
    "--rule-add-json",
    "--cap",
    "--quota",
    "--profiles-json",
    "--firewall-mode",
    "--trust-signed",
    "--rule-remove",
    "--rule-enable",
    "--rule-import",
    "--grant-rules",
    "--proposal-accept",
    "--plugin-grant",
    "--plugin-enable",
];

fn build_op(args: &[String]) -> anyhow::Result<Op> {
    match args.first().map(String::as_str) {
        Some("--rule-add") => {
            let path = args.get(1).context("rule-add: missing app path")?;
            let direction = parse_direction(args.get(2).map(String::as_str))?;
            let action = parse_action(args.get(3).map(String::as_str))?;
            Ok(Op::Single(ClientMessage::AddRule {
                req: 1,
                rule: Rule::new(AppId::from_path(path), direction, action),
            }))
        }
        // a rule limited to hosts, ports, or a protocol, or one that expires,
        // travels whole as json
        Some("--rule-add-json") => {
            let json = args.get(1).context("rule-add-json: missing rule")?;
            let rule: Rule = serde_json::from_str(json).context("rule-add-json: not a rule")?;
            if rule.app.0.trim().is_empty() {
                bail!("rule-add-json: empty application path");
            }
            Ok(Op::Single(ClientMessage::AddRule { req: 1, rule }))
        }
        Some("--cap") => {
            let path = args.get(1).context("cap: missing app path")?;
            let rate = |arg: Option<&String>| match arg.map(String::as_str) {
                Some("off") | None => Ok(None),
                Some(rate) => rate.parse().map(Some).context("cap: rate must be bytes per second"),
            };
            if args.get(2).is_none() {
                bail!("cap: missing rate");
            }
            Ok(Op::Single(ClientMessage::SetCap {
                req: 1,
                app: AppId::from_path(path),
                up_bytes_per_sec: rate(args.get(2))?,
                down_bytes_per_sec: rate(args.get(3))?,
            }))
        }
        Some("--quota") => {
            let path = args.get(1).context("quota: missing app path")?;
            let limit = match args.get(2).map(String::as_str) {
                Some("off") => None,
                Some(json) => Some(serde_json::from_str(json).context("quota: not a quota limit")?),
                None => bail!("quota: missing limit"),
            };
            Ok(Op::Single(ClientMessage::SetQuota { req: 1, app: Some(AppId::from_path(path)), limit }))
        }
        Some("--profiles-json") => {
            #[derive(serde::Deserialize)]
            struct Profiles {
                profiles: Vec<iris_core::Profile>,
                manual: Option<String>,
            }
            let json = args.get(1).context("profiles-json: missing profiles")?;
            let Profiles { profiles, manual } =
                serde_json::from_str(json).context("profiles-json: not a profile list")?;
            Ok(Op::Single(ClientMessage::SetProfiles { req: 1, profiles, manual }))
        }
        Some("--firewall-mode") => {
            let mode = args
                .get(1)
                .and_then(|mode| FirewallMode::parse(mode))
                .context("firewall mode must be ask, notify, or lockdown")?;
            Ok(Op::Single(ClientMessage::SetFirewallMode { req: 1, mode }))
        }
        Some("--trust-signed") => {
            let trust = args
                .get(1)
                .and_then(|trust| trust.parse().ok())
                .context("trust-signed must be true or false")?;
            Ok(Op::Single(ClientMessage::SetTrustSigned { req: 1, trust }))
        }
        Some("--rule-remove") => {
            let id = parse_id(args.get(1))?;
            Ok(Op::Single(ClientMessage::RemoveRule { req: 1, id }))
        }
        Some("--rule-enable") => {
            let id = parse_id(args.get(1))?;
            let enabled = matches!(args.get(2).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetRuleEnabled {
                req: 1,
                id,
                enabled,
            }))
        }
        Some("--rule-import") => {
            let path = args.get(1).context("rule-import: missing file path")?;
            Ok(Op::Import(read_backup(Path::new(path))?))
        }
        // the one-time authorization that lets this desktop account change rules
        // afterwards without another prompt
        Some("--grant-rules") => {
            let granted = args
                .get(1)
                .and_then(|granted| granted.parse().ok())
                .context("grant-rules must be true or false")?;
            Ok(Op::Single(ClientMessage::SetRuleGrant { req: 1, granted }))
        }
        Some("--proposal-accept") => {
            let id = parse_id(args.get(1))?;
            Ok(Op::Single(ClientMessage::ResolveProposal {
                req: 1,
                id,
                accept: true,
            }))
        }
        // consent for an installed plugin; caps and egress are comma lists, and
        // the engine clamps both to what the manifest declares
        Some("--plugin-grant") => {
            let id = args.get(1).context("plugin-grant: missing plugin id")?;
            let list = |arg: Option<&String>| -> Vec<String> {
                arg.map(|raw| raw.split(',').filter(|s| !s.is_empty()).map(String::from).collect())
                    .unwrap_or_default()
            };
            Ok(Op::Single(ClientMessage::GrantPlugin {
                req: 1,
                id: id.clone(),
                caps: list(args.get(2)),
                egress: list(args.get(3)),
            }))
        }
        Some("--plugin-enable") => {
            let id = args.get(1).context("plugin-enable: missing plugin id")?;
            let enabled = matches!(args.get(2).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetPluginEnabled { req: 1, id: id.clone(), enabled }))
        }
        _ => bail!("unknown rule command"),
    }
}

fn read_backup(path: &Path) -> anyhow::Result<Vec<BackupRule>> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.len() > BACKUP_MAX_BYTES {
        bail!("{} is too large to be a rules backup", path.display());
    }
    let json =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    iris_core::parse_backup(&json).map_err(anyhow::Error::msg)
}

fn parse_id(s: Option<&String>) -> anyhow::Result<i64> {
    s.and_then(|s| s.parse().ok())
        .context("expected a numeric rule id")
}

fn parse_direction(s: Option<&str>) -> anyhow::Result<Direction> {
    match s {
        Some("inbound") => Ok(Direction::Inbound),
        Some("outbound") => Ok(Direction::Outbound),
        _ => bail!("direction must be inbound or outbound"),
    }
}

fn parse_action(s: Option<&str>) -> anyhow::Result<RuleAction> {
    match s {
        Some("allow") => Ok(RuleAction::Allow),
        Some("block") => Ok(RuleAction::Block),
        _ => bail!("action must be allow or block"),
    }
}

async fn exec(op: Op) -> anyhow::Result<()> {
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        transport::connect_admin(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("the engine did not answer the admin channel in time"))?
    .context("could not open the admin channel (is the engine running?)")?;
    let (mut recv, mut send) = transport::split(stream);

    transport::write_frame(
        &mut send,
        &ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    match transport::read_frame::<_, ServerMessage>(&mut recv).await? {
        Some(ServerMessage::Welcome { protocol, .. }) if protocol == PROTOCOL_VERSION => {}
        _ => bail!("engine protocol mismatch"),
    }

    match op {
        Op::Single(command) => match request(&mut recv, &mut send, command).await? {
            Reply::Error(e) => bail!("{e}"),
            _ => Ok(()),
        },
        Op::Import(entries) => {
            // the store replaces an existing rule for the same app + direction,
            // so re-importing a backup converges instead of piling up duplicates
            for entry in entries {
                let rule = entry.to_rule();
                let added = request(
                    &mut recv,
                    &mut send,
                    ClientMessage::AddRule { req: 1, rule },
                )
                .await?;
                let stored = match added {
                    Reply::RuleAdded(stored) => stored,
                    Reply::Error(e) => bail!("{}: {e}", entry.app),
                    _ => bail!("{}: unexpected engine reply", entry.app),
                };
                if !entry.enabled {
                    let paused = ClientMessage::SetRuleEnabled {
                        req: 1,
                        id: stored.id,
                        enabled: false,
                    };
                    if let Reply::Error(e) = request(&mut recv, &mut send, paused).await? {
                        bail!("{}: {e}", entry.app);
                    }
                }
            }
            Ok(())
        }
    }
}

async fn request(
    recv: &mut transport::RecvHalf,
    send: &mut transport::SendHalf,
    command: ClientMessage,
) -> anyhow::Result<Reply> {
    let work = async {
        transport::write_frame(send, &command).await?;
        loop {
            match transport::read_frame::<_, ServerMessage>(recv).await? {
                Some(ServerMessage::Reply { result, .. }) => return Ok(result),
                Some(_) => continue,
                None => bail!("the engine closed the connection"),
            }
        }
    };
    // the elevated run outlives a UAC prompt the user is watching, but it must
    // never hang forever on an engine that stopped answering
    match tokio::time::timeout(std::time::Duration::from_secs(30), work).await {
        Ok(result) => result,
        Err(_) => bail!("the engine did not answer in time"),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_op, FLAGS};

    #[test]
    fn a_rule_grant_has_to_be_asked_for_in_full() {
        let build = |args: &[&str]| build_op(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
        assert!(build(&["--grant-rules", "true"]).is_ok());
        assert!(build(&["--grant-rules", "false"]).is_ok());
        assert!(build(&["--grant-rules"]).is_err());
        assert!(build(&["--grant-rules", "flase"]).is_err());
    }

    #[test]
    fn every_routed_flag_is_one_build_op_knows() {
        for flag in FLAGS {
            if let Err(error) = build_op(&[flag.to_string()]) {
                assert_ne!(error.to_string(), "unknown rule command", "{flag}");
            }
        }
    }

    #[test]
    fn an_unlisted_flag_is_refused() {
        assert!(!FLAGS.contains(&"--console"));
        let error = build_op(&["--nope".to_string()]).err().unwrap();
        assert_eq!(error.to_string(), "unknown rule command");
    }

    #[test]
    fn a_json_quota_reaches_the_parser() {
        let args = ["--quota", "C:\\a b\\app.exe", r#"{"period":"day","bytes":1,"reset_day":1}"#]
            .map(String::from);
        assert!(build_op(&args).is_ok());
        let slow = r#"{"period":"day","bytes":1,"reset_day":1,"action":{"throttle":{"bytes_per_sec":2048}}}"#;
        match build_op(&["--quota", "C:\\app.exe", slow].map(String::from)) {
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::SetQuota { limit: Some(limit), .. })) => {
                assert_eq!(limit.action, iris_core::QuotaAction::Throttle { bytes_per_sec: 2048 });
            }
            _ => panic!("expected a throttle quota"),
        }
    }

    #[test]
    fn a_plugin_grant_splits_its_lists() {
        let args = ["--plugin-grant", "geo", "enrich:endpoint,ui:panel", ""].map(String::from);
        match build_op(&args) {
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::GrantPlugin { id, caps, egress, .. })) => {
                assert_eq!(id, "geo");
                assert_eq!(caps, ["enrich:endpoint", "ui:panel"]);
                assert!(egress.is_empty());
            }
            _ => panic!("expected a plugin grant"),
        }
    }

    #[test]
    fn a_plugin_flag_needs_an_id() {
        assert!(build_op(&["--plugin-grant".to_string()]).is_err());
        assert!(build_op(&["--plugin-enable".to_string()]).is_err());
    }
}
