//! answers a held connection when iris already has the answer, so an update or
//! a signed program does not put the same question in front of the user again.
//! nothing here goes by a name or a folder alone: an allow always rests on a
//! signature windows verified against the file's own bytes

use crate::platform::PendingConnection;
use crate::rules::{RuleStore, QUOTA_LABEL, SIGNED_LABEL};
use iris_core::{AppId, Direction, Rule, RuleAction, StoredRule};
use iris_store::{Fingerprint, Store};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

/// checked files, remembered until they change: verifying a signature reads
/// the whole program
#[derive(Default)]
pub struct Signers {
    files: HashMap<String, Fingerprint>,
}

const SIGNERS_CAP: usize = 1024;

impl Signers {
    /// the file's current fingerprint, or none when it is gone. checking a new
    /// or changed file takes one from `budget`, and gives none once that is out
    pub fn check(&mut self, path: &str, budget: &mut u32) -> Option<Fingerprint> {
        if iris_core::is_network_path(path) {
            return None;
        }
        let meta = std::fs::metadata(path).ok()?;
        let modified = meta.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok());
        let modified_ms = modified.map_or(0, |since| since.as_millis() as u64);
        if let Some(known) = self.files.get(path) {
            if (known.size, known.modified_ms) == (meta.len(), modified_ms) {
                return Some(known.clone());
            }
        }
        *budget = budget.checked_sub(1)?;
        if self.files.len() >= SIGNERS_CAP {
            self.files.clear();
        }
        let current = Fingerprint { size: meta.len(), modified_ms, signer: signer(path) };
        self.files.insert(path.to_owned(), current.clone());
        Some(current)
    }

    /// the same, read from the file as it is now. size and time can be set back
    /// after a file is swapped, so a remembered answer must not open the firewall
    fn recheck(&mut self, path: &str) -> Option<Fingerprint> {
        self.files.remove(path);
        self.check(path, &mut 1)
    }
}

fn signer(path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        crate::platform::signer(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// programs that run whatever they are handed, so their own signature says
/// nothing about what is behind the connection
const LAUNCHERS: &[&str] = &[
    "bash", "bitsadmin", "bun", "certutil", "cmd", "cscript", "curl", "deno", "dotnet", "hh", "installutil", "java",
    "javaw", "msbuild", "mshta", "msiexec", "node", "perl", "php", "powershell", "powershell_ise", "pwsh", "python",
    "pythonw", "regasm", "regsvcs", "regsvr32", "ruby", "rundll32", "ssh", "wget", "wmic", "wscript", "wsl",
];

fn is_launcher(name: &str) -> bool {
    let name = name.trim().to_lowercase();
    let stem = name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem);
    // python3.12 and node20 are still python and node
    let unnumbered = stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    LAUNCHERS.contains(&stem) || LAUNCHERS.contains(&unnumbered)
}

/// whether `app` is one, under this name or the one it was built with. a signed
/// file that names neither is not trusted to be anything else
fn runs_anything(app: &AppId) -> bool {
    #[cfg(windows)]
    let built_as = crate::platform::original_name(app.as_str());
    #[cfg(not(windows))]
    let built_as: Option<String> = None;
    is_launcher(app.file_name()) || built_as.is_none_or(|name| is_launcher(&name))
}

/// whether a verified signature is enough to let `app` connect without asking
pub fn vouched(app: &AppId, file: &Fingerprint) -> bool {
    file.signer.is_some() && !runs_anything(app)
}

/// the path with every version number in its folders blanked, so two installs
/// of one app side by side, `app-1.0.9` and `app-1.0.10`, compare equal. a
/// lone number in a longer name, as in `app1`, tells two programs apart instead
fn unversioned(path: &str) -> String {
    let file_at = path.rfind(['\\', '/']).map_or(0, |at| at + 1);
    let mut out = String::with_capacity(path.len());
    for folder in path[..file_at].split_inclusive(['\\', '/']) {
        let name = folder.trim_end_matches(['\\', '/']);
        let whole = name.strip_prefix('v').unwrap_or(name);
        if !whole.is_empty() && whole.bytes().all(|byte| byte.is_ascii_digit()) {
            out.push('#');
            out.push_str(&folder[name.len()..]);
            continue;
        }
        let mut rest = folder;
        while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
            let len = rest[start..].find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len() - start);
            let number = &rest[start..start + len];
            out.push_str(&rest[..start]);
            out.push_str(if number.trim_end_matches('.').contains('.') { "#" } else { number });
            rest = &rest[start + len..];
        }
        out.push_str(rest);
    }
    out.push_str(&path[file_at..]);
    out
}

/// the rules an app's update should inherit from the version it replaced. a
/// block always carries over; an allow only when `same_signer` says the new
/// file comes from the same publisher
fn inherited(
    app: &AppId,
    direction: Direction,
    rules: &[StoredRule],
    trusted: &[String],
    same_signer: impl Fn(&str) -> bool,
) -> Vec<Rule> {
    let shape = unversioned(app.as_str());
    let older = |path: &str| path != app.as_str() && unversioned(path) == shape;
    let latest = rules
        .iter()
        .filter(|stored| stored.enabled && stored.rule.direction == direction && stored.rule.scope.is_whole_app())
        .filter(|stored| older(stored.rule.app.as_str()))
        .max_by_key(|stored| stored.id);
    let Some(latest) = latest else {
        // accepted before ask mode existed, so there is a decision but no rule. it
        // was about connecting out, so letting others connect in is asked about
        let accepted = direction == Direction::Outbound;
        return match trusted.iter().find(|path| accepted && older(path) && same_signer(path)) {
            Some(_) => vec![Rule::new(app.clone(), direction, RuleAction::Allow)],
            None => Vec::new(),
        };
    };
    let from = &latest.rule.app;
    let verified = same_signer(from.as_str());
    rules
        .iter()
        .filter(|stored| stored.enabled && stored.rule.app == *from && stored.rule.direction == direction)
        .filter(|stored| stored.rule.label.as_deref() != Some(QUOTA_LABEL))
        .filter(|stored| verified || stored.rule.action == RuleAction::Block)
        .map(|stored| Rule { app: app.clone(), ..stored.rule.clone() })
        .collect()
}

/// answer what can be answered and return the connections the user still has to
/// decide about
pub fn settle(
    pending: Vec<PendingConnection>,
    rules: &Mutex<RuleStore>,
    store: &Mutex<Store>,
    signers: &mut Signers,
) -> Vec<PendingConnection> {
    let mut answers: HashMap<(AppId, Direction), bool> = HashMap::new();
    pending
        .into_iter()
        .filter(|connection| {
            let key = (connection.app.clone(), connection.direction);
            !*answers
                .entry(key)
                .or_insert_with_key(|(app, direction)| answer(app, *direction, rules, store, signers))
        })
        .collect()
}

fn answer(
    app: &AppId,
    direction: Direction,
    rules: &Mutex<RuleStore>,
    store: &Mutex<Store>,
    signers: &mut Signers,
) -> bool {
    // no lock is held while a signature is verified, which can take a while
    let (known, trust_signed) = {
        let rules = rules.lock().unwrap_or_else(|error| error.into_inner());
        (rules.list(), rules.trust_signed())
    };
    let own = known
        .iter()
        .find(|stored| stored.rule.app == *app && stored.rule.direction == direction && stored.rule.scope.is_whole_app());
    if let Some(own) = own {
        // a denial still queued from before its rule went in needs no prompt,
        // and a rule the user switched off means they want to be asked
        return own.enabled && !own.filter_ids.is_empty();
    }
    let mut file = signers.check(app.as_str(), &mut 1);

    let (trusted, signers_before) = {
        let store = store.lock().unwrap_or_else(|error| error.into_inner());
        let shape = unversioned(app.as_str());
        let trusted = store.trusted_apps();
        let signers_before: HashMap<String, String> = trusted
            .iter()
            .chain(known.iter().map(|stored| &stored.rule.app.0))
            .filter(|path| unversioned(path) == shape)
            .filter_map(|path| Some((path.clone(), store.fingerprint(path)?.signer?)))
            .collect();
        (trusted, signers_before)
    };
    let answers = |file: Option<&Fingerprint>| {
        let signer = file.and_then(|file| file.signer.as_deref());
        let same_signer = |path: &str| signer.is_some() && signers_before.get(path).map(String::as_str) == signer;
        let mut adding = inherited(app, direction, &known, &trusted, same_signer);
        if adding.is_empty() && trust_signed && direction == Direction::Outbound {
            if let Some(signer) = file.filter(|file| vouched(app, file)).and(signer) {
                let label = Some(format!("{SIGNED_LABEL}{signer}"));
                adding.push(Rule { label, ..Rule::new(app.clone(), direction, RuleAction::Allow) });
            }
        }
        adding
    };
    let mut adding = answers(file.as_ref());
    if adding.iter().any(|rule| rule.action == RuleAction::Allow) {
        file = signers.recheck(app.as_str());
        adding = answers(file.as_ref());
    }
    let Some(standing) = adding.iter().find(|rule| rule.scope.is_whole_app()).cloned() else {
        // only narrower blocks carried over; put them in force, but still ask
        adding.retain(|rule| !known.iter().any(|stored| stored.rule.same_slot(rule)));
        let _ = enforce(adding, rules);
        return false;
    };
    if let Err(error) = enforce(adding, rules) {
        tracing::warn!(app = app.as_str(), "could not answer for an app iris recognizes: {error}");
        return false;
    }
    let label = standing.label.as_deref().unwrap_or("an earlier version");
    tracing::info!(app = app.as_str(), action = ?standing.action, label, "answered without asking");

    let store = store.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(file) = &file {
        store.replace_fingerprint(app.as_str(), file);
    }
    // a signature is no decision of the user's, so it is not kept as one
    if !is_signed_rule(&standing) && standing.lifetime.is_permanent() {
        store.ensure_app(app.as_str(), None, crate::monitor::now_ms());
        store.set_app_decision(app.as_str(), standing.action);
    }
    true
}

fn enforce(adding: Vec<Rule>, rules: &Mutex<RuleStore>) -> anyhow::Result<()> {
    let mut rules = rules.lock().unwrap_or_else(|error| error.into_inner());
    adding.into_iter().try_for_each(|rule| rules.add(rule).map(drop))
}

/// whether iris made `rule` because of a signature rather than the user
pub fn is_signed_rule(rule: &Rule) -> bool {
    rule.label.as_deref().is_some_and(|label| label.starts_with(SIGNED_LABEL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{Endpoint, Protocol, RuleScope};

    const OLD: &str = r"c:\users\a\appdata\local\discord\app-1.0.9034\discord.exe";
    const NEW: &str = r"c:\users\a\appdata\local\discord\app-1.0.9035\discord.exe";

    fn app(path: &str) -> AppId {
        AppId(path.into())
    }

    fn stored(id: i64, path: &str, action: RuleAction, scope: RuleScope) -> StoredRule {
        let rule = Rule { scope, ..Rule::new(app(path), Direction::Outbound, action) };
        StoredRule { id, rule, filter_ids: vec![1], enabled: true }
    }

    fn whole(id: i64, path: &str, action: RuleAction) -> StoredRule {
        stored(id, path, action, RuleScope::default())
    }

    fn only(protocol: Protocol) -> RuleScope {
        RuleScope { protocol: Some(protocol), ..RuleScope::default() }
    }

    fn actions(rules: Vec<Rule>) -> Vec<RuleAction> {
        assert!(rules.iter().all(|rule| rule.app == app(NEW)));
        rules.into_iter().map(|rule| rule.action).collect()
    }

    #[test]
    fn only_a_version_in_a_folder_name_may_differ() {
        let same = |a, b| unversioned(a) == unversioned(b);
        assert!(same(OLD, NEW));
        assert!(same(
            r"c:\program files\windowsapps\spotify_1.2.52.0_x64__zp\spotify.exe",
            r"c:\program files\windowsapps\spotify_1.2.53.0_x64__zp\spotify.exe"
        ));
        assert!(!same(OLD, r"c:\users\a\appdata\local\discord\app-1.0.9035\update.exe"));
        assert!(!same(OLD, r"c:\users\a\downloads\app-1.0.9035\discord.exe"));
        assert!(same(r"c:\apps\tool\v7\tool.exe", r"c:\apps\tool\v8\tool.exe"));
        assert!(same("/opt/tool/120/tool", "/opt/tool/121/tool"));
        assert!(!same(r"c:\ex\app1\tool.exe", r"c:\ex\app2\tool.exe"), "two programs, not two versions");
        assert!(!same(r"c:\python311\app.exe", r"c:\python312\app.exe"));
        assert!(!same(r"c:\tools\run1.exe", r"c:\tools\run2.exe"), "the file name has to match");
    }

    #[test]
    fn an_update_keeps_an_allow_only_with_the_same_signer() {
        let allow = [whole(1, OLD, RuleAction::Allow)];
        let from = |rules: &[StoredRule], same: bool| {
            actions(inherited(&app(NEW), Direction::Outbound, rules, &[], |_| same))
        };
        assert_eq!(from(&allow, true), [RuleAction::Allow]);
        assert!(from(&allow, false).is_empty());
        assert_eq!(from(&[whole(1, OLD, RuleAction::Block)], false), [RuleAction::Block]);
        assert!(inherited(&app(NEW), Direction::Inbound, &allow, &[], |_| true).is_empty());
    }

    #[test]
    fn an_allow_carries_over_with_the_blocks_that_narrowed_it() {
        let rules = [whole(1, OLD, RuleAction::Allow), stored(2, OLD, RuleAction::Block, only(Protocol::Udp))];
        let carried = |same: bool| actions(inherited(&app(NEW), Direction::Outbound, &rules, &[], |_| same));
        assert_eq!(carried(true), [RuleAction::Allow, RuleAction::Block]);
        assert_eq!(carried(false), [RuleAction::Block]);
    }

    #[test]
    fn a_spent_quota_and_a_rule_switched_off_are_not_inherited() {
        let mut off = whole(1, OLD, RuleAction::Allow);
        off.enabled = false;
        assert!(inherited(&app(NEW), Direction::Outbound, &[off], &[], |_| true).is_empty());
        let mut quota = stored(2, OLD, RuleAction::Block, only(Protocol::Udp));
        quota.rule.label = Some(QUOTA_LABEL.into());
        let rules = [whole(1, OLD, RuleAction::Allow), quota];
        assert_eq!(actions(inherited(&app(NEW), Direction::Outbound, &rules, &[], |_| true)), [RuleAction::Allow]);
    }

    #[test]
    fn an_app_accepted_before_it_had_rules_carries_over_too() {
        let trusted = [OLD.to_owned()];
        let from = |direction, same: bool| inherited(&app(NEW), direction, &[], &trusted, |_| same);
        assert_eq!(actions(from(Direction::Outbound, true)), [RuleAction::Allow]);
        assert!(from(Direction::Outbound, false).is_empty());
        assert!(from(Direction::Inbound, true).is_empty(), "nobody said it may be connected to");
    }

    #[test]
    fn a_rule_rests_on_the_file_as_it_is_now() {
        let path = std::env::temp_dir().join(format!("iris-recheck-{}.exe", std::process::id()));
        std::fs::write(&path, "swapped").unwrap();
        let path = path.to_string_lossy().into_owned();
        let mut signers = Signers::default();
        // what is left once a signed file is swapped and its size and time set back
        let mut known = signers.check(&path, &mut 1).unwrap();
        known.signer = Some("Publisher".into());
        signers.files.insert(path.clone(), known);
        assert!(signers.check(&path, &mut 0).unwrap().signer.is_some());
        assert_eq!(signers.recheck(&path).unwrap().signer, None);
        std::fs::remove_file(&path).unwrap();
        assert!(signers.check(r"\\server\share\tool.exe", &mut 1).is_none());
    }

    #[test]
    fn a_launcher_is_known_by_its_stem() {
        for name in ["PowerShell.EXE", "python3.12.exe", "node", "rundll32.exe", "Cmd.Exe"] {
            assert!(is_launcher(name), "{name}");
        }
        for name in ["discord.exe", "steam.exe", "nodejs-app.exe", "7zg.exe"] {
            assert!(!is_launcher(name), "{name}");
        }
    }

    fn denied(path: &str) -> PendingConnection {
        PendingConnection {
            app: app(path),
            remote: Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp },
            direction: Direction::Outbound,
        }
    }

    #[test]
    fn a_blocked_app_stays_blocked_after_it_updates_and_a_stranger_is_asked_about() {
        let dir = crate::rules::tests::scratch("settle");
        let rules = Mutex::new(crate::rules::tests::open(&dir));
        rules.lock().unwrap().set_trust_signed(true).unwrap();
        rules.lock().unwrap().add(Rule::block_outbound(app(OLD))).unwrap();
        let store = Mutex::new(Store::open_in_memory().unwrap());
        let mut signers = Signers::default();
        let stranger = denied(r"c:\users\a\downloads\svchost.exe");
        let pending = vec![denied(NEW), denied(NEW), stranger.clone()];
        assert_eq!(settle(pending, &rules, &store, &mut signers), [stranger]);
        let list = rules.lock().unwrap().list();
        let rule = list.iter().find(|stored| stored.rule.app == app(NEW)).unwrap();
        assert_eq!(rule.rule.action, RuleAction::Block);
        // a denial that was still queued asks nothing either
        assert!(settle(vec![denied(NEW)], &rules, &store, &mut signers).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_the_user_switched_off_goes_back_to_asking() {
        let dir = crate::rules::tests::scratch("settle-off");
        let rules = Mutex::new(crate::rules::tests::open(&dir));
        let id = rules.lock().unwrap().add(Rule::block_outbound(app(NEW))).unwrap().id;
        rules.lock().unwrap().set_enabled(id, false).unwrap();
        let store = Mutex::new(Store::open_in_memory().unwrap());
        assert_eq!(settle(vec![denied(NEW)], &rules, &store, &mut Signers::default()).len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
