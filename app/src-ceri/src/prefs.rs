//! the few UI preferences the host itself acts on, saved beside the app config
//! so they hold from boot, before (or without) the main window ever opening

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostPrefs {
    /// info cards, for alerts that need no answer
    pub notifications: bool,
    /// allow and block cards. off holds back every card
    pub prompts: bool,
    pub tray_graph: bool,
    pub info_cards: InfoCards,
}

impl Default for HostPrefs {
    fn default() -> Self {
        HostPrefs { notifications: true, prompts: true, tray_graph: true, info_cards: InfoCards::default() }
    }
}

/// how much iris puts on screen by itself. nothing is lost at any level: every
/// alert still reaches the Alerts view
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardLevel {
    All,
    Questions,
    Off,
}

impl HostPrefs {
    pub fn card_level(&self) -> CardLevel {
        match (self.prompts, self.notifications) {
            (false, _) => CardLevel::Off,
            (true, false) => CardLevel::Questions,
            (true, true) => CardLevel::All,
        }
    }

    pub fn set_card_level(&mut self, level: CardLevel) {
        self.prompts = level != CardLevel::Off;
        self.notifications = level == CardLevel::All;
    }
}

/// which kinds of alert raise a passing card
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InfoCards {
    pub new_app: bool,
    pub watch: bool,
    pub quota: bool,
    pub caps: bool,
    pub plugin: bool,
}

impl Default for InfoCards {
    fn default() -> Self {
        InfoCards { new_app: true, watch: true, quota: true, caps: true, plugin: true }
    }
}

#[derive(Default)]
pub struct PrefsState(Mutex<HostPrefs>);

static STATE: LazyLock<PrefsState> = LazyLock::new(PrefsState::default);

fn path() -> Option<PathBuf> {
    Some(ceri::dirs::config()?.join(crate::IDENTIFIER).join("host-prefs.json"))
}

/// the saved prefs, or the defaults when none are saved or the file is unreadable
pub fn load() -> HostPrefs {
    let prefs = path()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|json| serde_json::from_slice(&json).ok())
        .unwrap_or_default();
    *STATE.0.lock().unwrap_or_else(|error| error.into_inner()) = prefs;
    prefs
}

pub fn current() -> HostPrefs {
    *STATE.0.lock().unwrap_or_else(|error| error.into_inner())
}

/// the saved prefs for the settings page, or none before the host first saved any
pub fn host_prefs() -> Option<HostPrefs> {
    path().is_some_and(|path| path.exists()).then(current)
}

/// change and save the prefs; a failed write only costs the change at next boot
pub fn update(change: impl FnOnce(&mut HostPrefs)) {
    let mut prefs = STATE.0.lock().unwrap_or_else(|error| error.into_inner());
    let before = *prefs;
    change(&mut prefs);
    if *prefs == before {
        return;
    }
    let Some(path) = path() else {
        return;
    };
    let saved = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&path, serde_json::to_vec(&*prefs).unwrap_or_default()));
    if let Err(error) = saved {
        tracing::warn!("could not save host preferences: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::{CardLevel, HostPrefs, InfoCards};

    #[test]
    fn a_card_level_survives_a_save_and_older_files_keep_theirs() {
        for level in [CardLevel::All, CardLevel::Questions, CardLevel::Off] {
            let mut prefs = HostPrefs::default();
            prefs.set_card_level(level);
            let saved = serde_json::to_string(&prefs).unwrap();
            assert_eq!(serde_json::from_str::<HostPrefs>(&saved).unwrap().card_level(), level);
        }
        let old: HostPrefs = serde_json::from_str(r#"{"notifications":false}"#).unwrap();
        assert_eq!(old.card_level(), CardLevel::Questions);
    }

    #[test]
    fn missing_fields_keep_their_defaults() {
        let prefs: HostPrefs =
            serde_json::from_str(r#"{"tray_graph":false,"info_cards":{"new_app":false}}"#).unwrap();
        let info_cards = InfoCards { new_app: false, ..InfoCards::default() };
        assert_eq!(prefs, HostPrefs { tray_graph: false, info_cards, ..HostPrefs::default() });
    }
}
