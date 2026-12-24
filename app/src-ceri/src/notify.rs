//! alerts surfaced from the host process as iris cards. the host is always
//! alive as long as Iris runs, so it raises a card the moment an alert arrives
//! over the pipe, and announces the backlog that accumulated while it was not
//! running. decisions get their own cards from the prompt module.

use crate::prefs::CardLevel;
use iris_core::{Alert, AlertKind};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

/// host-side notification preferences and per-session dedupe
pub struct NotifyState {
    /// whether info cards show; on at every card level but the two quieter ones
    enabled: AtomicBool,
    /// alert ids already toasted this session, so a replayed or restored alert
    /// never toasts twice
    toasted: Mutex<HashSet<i64>>,
}

impl Default for NotifyState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            toasted: Mutex::new(HashSet::new()),
        }
    }
}

static STATE: LazyLock<NotifyState> = LazyLock::new(NotifyState::default);

/// change what iris puts on screen, from the tray or the window; each follows
/// the other
pub fn set_card_level(app: &ceri::AppHandle, level: CardLevel) {
    crate::prefs::update(|prefs| prefs.set_card_level(level));
    apply_card_level(app, level);
    app.emit("card-level", level);
}

pub fn apply_card_level(app: &ceri::AppHandle, level: CardLevel) {
    STATE.enabled.store(level == CardLevel::All, Ordering::Release);
    crate::prompt::set_snoozed(app, level == CardLevel::Off);
    crate::refresh_card_menu(app, level);
}

pub fn set_info_cards(cards: crate::prefs::InfoCards) {
    crate::prefs::update(|prefs| prefs.info_cards = cards);
}

/// whether this alert is handled by the actionable connection-prompt window
/// instead of a generic toast. mirrors `needsDecision` in the frontend.
pub fn needs_decision(alert: &Alert) -> bool {
    !alert.acknowledged
        && matches!(
            alert.kind,
            AlertKind::NewApp {
                remote: Some(_),
                direction: Some(_),
                ..
            }
        )
}

/// whether the user wants a passing card for this kind of alert
fn wanted(cards: &crate::prefs::InfoCards, alert: &Alert) -> bool {
    use iris_core::WatchReason;
    match &alert.kind {
        AlertKind::NewApp { .. } => cards.new_app,
        AlertKind::Blocked { .. } => true,
        AlertKind::Plugin { .. } => cards.plugin,
        AlertKind::Watch { reason: WatchReason::Quota, .. } => cards.quota,
        AlertKind::Watch { reason: WatchReason::CapsPaused, .. } => cards.caps,
        AlertKind::Watch { .. } => cards.watch,
    }
}

fn enabled() -> bool {
    STATE.enabled.load(Ordering::Acquire)
}

/// record the id; returns false when this alert was already toasted
fn first_sighting(id: i64) -> bool {
    let mut toasted = STATE.toasted.lock().unwrap_or_else(|e| e.into_inner());
    // bound the set over a very long session; ids are monotonic so a clear can
    // only re-admit old ids, and a duplicate toast is harmless next to the leak
    if toasted.len() > 4096 {
        toasted.clear();
    }
    toasted.insert(id)
}

/// toast a live alert as it arrives from the engine.
pub fn alert_toast(app: &ceri::AppHandle, alert: &Alert) {
    if !enabled()
        || needs_decision(alert)
        || !wanted(&crate::prefs::current().info_cards, alert)
        || !first_sighting(alert.id)
    {
        return;
    }
    let (title, body) = match &alert.kind {
        AlertKind::Plugin { source, message } => (source.clone(), message.clone()),
        AlertKind::Watch { reason, message, .. } => (
            match reason {
                iris_core::WatchReason::BinaryChanged => "App changed on disk",
                iris_core::WatchReason::TrafficSpike => "Traffic spike",
                iris_core::WatchReason::NewHost => "New destination",
                iris_core::WatchReason::GatewayChanged => "Gateway changed",
                iris_core::WatchReason::Quota => "Data quota",
                iris_core::WatchReason::CapsPaused => "Download caps",
            }
            .to_string(),
            message.clone(),
        ),
        AlertKind::NewApp {
            app,
            remote,
            direction,
        } => {
            let file = app.file_name();
            if let Some(remote) = remote {
                let dir_str = match direction {
                    Some(iris_core::Direction::Inbound) => "incoming connection from",
                    _ => "connecting to",
                };
                (
                    "New network connection".to_string(),
                    format!("{file} is {dir_str} {}:{}", remote.addr, remote.port),
                )
            } else {
                (
                    "New app on the network".to_string(),
                    format!("{file} connected for the first time"),
                )
            }
        }
        AlertKind::Blocked { app, .. } => (
            "Connection blocked".to_string(),
            format!("Blocked {}", app.file_name()),
        ),
    };
    crate::prompt::push_info(app, title, body);
}

/// summarize unacknowledged alerts missed during startup or an
/// engine reconnect. ids already surfaced live stay suppressed.
pub fn announce_backlog(app: &ceri::AppHandle, alerts: &[Alert]) {
    if !enabled() {
        return;
    }
    let cards = crate::prefs::current().info_cards;
    let mut toasted = STATE
        .toasted
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let count = alerts
        .iter()
        .filter(|alert| !alert.acknowledged && !needs_decision(alert) && wanted(&cards, alert))
        .filter(|alert| toasted.insert(alert.id))
        .count();
    drop(toasted);
    if count == 0 {
        return;
    }
    let body = if count == 1 {
        "1 network alert needs attention".to_string()
    } else {
        format!("{count} network alerts need attention")
    };
    crate::prompt::push_info(app, "Iris".into(), body);
}
