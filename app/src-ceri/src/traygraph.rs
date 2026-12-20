//! a live throughput graph drawn into the tray icon, the way a taskbar meter
//! shows traffic without opening the window. each engine tick adds a column:
//! download rises from the bottom, upload hangs from the top, both scaled to
//! the busiest moment still on screen.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};

const SIZE: usize = 32;
const COLUMNS: usize = 15;
const COLUMN_WIDTH: usize = 2;
const INSET: usize = 1;
/// the scale never drops below this, so an idle link reads as idle instead of
/// a stray packet filling the icon
const FLOOR_BYTES_PER_SEC: u64 = 32 * 1024;

const PLATE: [u8; 4] = [22, 22, 22, 235];
const DOWN: [u8; 4] = [236, 236, 236, 255];
const UP: [u8; 4] = [140, 140, 140, 255];

/// One pair of bar heights per visible column. The icon cannot change
/// until these change, even if the byte counts or the scale did.
type Columns = [(u8, u8); COLUMNS];

pub struct TrayGraph {
    enabled: bool,
    history: VecDeque<(u64, u64)>,
    last_rates: Option<(u64, u64)>,
    shown_tooltip: String,
    shown_columns: Option<Columns>,
}

impl Default for TrayGraph {
    fn default() -> Self {
        TrayGraph {
            enabled: true,
            history: VecDeque::with_capacity(COLUMNS),
            last_rates: None,
            shown_tooltip: String::new(),
            shown_columns: None,
        }
    }
}

impl TrayGraph {
    // Drop old samples even when no tray exists. An empty tooltip and absent
    // columns mean the default app tooltip/icon are already displayed.
    fn discard_session(&mut self) -> (bool, bool) {
        self.history.clear();
        self.last_rates = None;
        let reset_tooltip = !self.shown_tooltip.is_empty();
        self.shown_tooltip.clear();
        (reset_tooltip, self.shown_columns.take().is_some())
    }
}

pub struct TrayGraphState(pub Mutex<TrayGraph>);

impl Default for TrayGraphState {
    fn default() -> Self {
        TrayGraphState(Mutex::new(TrayGraph::default()))
    }
}

static STATE: LazyLock<TrayGraphState> = LazyLock::new(TrayGraphState::default);

/// add one tick's totals and redraw the tray
pub fn push(app: &ceri::AppHandle, down: u64, up: u64) {
    let mut graph = STATE.0.lock().unwrap_or_else(|error| error.into_inner());
    if graph.history.len() == COLUMNS {
        graph.history.pop_front();
    }
    graph.history.push_back((down, up));
    let Some(tray) = app.tray() else {
        return;
    };
    if graph.last_rates != Some((down, up)) {
        let tooltip = format!("Iris\n↓ {}/s   ↑ {}/s", human(down), human(up));
        if tooltip != graph.shown_tooltip {
            tray.set_tooltip(&tooltip);
            graph.shown_tooltip = tooltip;
        }
        graph.last_rates = Some((down, up));
    }
    if graph.enabled {
        let bars = columns(&graph.history);
        if graph.shown_columns.as_ref() != Some(&bars) {
            let pixels = render(&bars);
            tray.set_icon(ceri::png_from_rgba(SIZE as u32, SIZE as u32, pixels.as_flattened()));
            graph.shown_columns = Some(bars);
        }
    }
}

/// Stop reporting the previous engine's rates. Failed reconnects never redraw
/// an already reset tray. The next real tick uses the normal live path.
pub fn disconnected(app: &ceri::AppHandle) {
    let mut graph = STATE.0.lock().unwrap_or_else(|error| error.into_inner());
    let (reset_tooltip, reset_icon) = graph.discard_session();
    if !reset_tooltip && !reset_icon {
        return;
    }
    if let Some(tray) = app.tray() {
        if reset_tooltip {
            tray.set_tooltip("Iris");
        }
        if reset_icon {
            tray.set_icon(crate::ICON.to_vec());
        }
    }
}

pub fn set_tray_graph(app: ceri::AppHandle, enabled: bool) {
    apply_enabled(&app, enabled);
    crate::prefs::update(|prefs| prefs.tray_graph = enabled);
}

pub fn apply_enabled(app: &ceri::AppHandle, enabled: bool) {
    let mut graph = STATE.0.lock().unwrap_or_else(|error| error.into_inner());
    graph.enabled = enabled;
    if !enabled && graph.shown_columns.take().is_some() {
        if let Some(tray) = app.tray() {
            tray.set_icon(crate::ICON.to_vec());
        }
    }
}

fn columns(history: &VecDeque<(u64, u64)>) -> Columns {
    let peak = history
        .iter()
        .map(|(down, up)| (*down).max(*up))
        .max()
        .unwrap_or(0)
        .max(FLOOR_BYTES_PER_SEC);
    let span = SIZE - 2 * INSET;
    let half = span / 2;
    let height = |bytes: u64| -> u8 {
        if bytes == 0 {
            return 0;
        }
        (((bytes as u128 * half as u128) / peak as u128) as usize).clamp(1, half) as u8
    };
    // A partial history is right aligned; unseen columns are empty.
    let mut bars = [(0, 0); COLUMNS];
    let visible = &mut bars[COLUMNS - history.len()..];
    for (bar, &(down, up)) in visible.iter_mut().zip(history) {
        *bar = (height(down), height(up));
    }
    bars
}

/// rgba pixels for the icon: a dark plate with one column per sample, newest
/// on the right
fn render(bars: &Columns) -> [[u8; 4]; SIZE * SIZE] {
    let mut pixels = [PLATE; SIZE * SIZE];
    for (y, trim) in [(0, 2), (1, 1), (SIZE - 2, 1), (SIZE - 1, 2)] {
        let row = &mut pixels[y * SIZE..(y + 1) * SIZE];
        row[..trim].fill([0; 4]);
        row[SIZE - trim..].fill([0; 4]);
    }
    let mut paint = |x: usize, y: usize, color: [u8; 4]| {
        pixels[y * SIZE + x] = color;
    };
    for (index, &(down, up)) in bars.iter().enumerate() {
        let left = INSET + index * COLUMN_WIDTH;
        for x in left..left + COLUMN_WIDTH {
            for step in 0..usize::from(down) {
                paint(x, SIZE - INSET - 1 - step, DOWN);
            }
            for step in 0..usize::from(up) {
                paint(x, INSET + step, UP);
            }
        }
    }
    pixels
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::{columns, human, render, COLUMNS, SIZE};
    use std::collections::VecDeque;

    fn pixel(pixels: &[u8], x: usize, y: usize) -> [u8; 4] {
        let at = (y * SIZE + x) * 4;
        pixels[at..at + 4].try_into().unwrap()
    }

    #[test]
    fn download_rises_from_the_bottom_and_upload_hangs_from_the_top() {
        let history: VecDeque<_> = [(0, 0), (1_000_000, 250_000)].into_iter().collect();
        let icon = render(&columns(&history));
        let pixels = icon.as_flattened();
        assert_eq!(pixels.len(), SIZE * SIZE * 4);
        let newest = SIZE - 2;
        assert_eq!(pixel(pixels, newest, SIZE - 2), super::DOWN);
        assert_eq!(pixel(pixels, newest, SIZE / 2 + 1), super::DOWN);
        assert_eq!(pixel(pixels, newest, 1), super::UP);
        assert_eq!(pixel(pixels, newest, 10), super::PLATE);
        assert_eq!(pixel(pixels, newest - 2, SIZE - 2), super::PLATE);
        assert_eq!(pixel(pixels, 0, 0)[3], 0);
    }

    #[test]
    fn a_full_history_fits_inside_the_plate() {
        let history: VecDeque<_> = (0..COLUMNS as u64).map(|n| (n * 10_000, n)).collect();
        assert_eq!(render(&columns(&history)).as_flattened().len(), SIZE * SIZE * 4);
    }

    #[test]
    fn idle_and_unchanged_columns_match_but_a_peak_aging_out_rescales() {
        let mut history = VecDeque::from([(0, 0); COLUMNS]);
        assert_eq!(columns(&history), columns(&VecDeque::new()));
        history[0] = (1_000_000, 0);
        history[COLUMNS - 1] = (1, 32_768);
        let before = columns(&history);
        history[COLUMNS - 1].0 = 2;
        assert_eq!(columns(&history), before);
        assert_eq!(before[COLUMNS - 1], (1, 1));

        history.pop_front();
        history.push_back((0, 0));
        let after = columns(&history);
        assert_eq!(after[COLUMNS - 2], (1, 15));
        assert_eq!(after[COLUMNS - 1], (0, 0));
    }

    #[test]
    fn disconnect_discards_old_samples_and_resets_only_displayed_outputs() {
        for enabled in [false, true] {
            let mut graph = super::TrayGraph { enabled, ..Default::default() };
            assert_eq!(graph.discard_session(), (false, false));
            graph.history.push_back((1_000_000, 32_768));
            graph.last_rates = Some((1_000_000, 32_768));
            graph.shown_tooltip.push_str("old rates");
            if graph.enabled {
                graph.shown_columns = Some(columns(&graph.history));
            }
            assert_eq!(graph.discard_session(), (true, enabled));
            assert!(graph.history.is_empty());
            assert_eq!(graph.last_rates, None);
            assert_eq!(graph.enabled, enabled);
            for _ in 0..63 {
                assert_eq!(graph.discard_session(), (false, false));
            }
        }
    }

    #[test]
    fn rates_read_in_binary_units() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1536), "1.5 KB");
        assert_eq!(human(5 * 1024 * 1024), "5.0 MB");
    }
}
