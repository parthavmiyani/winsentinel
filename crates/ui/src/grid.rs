//! A table for long lists: search, sort by a click on the heading, details of the chosen row.

use crate::theme;
use crate::widgets::{self, Tone};
use eframe::egui::{
    self, Align2, CursorIcon, Key, Pos2, Rect, Role, ScrollArea, Sense, Stroke, Ui, WidgetInfo, pos2, vec2,
};

/// A column.
pub struct Col {
    pub title: &'static str,
    /// Share of the width.
    pub width: f32,
    pub right: bool,
}

/// A column with text.
pub const fn col(title: &'static str, width: f32) -> Col {
    Col { title, width, right: false }
}

/// A column with numbers, aligned to the right.
pub const fn num(title: &'static str, width: f32) -> Col {
    Col { title, width, right: true }
}

/// A cell of the table.
#[derive(Clone, Default)]
pub struct Cell {
    pub text: String,
    /// What to sort by, if not the text.
    pub key: Option<f64>,
    pub tone: Option<Tone>,
}

impl Cell {
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), key: None, tone: None }
    }
    /// A number: shown as `text`, sorted by `key`.
    pub fn num(text: impl Into<String>, key: f64) -> Self {
        Self { text: text.into(), key: Some(key), tone: None }
    }
    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = Some(tone);
        self
    }
}

/// What can go on the list of trusted programs.
#[derive(Clone, Debug, PartialEq)]
pub struct Trust {
    pub path: String,
    pub signer: Option<String>,
    pub sha256: Option<String>,
}

/// A row, and what is shown when you choose it.
#[derive(Clone, Default)]
pub struct Row {
    pub cells: Vec<Cell>,
    pub details: Vec<(String, String)>,
    pub trust: Option<Trust>,
    /// In lower case, for the search.
    find: String,
}

impl Row {
    pub fn new(cells: Vec<Cell>, details: Vec<(String, String)>) -> Self {
        let all = cells.iter().map(|c| c.text.as_str()).chain(details.iter().map(|d| d.1.as_str()));
        let find = all.collect::<Vec<_>>().join("\n").to_lowercase();
        Self { cells, details, trust: None, find }
    }
}

/// The content of a table.
#[derive(Default)]
pub struct Grid {
    pub cols: &'static [Col],
    pub rows: Vec<Row>,
}

/// What you searched, sorted and chose in a table. It survives new content.
#[derive(Default)]
pub struct State {
    pub search: String,
    sort: Option<(usize, bool)>,
    pub chosen: Option<usize>,
}

const ROW: f32 = 34.0;

impl Grid {
    /// The rows to show, in order.
    fn order(&self, s: &State) -> Vec<usize> {
        let words: Vec<String> = s.search.to_lowercase().split_whitespace().map(str::to_owned).collect();
        let hit = |r: &Row| words.iter().all(|w| r.find.contains(w.as_str()));
        let mut out: Vec<usize> = self.rows.iter().enumerate().filter(|(_, r)| hit(r)).map(|(i, _)| i).collect();
        if let Some((c, down)) = s.sort {
            let cell = |i: &usize| self.rows.get(*i).and_then(|r| r.cells.get(c));
            out.sort_by(|a, b| {
                let o = match (cell(a), cell(b)) {
                    (Some(a), Some(b)) => match (a.key, b.key) {
                        (Some(x), Some(y)) => x.total_cmp(&y),
                        _ => a.text.to_lowercase().cmp(&b.text.to_lowercase()),
                    },
                    _ => std::cmp::Ordering::Equal,
                };
                if down { o.reverse() } else { o }
            });
        }
        out
    }

    /// Returns a program that you want to trust.
    pub fn show(&self, ui: &mut Ui, id: &str, s: &mut State, height: f32) -> Option<Trust> {
        let mut trust = None;
        ui.push_id(id, |ui| {
            if s.chosen.is_some_and(|c| c >= self.rows.len()) {
                s.chosen = None;
            }
            let order = self.order(s);
            if self.rows.len() > 8 {
                ui.horizontal(|ui| {
                    widgets::search(ui, &mut s.search, "Search", 260.0);
                    ui.add_space(4.0);
                    let all = self.rows.len();
                    let text =
                        if order.len() == all { format!("{all} entries") } else { format!("{} of {all}", order.len()) };
                    widgets::small(ui, text);
                });
                ui.add_space(4.0);
            }
            let chosen = s.chosen.and_then(|c| self.rows.get(c));
            let width = ui.available_width();
            let side = if chosen.is_some() { (width * 0.36).clamp(260.0, 380.0) } else { 0.0 };
            let list = (width - side - if side > 0.0 { 16.0 } else { 0.0 }).max(200.0);
            let rows = order.len().max(1) as f32 * ROW;
            let tall = if side > 0.0 { height } else { height.min(rows + ROW + 2.0) };
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                ui.allocate_ui(vec2(list, tall), |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(list);
                        self.list(ui, s, &order, tall);
                    });
                });
                if let Some(row) = chosen {
                    ui.allocate_ui(vec2(side, tall), |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(side);
                            trust = detail(ui, s, row, tall);
                        });
                    });
                }
            });
        });
        trust
    }

    /// Left and right end of each column. In a narrow table, the last columns are left out, because
    /// the details show everything. Numbers must never be cut off, so the texts give way.
    fn xs(&self, rect: Rect) -> Vec<(f32, f32)> {
        const NUMBER: f32 = 84.0;
        const TEXT: f32 = 120.0;
        let width = rect.width();
        let widths = |cols: &[Col]| -> Vec<f32> {
            let total = cols.iter().map(|c| c.width).sum::<f32>().max(0.1);
            let tight = |c: &Col| c.right && width * c.width / total < NUMBER;
            let fixed = cols.iter().filter(|c| tight(c)).count() as f32 * NUMBER;
            let rest = cols.iter().filter(|c| !tight(c)).map(|c| c.width).sum::<f32>().max(0.1);
            cols.iter().map(|c| if tight(c) { NUMBER } else { (width - fixed).max(0.0) * c.width / rest }).collect()
        };
        let mut n = self.cols.len();
        let mut all = widths(self.cols);
        while n > 2 && self.cols.iter().zip(&all).any(|(c, w)| !c.right && *w < TEXT) {
            n -= 1;
            all = widths(self.cols.get(..n).unwrap_or_default());
        }
        let mut x = rect.left();
        all.iter()
            .map(|w| {
                let at = (x + 8.0, x + w - 8.0);
                x += w;
                at
            })
            .collect()
    }

    fn list(&self, ui: &mut Ui, s: &mut State, order: &[usize], height: f32) {
        let t = theme::of(ui);
        ui.spacing_mut().item_spacing.y = 0.0;
        let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
        for (i, (c, (l, r))) in self.cols.iter().zip(self.xs(head)).enumerate() {
            let area = Rect::from_min_max(pos2(l - 8.0, head.top()), pos2(r + 8.0, head.bottom()));
            let resp = ui
                .interact(area, ui.scope_id().with(("head", i)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            resp.widget_info(|| WidgetInfo::labeled(Role::Button, true, format!("Sort by {}", c.title)));
            if resp.clicked() {
                s.sort = match s.sort {
                    Some((x, down)) if x == i && down == c.right => Some((i, !down)),
                    Some((x, _)) if x == i => None,
                    _ => Some((i, c.right)),
                };
            }
            let on = s.sort.filter(|x| x.0 == i);
            let color = if on.is_some() || resp.hovered() { t.text } else { t.text3 };
            let mark = on.map(|(_, down)| if down { theme::icon::DOWN } else { theme::icon::UP });
            let y = head.center().y;
            let clip = ui.painter().with_clip_rect(area.intersect(ui.clip_rect()));
            if c.right {
                let at = clip.text(pos2(r, y), Align2::RIGHT_CENTER, c.title, theme::strong(12.5), color);
                if let Some(m) = mark {
                    clip.text(pos2(at.left() - 5.0, y), Align2::RIGHT_CENTER, m, theme::icons(9.0), color);
                }
            } else {
                let at = clip.text(pos2(l, y), Align2::LEFT_CENTER, c.title, theme::strong(12.5), color);
                if let Some(m) = mark {
                    clip.text(pos2(at.right() + 5.0, y), Align2::LEFT_CENTER, m, theme::icons(9.0), color);
                }
            }
            widgets::focus_ring(ui, &resp, area.shrink(2.0));
        }
        ui.painter().hline(head.x_range(), head.bottom(), Stroke::new(1.0, t.border));
        if order.is_empty() {
            ui.add_space(8.0);
            widgets::text2(ui, if self.rows.is_empty() { "Nothing here." } else { "Nothing matches the search." });
            return;
        }
        let step = i32::from(ui.input(|i| i.key_pressed(Key::ArrowDown)))
            - i32::from(ui.input(|i| i.key_pressed(Key::ArrowUp)));
        let mut jump = None;
        if step != 0
            && !ui.ctx().egui_wants_keyboard_input()
            && let Some(at) = s.chosen.and_then(|c| order.iter().position(|o| *o == c))
        {
            let next = (at as i64 + i64::from(step)).clamp(0, order.len() as i64 - 1) as usize;
            s.chosen = order.get(next).copied();
            jump = Some(next);
        }
        ScrollArea::vertical().max_height((height - ROW).max(ROW)).auto_shrink([false, false]).show_rows(
            ui,
            ROW,
            order.len(),
            |ui, range| {
                if let Some(n) = jump {
                    let top = ui.max_rect().top() + (n as f32 - range.start as f32) * ROW;
                    ui.scroll_to_rect(Rect::from_min_size(pos2(ui.max_rect().left(), top), vec2(10.0, ROW)), None);
                }
                for n in range {
                    if let Some((i, row)) = order.get(n).and_then(|i| Some((*i, self.rows.get(*i)?))) {
                        self.row(ui, s, i, row);
                    }
                }
            },
        );
    }

    fn row(&self, ui: &mut Ui, s: &mut State, i: usize, row: &Row) {
        let t = theme::of(ui);
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
        let r =
            ui.interact(rect, ui.scope_id().with(("row", i)), Sense::click()).on_hover_cursor(CursorIcon::PointingHand);
        r.widget_info(|| {
            let text = row.cells.iter().map(|c| c.text.as_str()).collect::<Vec<_>>().join(", ");
            WidgetInfo::selected(Role::ListBoxOption, true, s.chosen == Some(i), text)
        });
        if r.clicked() {
            s.chosen = if s.chosen == Some(i) { None } else { Some(i) };
        }
        if s.chosen == Some(i) {
            ui.painter().rect_filled(rect, 6.0, t.accent_soft);
        } else {
            if r.hovered() {
                ui.painter().rect_filled(rect, 6.0, t.hover);
            }
            ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, t.grid));
        }
        widgets::focus_ring(ui, &r, rect);
        let hover = r.hover_pos();
        for (n, (c, (left, right))) in self.cols.iter().zip(self.xs(rect)).enumerate() {
            let Some(cell) = row.cells.get(n) else { continue };
            let mut left = left;
            if let Some(tone) = cell.tone {
                ui.painter().circle_filled(pos2(left + 4.0, rect.center().y), 3.5, widgets::tone_color(t, tone));
                left += 14.0;
            }
            let color = if n == 0 { t.text } else { t.text2 };
            let cut = line(ui, &cell.text, pos2(left, rect.center().y), right - left, c.right, color);
            let inside = hover.is_some_and(|h| h.x >= left && h.x <= right);
            if cut && inside {
                r.clone().on_hover_text(&cell.text);
            }
        }
    }
}

/// Draws one line of text and cuts it with "…". Returns whether it was cut.
fn line(ui: &Ui, text: &str, at: Pos2, width: f32, right: bool, color: egui::Color32) -> bool {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), theme::body(13.5), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(10.0));
    let g = ui.painter().layout_job(job);
    let x = if right { at.x + width - g.size().x } else { at.x };
    let cut = g.elided;
    ui.painter().galley(pos2(x, at.y - g.size().y / 2.0), g, color);
    cut
}

fn detail(ui: &mut Ui, s: &mut State, row: &Row, height: f32) -> Option<Trust> {
    let t = theme::of(ui);
    let mut out = None;
    egui::Frame::new().fill(t.raised).corner_radius(8.0).inner_margin(14.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            widgets::heading(ui, "Details");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::icon_button(ui, theme::icon::CLOSE, "Close the details").clicked() {
                    s.chosen = None;
                }
                let all: Vec<String> = row.details.iter().map(|(l, v)| format!("{l}: {v}")).collect();
                widgets::copy(ui, false, true, &all.join("\n"));
            });
        });
        ScrollArea::vertical().max_height((height - 70.0).max(80.0)).auto_shrink([false, true]).show(ui, |ui| {
            for (l, v) in &row.details {
                let code = matches!(
                    l.as_str(),
                    "Path" | "Command line" | "SHA-256" | "Command" | "Target" | "Place" | "Program"
                );
                widgets::fact(ui, l, v, code);
            }
            if let Some(trust) = &row.trust {
                let b = widgets::button(ui, theme::icon::TRUST, "Trust this program", true);
                if b.on_hover_text("Weak signals about it no longer count. You see the entry before it is saved.")
                    .clicked()
                {
                    out = Some(trust.clone());
                }
            }
        });
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid() -> Grid {
        let row = |name: &str, n: f64| {
            Row::new(
                vec![Cell::new(name), Cell::num(format!("{n} MB"), n)],
                vec![("Path".into(), format!("C:\\{name}"))],
            )
        };
        Grid { cols: &[], rows: vec![row("b.exe", 9.0), row("A.exe", 100.0), row("c.exe", 20.0)] }
    }

    #[test]
    fn numbers_sort_as_numbers_and_names_without_case() {
        let g = grid();
        let sorted = |sort| g.order(&State { sort, ..State::default() });
        assert_eq!(sorted(None), [0, 1, 2]);
        assert_eq!(sorted(Some((1, true))), [1, 2, 0]);
        assert_eq!(sorted(Some((0, false))), [1, 0, 2]);
    }

    #[test]
    fn narrow_tables_keep_room_for_numbers() {
        const COLS: &[Col] = &[col("Name", 2.0), num("ID", 0.5), num("CPU", 0.5), col("Signed by", 2.0)];
        let g = Grid { cols: COLS, rows: Vec::new() };
        for (width, shown) in [(360.0, 3), (420.0, 4), (1000.0, 4)] {
            let xs = g.xs(Rect::from_min_size(pos2(10.0, 0.0), vec2(width, 20.0)));
            assert_eq!(xs.len(), shown);
            assert!(xs[0].1 - xs[0].0 >= 100.0, "{xs:?}");
            assert!(xs[1].1 - xs[1].0 >= 68.0 && xs[2].1 - xs[2].0 >= 68.0, "{xs:?}");
            assert!((xs[shown - 1].1 + 8.0 - 10.0 - width).abs() < 0.1, "{xs:?}");
        }
    }

    #[test]
    fn search_needs_every_word_anywhere_in_the_row() {
        let g = grid();
        let found = |t: &str| g.order(&State { search: t.into(), ..State::default() });
        assert_eq!(found("a.EXE"), [1]);
        assert_eq!(found("c:\\ 20"), [2]);
        assert!(found("nothing").is_empty());
    }
}
