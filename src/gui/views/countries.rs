//! A country chosen from a list that can be searched.

use eframe::egui::{
    self, ComboBox, Id, Key, Margin, PopupCloseBehavior, Rect, RichText, ScrollArea, TextEdit, Ui,
    vec2,
};

use crate::geo_sync::{self, country_name};
use crate::gui::Pictures;
use crate::gui::theme::{self, MUTED};

/// The code and the name.
pub type Country = (&'static str, String);

pub fn sorted() -> Vec<Country> {
    let mut list: Vec<_> = geo_sync::countries()
        .map(|code| (code, country_name(code)))
        .collect();
    list.sort_by_cached_key(|(_, name)| name.to_lowercase());
    list
}

fn simplified(text: &str) -> String {
    text.trim().to_lowercase().replace('ё', "е")
}

/// Names that begin with the text come first, then those with a word that does.
fn found<'a>(countries: &'a [Country], search: &str) -> Vec<&'a Country> {
    let search = simplified(search);
    let rank = |(code, name): &Country| {
        let name = simplified(name);
        let words = || name.split([' ', '-', '(']);
        if name.starts_with(&search) {
            Some(0)
        } else if code.eq_ignore_ascii_case(&search) {
            Some(1)
        } else if words().any(|word| word.starts_with(&search)) {
            Some(2)
        } else {
            name.contains(&search).then_some(3)
        }
    };
    let mut found: Vec<_> = countries
        .iter()
        .filter_map(|country| Some((rank(country)?, country)))
        .collect();
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, country)| country).collect()
}

/// What is being typed, and when the list was last open.
#[derive(Clone, Default)]
struct Search {
    text: String,
    pass: u64,
}

/// Returns the country that was clicked.
pub fn choice(
    ui: &mut Ui,
    name: &str,
    width: f32,
    current: Option<&str>,
    countries: &[Country],
    pictures: &mut Pictures,
) -> Option<&'static str> {
    let selected = current.map_or(t!("Choose a country").into(), country_name);
    let memory = Id::unique("country search").with(name);
    let pass = ui.ctx().cumulative_pass_nr();
    let mut chosen = None;
    ComboBox::from_id_salt(name)
        .selected_text(selected)
        .width(width)
        .height(400.0)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .show_ui(ui, |ui| {
            let mut search: Search = ui.data(|data| data.get_temp(memory)).unwrap_or_default();
            let is_new = search.pass + 1 < pass || search.pass == 0;
            if is_new {
                search.text.clear();
            }
            let field = ui.add(
                TextEdit::singleline(&mut search.text)
                    .hint_text(RichText::new(t!("Find a country")).color(MUTED))
                    .margin(Margin::symmetric(12, 10))
                    .desired_width(f32::INFINITY),
            );
            if is_new {
                field.request_focus();
            }
            let list = found(countries, &search.text);
            if field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                chosen = list.first().map(|(code, _)| *code);
            }
            ui.add_space(2.0);
            let mut area = ScrollArea::vertical()
                .max_height(300.0)
                .min_scrolled_height(300.0)
                .auto_shrink([false, true]);
            if field.changed() || is_new {
                area = area.vertical_scroll_offset(0.0);
            }
            area.show(ui, |ui| {
                if list.is_empty() {
                    ui.label(theme::muted(t!("There is no such country in the list")));
                }
                for (code, name) in list {
                    let is_current = current == Some(*code);
                    // The margin leaves room for the flag.
                    let label = ui.selectable_label(is_current, format!("          {name}"));
                    if ui.is_rect_visible(label.rect) {
                        let corner = label.rect.left_center() + vec2(8.0, -8.0);
                        let flag = Rect::from_min_size(corner, vec2(22.0, 16.0));
                        pictures.paint_flag(ui, flag, code);
                    }
                    if is_new && is_current {
                        label.scroll_to_me(Some(egui::Align::Center));
                    }
                    if label.clicked() {
                        chosen = Some(*code);
                    }
                }
            });
            search.pass = pass;
            ui.data_mut(|data| data.insert_temp(memory, search));
            if chosen.is_some() {
                ui.close();
            }
        });
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn countries_are_found_by_any_part_of_the_name() {
        let all = sorted();
        let first = |search: &str| found(&all, search).first().map(|(code, _)| *code);
        assert_eq!(found(&all, "").len(), all.len());
        assert_eq!(first("neth"), Some("NL"));
        assert_eq!(first(" GERM"), Some("DE"));
        assert_eq!(first("us"), Some("US"));
        assert_eq!(first("xqx"), None);
    }

    #[test]
    fn the_list_can_be_searched_by_typing() {
        use eframe::egui::{Event, Modifiers, PointerButton, RawInput, pos2};
        let ctx = egui::Context::default();
        let all = sorted();
        let mut pictures = Pictures::default();
        let mut frame = |events: Vec<Event>| {
            let mut chosen = None;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(600.0, 600.0))),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                let found = choice(ui, "test", 200.0, Some("RU"), &all, &mut pictures);
                chosen = chosen.or(found);
            });
            output.textures_delta.clear();
            chosen
        };
        let key = |pressed| Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let button = |pressed| Event::PointerButton {
            pos: pos2(60.0, 12.0),
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(vec![Event::PointerMoved(pos2(60.0, 12.0))]);
        frame(vec![button(true)]);
        frame(vec![button(false)]);
        for _ in 0..3 {
            frame(Vec::new());
        }
        frame(vec![Event::Text("ne".into())]);
        frame(vec![Event::Text("th".into())]);
        assert_eq!(frame(vec![key(true)]), Some("NL"));
        frame(vec![key(false)]);
        // Closed again, so typing has no effect.
        assert_eq!(frame(vec![Event::Text("ge".into()), key(true)]), None);
    }
}
