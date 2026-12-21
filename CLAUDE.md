# Argus — инструкции для Claude

Argus — локальный kill switch для отдельных программ на Windows: выбранные приложения
выходят в сеть только через туннель (VPN) или локальный прокси. Без аккаунта, сервера
и телеметрии. Rust, edition 2024, MSRV 1.88.

Пользователь пишет по-русски — отвечай по-русски. Код, комментарии, коммиты и
документация в репозитории — на английском.

## С чего начинать

| Что | Где |
|---|---|
| Что делает программа, установка, сборка | [README.md](README.md) |
| Устройство: уровни защиты, супервизор, дашборд, тесты, ограничения | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Все ключи настроек | [config.example.toml](config.example.toml) |
| Заметки к релизам | `docs/releases/vX.Y.Z.md` |
| Граф кода (локальный, не в git) | `graphify-out/` — см. ниже |

Главные точки входа: `src/supervisor.rs` (состояние и события агента),
`src/backend.rs` (трейт `SecurityBackend`), `src/windows_backend/` (WFP, процессы,
события), `src/gui.rs` и `src/gui/` (дашборд и трей, фича `gui`), `src/config.rs`.
Расширение для браузера — `extension/` (Manifest V3, без сборки) и `src/browser.rs`
(протокол); тесты его общей логики: `node --test extension/test/common.test.js`.

## Артефакты в Claude (макеты и материалы)

Не в репозитории: это артефакты в аккаунте пользователя, ссылки открываются только у
него. Находи их через `list_artifacts` (запрос `Argus`), перед правкой бери живую версию
(`get_artifact` / `list_files`) и передавай её в `base_version`.

| Что | Ссылка |
|---|---|
| Макет нового интерфейса приложения: вкладки, «Браузеры», процессы, обновление, консольные программы | [Argus: новый интерфейс](https://claude.ai/artifact/FsTVeKxXkR8T2oD6LvVYtb) |
| Макет расширения для браузера: попап, новое правило, уведомления | [Argus: расширение для браузера](https://claude.ai/artifact/6SSQTp5bDrAvSu5JmnYG2H) |
| Карточки для Telegram | [Argus: карточки для Telegram](https://claude.ai/artifact/MDwvYaarZr6FfiJidHTykx) |
| Рекламный ролик | [Рекламный ролик Argus](https://claude.ai/artifact/YP3rq5U3mp1LcLQro9FgpQ) |

Макеты — холсты типа Design: экраны в файлах `*.dc.html`, правь их через `list_files` /
`read_file` и публикуй `publish_files` в режиме patch. В макетах только адреса из
документационных диапазонов (203.0.113.x, 198.51.100.x, 192.0.2.x), никаких настоящих
IP пользователя; в публичных материалах вместо «VPN» — «туннель» или «внутренняя сеть».

## Граф кода (graphify)

В проекте используется [graphify](https://github.com/Graphify-Labs/graphify): граф
символов и связей в `graphify-out/`. Папка исключена из git (`.git/info/exclude`),
поэтому в новом worktree её может не быть.

- **В начале сессии**: если нет `graphify-out/graph.json`, выполни `graphify update .`
  — граф кода строится локально по AST за несколько секунд, без LLM и без затрат.
- **Перед поиском по коду** сначала спроси граф, потом читай только нужные строки:
  - `graphify def NAME` — где определено;
  - `graphify callers NAME` / `graphify callees NAME` (`--depth 3` — цепочкой);
  - `graphify chain FROM TO`, `graphify importers FILE`, `graphify tests NAME`,
    `graphify outline FILE`;
  - `graphify query "<вопрос>"` — широкий вопрос о том, как фича проходит через файлы;
  - `graphify explain "<символ>"`, `graphify path "<A>" "<B>"`.

  `callers` сам перепроверяет результат через `rg` и перечисляет вызовы, которых нет
  в графе (вызовы через поле вроде `self.controller.state()` граф часто не видит).
  Для строк, значений конфига и комментариев используй обычный поиск.
- **После правок кода** выполни `graphify update .`, чтобы граф не устаревал.
- Документы и картинки в граф добавляет только `/graphify . --update` — он запускает
  субагентов и тратит токены, поэтому делай это только по просьбе пользователя.
- `graphify-out/GRAPH_REPORT.md` — обзор архитектуры: самые связанные узлы, сообщества,
  циклы импорта. Читай его для общих вопросов, а не для точечных.
- Если команда `graphify` не находится, CLI стоит в `%USERPROFILE%\.local\bin`
  (установлен через pipx, пакет `graphifyy`).

## Сборка и проверки

Те же шаги, что в CI ([build.yml](.github/workflows/build.yml)):

```powershell
cargo fmt --check
cargo clippy --locked --features gui --all-targets -- -D warnings
cargo test --locked --features gui --lib
cargo build --locked --release --features gui --bin argus-gui
```

Окно без изменений в системе: `cargo run --features gui --example gui_preview -- config.toml`.

## Тесты на реальной системе — осторожно

Тесты в `tests/windows_*.rs` помечены `#[ignore]`: им нужны права администратора, и
они меняют настоящие правила сети, PATH, часовой пояс. Запускай их только по просьбе
пользователя и предупреждай заранее (команды — в разделе Tests в ARCHITECTURE.md).

- **Никогда не отключай и не перенастраивай VPN пользователя.** Потерю туннеля
  имитируй через несуществующий адаптер (как `tests/windows_end_to_end.rs`) или через
  фейковый бэкенд.
- **`tests/windows_processes.rs` открывает настоящие окна `cmd.exe`.** Запускай не
  больше одного раза подряд, никогда в цикле, и предупреждай, что окна будут мигать.

## Соглашения в коде

- Каждый блок `unsafe` начинается с комментария `// SAFETY:` — сохраняй это.
- В рабочем коде нет `unwrap()`: ошибки — через `thiserror`, отравленные мьютексы —
  `unwrap_or_else(PoisonError::into_inner)`. `unwrap()` допустим только в тестах.
- Имена тестов — английские предложения: `a_lost_tunnel_freezes_apps_whatever_their_rules`.
- Тексты интерфейса — через `t!("English")` / `tf!("{} of {total}", done, total)`.
  Каждый новый текст добавь с переводом в `src/lang/ru.rs`, сохраняя сортировку по
  байтам. Тесты в `src/lang.rs` (`every_text_has_a_translation`,
  `the_dictionary_is_sorted_and_names_the_same_values`) упадут, если перевод забыт.
- Сообщения коммитов — английское предложение о том, что изменилось для пользователя:
  `Keep protecting when an app's file is gone, ...`. Релизный коммит:
  `Argus X.Y.Z: <главное>`.

## Релиз

1. Поднять `version` в `Cargo.toml`.
2. Написать `docs/releases/vX.Y.Z.md` — CI берёт оттуда текст релиза.
3. Тег `vX.Y.Z` → CI собирает `Argus.exe`, подписывает attestation и публикует релиз.
   Сборка каждого коммита в `main` кладёт `Argus.exe` в артефакты запуска Actions.
