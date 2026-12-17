//! Graphical entry point: the dashboard and the tray icon.
#![windows_subsystem = "windows"]

fn main() -> std::process::ExitCode {
    argus::gui::main(argus::gui::Start::from_args(std::env::args_os().skip(1)))
}
