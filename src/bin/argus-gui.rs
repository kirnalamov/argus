//! Graphical entry point: the dashboard and the tray icon.
#![windows_subsystem = "windows"]

fn main() -> std::process::ExitCode {
    // Started as the command of a console program, this only asks Argus for it.
    #[cfg(windows)]
    argus::windows_backend::run_if_command();
    argus::gui::main(argus::gui::Start::from_args(std::env::args_os().skip(1)))
}
