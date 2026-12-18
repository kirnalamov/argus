//! Console programs on the real system. Needs administrator rights.
#![cfg(windows)]

use argus::backend::SecurityBackend;
use argus::config::Config;
use argus::windows_backend::WindowsBackend;

/// Takes out the copies, commands, the entry in PATH and the network blocks that
/// a test with console programs left, as removing Argus would.
#[test]
#[ignore = "needs administrator rights, changes PATH and the persistent network rules"]
fn remove_what_console_programs_left() {
    let backend = WindowsBackend::new(&std::env::temp_dir().join("argus-test-unused"));
    let config = Config::parse("[tunnel]\nauto = true\n").unwrap();
    // Without console programs, everything of theirs goes.
    backend.prepare_console(&config).unwrap();
    argus::windows_backend::remove_console_guards().unwrap();
    let data = std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap()).join("argus");
    assert!(!data.join("bin").exists());
    assert!(!data.join("console").exists());
}
