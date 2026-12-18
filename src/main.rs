//! Command line entry point. `argus-gui` is the graphical one.

use std::path::Path;
use std::process::ExitCode;

use argus::backend::{BackendError, SecurePath};
use argus::config::{Config, ConfigError};
use argus::geo_sync::ExitLocator;
use argus::lang::{self, Language};

fn main() -> ExitCode {
    // Started as the command of a console program, this only asks Argus for it.
    #[cfg(windows)]
    argus::windows_backend::run_if_command();
    lang::choose(Language::of_system());
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["check", path] => check(Path::new(path)),
        ["exit", path] => exit(Path::new(path)),
        ["run", path, ref apps @ ..] => run(Path::new(path), apps),
        ["resolve", command] => resolve(command),
        ["commands"] => commands(),
        _ => {
            eprintln!(
                "{}",
                argus::t!("argus check <config.toml>   check the settings")
            );
            eprintln!(
                "{}",
                argus::t!("argus exit <config.toml>    show where you exit to the internet")
            );
            eprintln!(
                "{}",
                argus::t!("argus run <config.toml> [name of an app]...")
            );
            eprintln!(
                "{}",
                argus::t!("                            protect until Ctrl+C and launch the apps")
            );
            eprintln!(
                "{}",
                argus::t!("argus resolve <command>     show which program a terminal command runs")
            );
            eprintln!(
                "{}",
                argus::t!("argus commands              list the console programs in PATH")
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{}", argus::tf!("error: {error}", error));
            ExitCode::FAILURE
        }
    }
}

/// Looks things up as a terminal would.
fn with_search<T>(work: impl FnOnce(&argus::console::Search) -> T) -> T {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    #[cfg(windows)]
    let skip: Vec<_> = argus::windows_backend::console::commands_folder()
        .into_iter()
        .collect();
    #[cfg(not(windows))]
    let skip = Vec::new();
    work(&argus::console::Search {
        path: &path,
        extensions: &extensions,
        skip: &skip,
    })
}

/// The console programs that could be protected.
fn commands() -> Result<bool, Box<dyn std::error::Error>> {
    for found in with_search(argus::console::discover_with) {
        let kind = match found.resolved.runtime {
            Some(runtime) => runtime.name().to_owned(),
            None => argus::t!("program").to_owned(),
        };
        let program = found.resolved.program.display();
        println!("{:<20} {kind:<8} {program}", found.command);
    }
    Ok(true)
}

/// Follows a command of the terminal to the program that really runs.
fn resolve(command: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let resolved = with_search(|search| search.resolve(command))?;
    for file in &resolved.chain {
        println!("  {}", file.display());
    }
    let line: Vec<String> = std::iter::once(resolved.program.display().to_string())
        .chain(resolved.args.iter().cloned())
        .collect();
    println!("{}", argus::tf!("runs: {}", line.join(" ")));
    if let Some(runtime) = resolved.runtime {
        println!(
            "{}",
            argus::tf!(
                "interpreter: {}, Argus gives the program a copy of its own",
                runtime.name()
            )
        );
    }
    if let Some(venv) = &resolved.venv {
        println!("{}", argus::tf!("virtual environment: {}", venv.display()));
    }
    Ok(true)
}

/// Also switches to the language that the settings ask for.
fn load(path: &Path) -> Result<Config, ConfigError> {
    let config = Config::load(path)?;
    if let Some(language) = config.desktop.language {
        lang::choose(language);
    }
    Ok(config)
}

/// Protects until Ctrl+C.
fn run(path: &Path, apps: &[&str]) -> Result<bool, Box<dyn std::error::Error>> {
    argus::activity::init(true);
    let config = load(path)?;
    if let Some(unknown) = apps
        .iter()
        .find(|a| !config.apps.iter().any(|b| b.name == **a))
    {
        return Err(argus::tf!("the settings have no app “{unknown}”", unknown).into());
    }
    let backend = argus::platform_backend()?.into();
    let supervisor = argus::supervisor::start(backend, config, Box::new(|| {}))?;
    #[cfg(windows)]
    argus::windows_backend::serve_console(supervisor.clone());
    let handle = supervisor.clone();
    if let Err(error) = argus::on_termination(move || handle.stop()) {
        // Without this, frozen apps would stay frozen after we are gone.
        supervisor.stop();
        return Err(error.into());
    }
    for app in apps {
        supervisor.launch(app);
    }
    supervisor.wait();
    Ok(true)
}

/// Detects and prints the exit location. Contacts the configured echo service.
fn exit(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let config = load(path)?;
    let route = argus::platform_backend()?
        .find_path(&config.route)?
        .ok_or(BackendError::PathDown)?;
    let location = ExitLocator::new(&config.geo_sync.unwrap_or_default())?.locate(&route)?;
    println!("{location}");
    println!(
        "{}",
        argus::tf!(
            "Time zone of Windows: {}",
            location.windows_zone().unwrap_or(argus::t!("unknown"))
        )
    );
    Ok(true)
}

/// Reports whether the configuration could be enforced right now.
fn check(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let config = load(path)?;
    let backend = argus::platform_backend()?;
    let mut ready = true;
    let mut report = |label: &str, result: Result<String, String>| match result {
        Ok(text) => println!("{}", argus::tf!("yes   {label}: {text}", label, text)),
        Err(text) => {
            ready = false;
            println!("{}", argus::tf!("NO    {label}: {text}", label, text));
        }
    };

    let rights = backend.preflight();
    report(
        argus::t!("rights"),
        rights.map(|()| "ok".into()).map_err(|e| e.to_string()),
    );
    let route = match backend.find_path(&config.route) {
        Ok(Some(SecurePath::Tunnel(tunnel))) => {
            Ok(argus::tf!("the tunnel “{}” is connected", tunnel.name))
        }
        Ok(Some(SecurePath::Proxy(proxy))) => Ok(argus::tf!(
            "the proxy {} is working",
            proxy.endpoint.address
        )),
        Ok(None) => Err(argus::t!("no matching tunnel or proxy is connected").into()),
        Err(error) => Err(error.to_string()),
    };
    report(argus::t!("tunnel"), route);
    if let Some(geo_sync) = &config.geo_sync {
        let locator = ExitLocator::new(geo_sync);
        report(
            argus::t!("address database"),
            match (locator, &geo_sync.database) {
                (Err(error), _) => Err(error.to_string()),
                (Ok(_), Some(file)) => Ok(file.display().to_string()),
                (Ok(_), None) => Ok(argus::t!(
                    "none, the service for checking the IP reports the country"
                )
                .into()),
            },
        );
    }
    for app in &config.apps {
        for image in app.images() {
            let text = image.display().to_string();
            let result = if image.is_file() {
                Ok(text)
            } else {
                Err(argus::tf!("{text} not found", text))
            };
            report(&app.name, result);
        }
    }
    Ok(ready)
}
