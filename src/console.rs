//! Console programs: from the command typed in a terminal to the process that really
//! runs it.
//!
//! Windows identifies a program by its executable. A program written for Node or
//! Python runs as `node.exe` or `python.exe`, which other programs share, so rules
//! for it would cover them all. Such a program gets a copy of its interpreter of its
//! own instead (see `windows_backend::console`). Commands usually reach their program
//! through wrappers: batch files of npm, launchers of pip, shims of Scoop. This
//! module follows them.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// Interpreters that a program can get a copy of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Node,
    Bun,
    Deno,
    Python,
}

impl Runtime {
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "Node.js",
            Self::Bun => "Bun",
            Self::Deno => "Deno",
            Self::Python => "Python",
        }
    }
}

/// The interpreter that `image` is, if Argus can make a copy of it.
pub fn runtime_of(image: &Path) -> Option<Runtime> {
    match kind(image) {
        Kind::Runtime(runtime) => Some(runtime),
        _ => None,
    }
}

/// What an executable is, judged by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Runtime(Runtime),
    /// An interpreter that cannot get a copy of its own yet.
    OtherInterpreter(&'static str),
    Program,
}

fn kind(image: &Path) -> Kind {
    let stem = image
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let python = stem == "python"
        || stem == "pythonw"
        || stem.strip_prefix("python3").is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .trim_start_matches('.')
                    .bytes()
                    .all(|b| b.is_ascii_digit())
        });
    if python {
        return Kind::Runtime(Runtime::Python);
    }
    match stem.as_str() {
        "node" => Kind::Runtime(Runtime::Node),
        "bun" => Kind::Runtime(Runtime::Bun),
        "deno" => Kind::Runtime(Runtime::Deno),
        "py" | "pyw" => Kind::OtherInterpreter("py"),
        "java" | "javaw" => Kind::OtherInterpreter("Java"),
        "ruby" | "rubyw" => Kind::OtherInterpreter("Ruby"),
        "perl" => Kind::OtherInterpreter("Perl"),
        "php" => Kind::OtherInterpreter("PHP"),
        "pwsh" | "powershell" => Kind::OtherInterpreter("PowerShell"),
        "cmd" => Kind::OtherInterpreter("cmd"),
        "wscript" | "cscript" => Kind::OtherInterpreter("Windows Script Host"),
        "dotnet" => Kind::OtherInterpreter(".NET"),
        _ => Kind::Program,
    }
}

/// Where a command leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The files on the way, starting with the one that a terminal finds.
    pub chain: Vec<PathBuf>,
    /// The executable that really runs and goes online.
    pub program: PathBuf,
    /// Arguments that come before the user's own, such as the script.
    pub args: Vec<String>,
    /// Set if `program` is an interpreter that other programs may share.
    pub runtime: Option<Runtime>,
    /// The Python virtual environment whose packages the program uses.
    pub venv: Option<PathBuf>,
}

/// Programs in interpreters, and executables that the user installed for themselves,
/// passing over the folders of Windows.
pub fn discover_with(search: &Search) -> Vec<Discovered> {
    let under = |folder: Option<std::ffi::OsString>| {
        folder.map(|folder| {
            let lower = Path::new(&folder).to_string_lossy().to_lowercase();
            lower.trim_end_matches('\\').to_owned() + "\\"
        })
    };
    let windows = under(std::env::var_os("SystemRoot"));
    let home = under(std::env::var_os("USERPROFILE"));
    let starts = |path: &Path, prefix: &Option<String>| {
        let lower = path.to_string_lossy().to_lowercase() + "\\";
        prefix
            .as_deref()
            .is_some_and(|prefix| lower.starts_with(prefix))
    };
    search.discover(&|folder| starts(folder, &windows), &|program| {
        starts(program, &home)
    })
}

/// A command that [`Search::discover`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    pub command: String,
    pub resolved: Resolved,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResolveError {
    #[error("{}", tf!("there is no command “{}” in PATH", .0))]
    NotFound(String),
    #[error("{}", tf!("“{}” is the interpreter itself. Give the command of the program that runs in it", .0))]
    Interpreter(String),
    #[error("{}: {}", .file.display(), .reason)]
    Unsupported { file: PathBuf, reason: String },
}

/// Where to look for commands, as a terminal would.
pub struct Search<'a> {
    /// The value of `PATH`.
    pub path: &'a OsStr,
    /// The value of `PATHEXT`.
    pub extensions: &'a str,
    /// Folders to pass over: the one with Argus's own commands.
    pub skip: &'a [PathBuf],
}

impl Search<'_> {
    /// The file that a terminal would start for `command`.
    pub fn find(&self, command: &str) -> Option<PathBuf> {
        let extensions: Vec<String> = self
            .extensions
            .split(';')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| e.starts_with('.'))
            .collect();
        let path = Path::new(command);
        let name = path.file_name()?.to_str()?;
        let has_extension = path.extension().is_some_and(|extension| {
            let extension = format!(".{}", extension.to_string_lossy().to_lowercase());
            extensions.contains(&extension)
        });
        let candidates = |folder: &Path| -> Vec<PathBuf> {
            if has_extension {
                vec![folder.join(name)]
            } else {
                let names = extensions
                    .iter()
                    .map(|extension| format!("{name}{extension}"));
                names.map(|name| folder.join(name)).collect()
            }
        };
        if command.contains(['\\', '/']) {
            let folder = path.parent().filter(|folder| folder.is_absolute())?;
            return candidates(folder).into_iter().find(|c| c.is_file());
        }
        std::env::split_paths(self.path)
            .filter(|folder| folder.is_absolute())
            .filter(|folder| !self.skip.iter().any(|skip| same_folder(skip, folder)))
            .flat_map(|folder| candidates(&folder))
            .find(|candidate| candidate.is_file())
    }

    /// Follows `command` to the program that really runs.
    pub fn resolve(&self, command: &str) -> Result<Resolved, ResolveError> {
        let file = self
            .find(command)
            .ok_or_else(|| ResolveError::NotFound(command.to_owned()))?;
        let resolved = self.follow(&file, 0)?;
        if resolved.runtime.is_some() && resolved.args.is_empty() {
            return Err(ResolveError::Interpreter(command.to_owned()));
        }
        Ok(resolved)
    }

    /// The console programs that the commands in PATH lead to: those that run in an
    /// interpreter, and executables for which `is_users` holds, such as those in the
    /// folders of the user. Folders for which `is_system` holds are passed over. Each
    /// command once, as a terminal would find it. Sorted by name.
    pub fn discover(
        &self,
        is_system: &dyn Fn(&Path) -> bool,
        is_users: &dyn Fn(&Path) -> bool,
    ) -> Vec<Discovered> {
        let extensions: Vec<String> = self
            .extensions
            .split(';')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| e.starts_with('.'))
            .collect();
        let mut seen = std::collections::HashSet::new();
        let mut found = Vec::new();
        let folders = std::env::split_paths(self.path)
            .filter(|folder| folder.is_absolute())
            .filter(|folder| !self.skip.iter().any(|skip| same_folder(skip, folder)));
        for folder in folders {
            if is_system(&folder) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            // Per command, the file whose extension comes first in PATHEXT, as a
            // terminal takes it.
            let mut files: std::collections::BTreeMap<String, (usize, PathBuf)> =
                std::collections::BTreeMap::new();
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some((stem, extension)) = name.rsplit_once('.') else {
                    continue;
                };
                let extension = format!(".{}", extension.to_lowercase());
                let Some(rank) = extensions.iter().position(|e| *e == extension) else {
                    continue;
                };
                let file = (rank, entry.path());
                files
                    .entry(stem.to_owned())
                    .and_modify(|best| {
                        if rank < best.0 {
                            *best = file.clone();
                        }
                    })
                    .or_insert(file);
            }
            for (command, (_, file)) in files {
                if !is_valid_command(&command) || !seen.insert(command.to_lowercase()) {
                    continue;
                }
                let Ok(resolved) = self.resolve_file(&file) else {
                    continue;
                };
                if resolved.runtime.is_some() || is_users(&resolved.program) {
                    found.push(Discovered { command, resolved });
                }
            }
        }
        found.sort_by_key(|found| found.command.to_lowercase());
        found
    }

    /// Like [`resolve`](Self::resolve), for a file chosen by hand.
    pub fn resolve_file(&self, file: &Path) -> Result<Resolved, ResolveError> {
        let resolved = self.follow(file, 0)?;
        if resolved.runtime.is_some() && resolved.args.is_empty() {
            return Err(ResolveError::Interpreter(file.display().to_string()));
        }
        Ok(resolved)
    }

    fn follow(&self, file: &Path, depth: usize) -> Result<Resolved, ResolveError> {
        let unsupported = |reason: &str| ResolveError::Unsupported {
            file: file.to_owned(),
            reason: reason.to_owned(),
        };
        if depth > 8 {
            return Err(unsupported(t!(
                "the program is started through too many wrappers"
            )));
        }
        let extension = file
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let (next, args) = match extension.as_str() {
            "cmd" | "bat" => {
                let text = read_text(file)?;
                let folder = file.parent().unwrap_or(Path::new(""));
                let (program, args) = batch_command(&text, folder, |program| self.locate(program))
                    .ok_or_else(|| {
                        unsupported(t!("Argus cannot tell which program this batch file starts"))
                    })?;
                (program, args)
            }
            "js" | "mjs" | "cjs" => (self.interpreter("node", file)?, vec![path_text(file)]),
            "py" | "pyw" => (self.interpreter("python", file)?, vec![path_text(file)]),
            "exe" | "com" => return self.executable(file, depth),
            _ => return Err(unsupported(t!("Argus cannot run files of this kind"))),
        };
        let mut resolved = self.follow(&next, depth + 1)?;
        resolved.chain.insert(0, file.to_owned());
        resolved.args.extend(args);
        Ok(resolved)
    }

    fn executable(&self, file: &Path, depth: usize) -> Result<Resolved, ResolveError> {
        let unsupported = |reason: &str| ResolveError::Unsupported {
            file: file.to_owned(),
            reason: reason.to_owned(),
        };
        let text = file.to_string_lossy().to_lowercase();
        if text.contains(r"\microsoft\windowsapps\") {
            return Err(unsupported(t!(
                "this is an alias of an app from the Microsoft Store. Add the app itself from the list of programs"
            )));
        }
        if text.contains(r"\volta\") {
            return Err(unsupported(t!(
                "programs installed through Volta are not supported yet"
            )));
        }
        let program = |runtime, venv| Resolved {
            chain: vec![file.to_owned()],
            program: file.to_owned(),
            args: Vec::new(),
            runtime,
            venv,
        };
        match kind(file) {
            Kind::Runtime(Runtime::Python) => {
                // A virtual environment's python.exe only starts the one it was made from.
                return Ok(match python_environment(file) {
                    Some((venv, home)) => {
                        let base = home.join(file.file_name().unwrap_or(OsStr::new("python.exe")));
                        Resolved {
                            chain: vec![file.to_owned(), base.clone()],
                            program: base,
                            args: Vec::new(),
                            runtime: Some(Runtime::Python),
                            venv: Some(venv),
                        }
                    }
                    None => program(Some(Runtime::Python), None),
                });
            }
            Kind::Runtime(runtime) => return Ok(program(Some(runtime), None)),
            Kind::OtherInterpreter(name) => {
                return Err(unsupported(&tf!(
                    "programs for {name} are not supported yet",
                    name
                )));
            }
            Kind::Program => {}
        }
        let shim = file.with_extension("shim");
        if shim.is_file() {
            let text = read_text(&shim)?;
            let (target, args) = scoop_shim(&text)
                .ok_or_else(|| unsupported(t!("Argus cannot read this shim of Scoop")))?;
            let mut resolved = self.follow(&target, depth + 1)?;
            resolved.chain.insert(0, file.to_owned());
            resolved.args.extend(args);
            return Ok(resolved);
        }
        // The launchers of pip and uv are small. Larger programs are not read whole.
        let size = std::fs::metadata(file).map_or(0, |metadata| metadata.len());
        if size > MAX_LAUNCHER || !may_be_launcher(file) {
            return Ok(program(None, None));
        }
        let bytes = std::fs::read(file).map_err(|error| unsupported(&error.to_string()))?;
        if let Some(python) = python_launcher(&bytes) {
            let python = absolute(file.parent().unwrap_or(Path::new("")), &python);
            let mut resolved = self.follow(&python, depth + 1)?;
            resolved.chain.insert(0, file.to_owned());
            // Python runs the archive appended to the launcher.
            resolved.args.push(path_text(file));
            return Ok(resolved);
        }
        Ok(program(None, None))
    }

    /// The program a batch file names, which may be a bare command.
    fn locate(&self, program: &str) -> Option<PathBuf> {
        let path = Path::new(program);
        if path.is_absolute() {
            return path.is_file().then(|| path.to_owned());
        }
        if program.contains(['\\', '/']) {
            return None;
        }
        self.find(program)
    }

    fn interpreter(&self, name: &str, script: &Path) -> Result<PathBuf, ResolveError> {
        self.find(name).ok_or_else(|| ResolveError::Unsupported {
            file: script.to_owned(),
            reason: tf!("{name} is not in PATH", name),
        })
    }
}

fn read_text(file: &Path) -> Result<String, ResolveError> {
    let bytes = std::fs::read(file).map_err(|error| ResolveError::Unsupported {
        file: file.to_owned(),
        reason: error.to_string(),
    })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn same_folder(a: &Path, b: &Path) -> bool {
    let text = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    text(a) == text(b)
}

/// `path` relative to `folder`, without `.` and `..`.
fn absolute(folder: &Path, path: &Path) -> PathBuf {
    let joined = folder.join(path);
    let mut result = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other),
        }
    }
    result
}

/// The command that a batch file of npm, pnpm or yarn runs: the program and the
/// arguments before `%*`. `locate` finds a program by its name or path.
///
/// Such files set variables to choose a program, for example a `node.exe` next to
/// them and else the one in PATH. Every value a variable is set to is a candidate,
/// in the order of the file, and the first command whose program exists wins.
fn batch_command(
    text: &str,
    folder: &Path,
    locate: impl Fn(&str) -> Option<PathBuf>,
) -> Option<(PathBuf, Vec<String>)> {
    let mut here = folder.to_string_lossy().into_owned();
    if !here.ends_with('\\') {
        here.push('\\');
    }
    let base = |text: &str| text.replace("%~dp0", &here).replace("%~DP0", &here);
    let mut variables: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('@').trim();
        let Some(set) = line.get(..4).filter(|s| s.eq_ignore_ascii_case("set ")) else {
            continue;
        };
        let rest = line[set.len()..].trim();
        if rest.starts_with('/') {
            continue;
        }
        let rest = match rest.strip_prefix('"') {
            Some(quoted) => quoted.rsplit_once('"').map_or(quoted, |(inner, _)| inner),
            None => rest,
        };
        if let Some((name, value)) = rest.split_once('=') {
            variables.push((name.trim().to_uppercase(), base(value)));
        }
    }
    let expand = |word: &str| expand_variables(&base(word), &variables);

    let mut commands = Vec::new();
    for line in text.lines() {
        if !line.contains("%*") {
            continue;
        }
        // Whatever comes before the last `&` sets things up for the command.
        let command = line.rsplit('&').next().unwrap_or(line);
        let command = command.trim().trim_start_matches('@').trim();
        let command = match command.get(..5) {
            Some(call) if call.eq_ignore_ascii_case("call ") => &command[5..],
            _ => command,
        };
        let mut words = split_words(command);
        let Some(star) = words.iter().position(|word| word == "%*") else {
            continue;
        };
        words.truncate(star);
        if words.is_empty() {
            continue;
        }
        let program = words.remove(0);
        commands.push((program, words));
    }
    commands.into_iter().find_map(|(program, args)| {
        let program = expand(&program)
            .iter()
            .find_map(|program| locate(program))?;
        let args = args
            .iter()
            .map(|arg| {
                let choices = expand(arg);
                // A path that exists, as the batch file checks with `IF EXIST`.
                let existing = choices
                    .iter()
                    .find(|c| Path::new(c).is_absolute() && Path::new(c).exists());
                existing.or(choices.first()).map(|arg| tidy(arg))
            })
            .collect::<Option<Vec<_>>>()?;
        Some((PathBuf::from(tidy(&program.to_string_lossy())), args))
    })
}

/// Every way `text` reads with the values of `variables`. Values that still name an
/// unknown variable, such as one set in a loop, are left out.
fn expand_variables(text: &str, variables: &[(String, String)]) -> Vec<String> {
    let mut done = Vec::new();
    let mut open = vec![(text.to_owned(), 0)];
    while let Some((text, depth)) = open.pop() {
        let Some((before, name, after)) = first_variable(&text) else {
            done.push(text);
            continue;
        };
        if depth > 4 || done.len() + open.len() > 32 {
            continue;
        }
        let values = variables
            .iter()
            .filter(|(known, _)| known.eq_ignore_ascii_case(name));
        // Popped from the end: pushed in reverse to keep the order of the file.
        let mut next: Vec<_> = values
            .map(|(_, value)| (format!("{before}{value}{after}"), depth + 1))
            .collect();
        next.reverse();
        open.extend(next);
    }
    done
}

/// The first `%NAME%` in `text`, other than `%*`.
fn first_variable(text: &str) -> Option<(&str, &str, &str)> {
    let start = text.find('%')?;
    let rest = &text[start + 1..];
    let end = rest.find('%')?;
    let name = &rest[..end];
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((&text[..start], name, &rest[end + 1..]))
}

/// Doubled backslashes come from `%dp0%\`.
fn tidy(arg: &str) -> String {
    let path = Path::new(arg);
    if path.is_absolute() {
        path_text(&absolute(Path::new(""), path))
    } else {
        arg.to_owned()
    }
}

/// Splits a command line at spaces outside quotes, dropping the quotes.
fn split_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in command.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            ' ' | '\t' if !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// A `.shim` file of Scoop: `path = "..."` and maybe `args = ...`.
fn scoop_shim(text: &str) -> Option<(PathBuf, Vec<String>)> {
    let mut path = None;
    let mut args = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_lowercase().as_str() {
            "path" => path = Some(PathBuf::from(value.trim_matches('"'))),
            "args" => args = split_words(value),
            _ => {}
        }
    }
    Some((path.filter(|path| path.is_absolute())?, args))
}

/// Far more than a launcher of pip or uv with its script, which take some hundred KB.
const MAX_LAUNCHER: u64 = 8 << 20;

/// Whether the end of the file looks like that of a launcher: the marker of uv, or the
/// end of a zip archive. Reads only the end.
fn may_be_launcher(file: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 64 << 10;
    let Ok(mut opened) = std::fs::File::open(file) else {
        return true;
    };
    let size = opened.metadata().map_or(0, |metadata| metadata.len());
    let mut tail = Vec::new();
    let read = opened
        .seek(SeekFrom::Start(size.saturating_sub(TAIL)))
        .and_then(|_| opened.read_to_end(&mut tail));
    if read.is_err() {
        return true;
    }
    tail.ends_with(b"UVSC") || find_last(&tail, b"PK\x05\x06").is_some()
}

/// The Python that a launcher made by pip or uv starts. Both are an executable with
/// a zip archive appended.
fn python_launcher(bytes: &[u8]) -> Option<PathBuf> {
    // uv: the archive, the path of Python, its length and a marker.
    if let Some(rest) = bytes.strip_suffix(b"UVSC") {
        let length: [u8; 4] = rest.get(rest.len().checked_sub(4)?..)?.try_into().ok()?;
        let length = u32::from_le_bytes(length) as usize;
        let rest = &rest[..rest.len() - 4];
        let path = rest.get(rest.len().checked_sub(length)?..)?;
        return Some(PathBuf::from(String::from_utf8(path.to_vec()).ok()?));
    }
    // pip (distlib): `#!python` and a line break right before the archive.
    let archive = find_last(bytes, b"PK\x03\x04")?;
    let before = &bytes[..archive];
    let before = before.strip_suffix(b"\n")?;
    let before = before.strip_suffix(b"\r").unwrap_or(before);
    let start = find_last(before, b"#!")?;
    let line = std::str::from_utf8(&before[start + 2..]).ok()?.trim();
    if line.contains('\n') {
        return None;
    }
    let python = match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => line.split_whitespace().next()?,
    };
    (!python.is_empty()).then(|| PathBuf::from(python))
}

fn find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// For the `python.exe` of a virtual environment: the environment and the folder of
/// the Python it was made from.
fn python_environment(python: &Path) -> Option<(PathBuf, PathBuf)> {
    let folder = python.parent()?;
    let venv = [folder, folder.parent()?]
        .into_iter()
        .find(|folder| folder.join("pyvenv.cfg").is_file())?;
    let text = std::fs::read_to_string(venv.join("pyvenv.cfg")).ok()?;
    let home = pyvenv_value(&text, "home")?;
    Some((venv.to_owned(), PathBuf::from(home)))
}

/// A value of a `pyvenv.cfg` file.
pub fn pyvenv_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        name.trim().eq_ignore_ascii_case(key).then(|| value.trim())
    })
}

/// The site-packages folder of a Python virtual environment.
pub fn venv_packages(venv: &Path) -> PathBuf {
    venv.join("Lib").join("site-packages")
}

/// The command name as it is kept: lower case, without an extension.
pub fn command_name(command: &str) -> String {
    let name = Path::new(command.trim())
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = match name.rsplit_once('.') {
        Some((stem, extension))
            if ["exe", "cmd", "bat", "com", "ps1"].contains(&extension.to_lowercase().as_str()) =>
        {
            stem.to_owned()
        }
        _ => name,
    };
    name.to_lowercase()
}

/// Whether a command name is safe to use as a file name for its wrapper.
pub fn is_valid_command(command: &str) -> bool {
    !command.is_empty()
        && command.len() <= 64
        && command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && !command.starts_with('.')
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;

    struct Folder(tempfile::TempDir);

    impl Folder {
        fn new() -> Self {
            Self(tempfile::tempdir().unwrap())
        }

        fn path(&self) -> &Path {
            self.0.path()
        }

        fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
            let path = self.path().join(name.replace('/', "\\"));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            path
        }

        fn search(&self, folders: &[&Path]) -> (std::ffi::OsString, Vec<PathBuf>) {
            let path = std::env::join_paths(folders).unwrap();
            (path, Vec::new())
        }
    }

    const EXTENSIONS: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.JS";

    fn search<'a>(path: &'a OsStr, skip: &'a [PathBuf]) -> Search<'a> {
        Search {
            path,
            extensions: EXTENSIONS,
            skip,
        }
    }

    const NPM_SHIM: &str = r#"@ECHO off
GOTO start
:find_dp0
SET dp0=%~dp0
EXIT /b
:start
SETLOCAL
CALL :find_dp0

IF EXIST "%dp0%\node.exe" (
  SET "_prog=%dp0%\node.exe"
) ELSE (
  SET "_prog=node"
  SET PATHEXT=%PATHEXT:;.JS;=;%
)

endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\@google\gemini-cli\dist\index.js" %*
"#;

    const OLD_NPM_SHIM: &str = r#"@IF EXIST "%~dp0\node.exe" (
  "%~dp0\node.exe"  "%~dp0\node_modules\qwen\cli.js" %*
) ELSE (
  @SETLOCAL
  @SET PATHEXT=%PATHEXT:;.JS;=;%
  node  "%~dp0\node_modules\qwen\cli.js" %*
)"#;

    #[test]
    fn an_npm_command_runs_its_script_in_the_node_of_path() {
        let folder = Folder::new();
        let npm = folder.path().join("npm");
        let nodejs = folder.path().join("nodejs");
        folder.file("npm/gemini.cmd", NPM_SHIM);
        folder.file("npm/gemini", "#!/bin/sh");
        folder.file("npm/gemini.ps1", "");
        let node = folder.file("nodejs/node.exe", "MZ");
        let (path, skip) = folder.search(&[&npm, &nodejs]);
        let resolved = search(&path, &skip).resolve("gemini").unwrap();
        assert_eq!(resolved.program, node);
        assert_eq!(resolved.runtime, Some(Runtime::Node));
        let script = npm.join(r"node_modules\@google\gemini-cli\dist\index.js");
        assert_eq!(resolved.args, [script.to_string_lossy()]);
        assert_eq!(resolved.chain, [npm.join("gemini.cmd"), node]);
    }

    #[test]
    fn the_console_programs_in_path_are_found() {
        let folder = Folder::new();
        let npm = folder.path().join("npm");
        let nodejs = folder.path().join("nodejs");
        let tools = folder.path().join("tools");
        let own = folder.path().join("own");
        folder.file("npm/gemini.cmd", NPM_SHIM);
        folder.file("npm/gemini.ps1", "");
        folder.file("npm/readme.txt", "");
        folder.file("nodejs/node.exe", "MZ");
        folder.file("tools/git.exe", "MZ");
        // Hidden behind the first one, as in a terminal.
        folder.file("tools/gemini.exe", "MZ");
        let mine = folder.file("own/mytool.exe", "MZ");
        let (path, skip) = folder.search(&[&npm, &nodejs, &tools, &own]);
        let found = search(&path, &skip)
            .discover(&|folder| folder == tools.join("system"), &|program| {
                program.starts_with(&own)
            });
        let commands: Vec<&str> = found.iter().map(|f| f.command.as_str()).collect();
        // node itself is an interpreter, git is not in a folder of the user.
        assert_eq!(commands, ["gemini", "mytool"]);
        assert_eq!(found[0].resolved.runtime, Some(Runtime::Node));
        assert_eq!(found[1].resolved.program, mine);
    }

    #[test]
    fn a_node_next_to_the_batch_file_comes_first() {
        let folder = Folder::new();
        let npm = folder.path().join("npm");
        folder.file("npm/qwen.cmd", OLD_NPM_SHIM);
        let own = folder.file("npm/node.exe", "MZ");
        folder.file("nodejs/node.exe", "MZ");
        let (path, skip) = folder.search(&[&npm, &folder.path().join("nodejs")]);
        let resolved = search(&path, &skip).resolve("qwen").unwrap();
        assert_eq!(resolved.program, own);
        assert_eq!(
            resolved.args,
            [npm.join(r"node_modules\qwen\cli.js").to_string_lossy()]
        );
        // Without it, the one in PATH.
        fs::remove_file(&own).unwrap();
        let resolved = search(&path, &skip).resolve("qwen").unwrap();
        assert_eq!(resolved.program, folder.path().join(r"nodejs\node.exe"));
    }

    #[test]
    fn the_batch_file_of_npm_itself_is_followed() {
        let text = r#"@ECHO OFF
SETLOCAL
SET "NODE_EXE=%~dp0\node.exe"
IF NOT EXIST "%NODE_EXE%" (
  SET "NODE_EXE=node"
)
SET "NPM_CLI_JS=%~dp0\node_modules\npm\bin\npm-cli.js"
FOR /F "delims=" %%F IN ('CALL "%NODE_EXE%" "%NPM_PREFIX_JS%"') DO (
  SET "NPM_PREFIX_NPM_CLI_JS=%%F\node_modules\npm\bin\npm-cli.js"
)
IF EXIST "%NPM_PREFIX_NPM_CLI_JS%" (
  SET "NPM_CLI_JS=%NPM_PREFIX_NPM_CLI_JS%"
)
"%NODE_EXE%" "%NPM_CLI_JS%" %*
"#;
        let folder = Folder::new();
        folder.file("nodejs/npm.cmd", text);
        let node = folder.file("nodejs/node.exe", "MZ");
        let cli = folder.file("nodejs/node_modules/npm/bin/npm-cli.js", "");
        let (path, skip) = folder.search(&[&folder.path().join("nodejs")]);
        let resolved = search(&path, &skip).resolve("npm").unwrap();
        assert_eq!(resolved.program, node);
        assert_eq!(resolved.args, [cli.to_string_lossy()]);
    }

    #[test]
    fn a_program_of_its_own_needs_no_interpreter() {
        let folder = Folder::new();
        let claude = folder.file("bin/claude.exe", "MZ just a program");
        let (path, skip) = folder.search(&[&folder.path().join("bin")]);
        let resolved = search(&path, &skip).resolve("claude").unwrap();
        assert_eq!(resolved.program, claude);
        assert_eq!(resolved.runtime, None);
        assert!(resolved.args.is_empty());
    }

    #[test]
    fn the_folder_of_argus_commands_is_passed_over() {
        let folder = Folder::new();
        let own = folder.path().join("argus");
        folder.file("argus/claude.exe", "MZ");
        let real = folder.file("bin/claude.exe", "MZ");
        let (path, _) = folder.search(&[&own, &folder.path().join("bin")]);
        let skip = [own];
        assert_eq!(search(&path, &skip).find("claude"), Some(real));
    }

    #[test]
    fn an_interpreter_alone_is_not_a_program() {
        let folder = Folder::new();
        folder.file("nodejs/node.exe", "MZ");
        let (path, skip) = folder.search(&[&folder.path().join("nodejs")]);
        assert_eq!(
            search(&path, &skip).resolve("node"),
            Err(ResolveError::Interpreter("node".into()))
        );
    }

    #[test]
    fn a_pip_launcher_runs_in_the_python_of_its_environment() {
        let folder = Folder::new();
        let base = folder.path().join("Python312");
        folder.file("Python312/python.exe", "MZ");
        let venv = folder.path().join("venv");
        folder.file(
            "venv/pyvenv.cfg",
            format!(
                "home = {}\ninclude-system-site-packages = false\n",
                base.display()
            ),
        );
        let python = folder.file("venv/Scripts/python.exe", "MZ");
        let mut launcher = b"MZ launcher code".to_vec();
        launcher.extend(format!("#!\"{}\"\r\n", python.display()).as_bytes());
        launcher.extend(b"PK\x03\x04 archive PK\x05\x06 end of the archive");
        let aider = folder.file("venv/Scripts/aider.exe", launcher);
        let (path, skip) = folder.search(&[&folder.path().join(r"venv\Scripts")]);
        let resolved = search(&path, &skip).resolve("aider").unwrap();
        assert_eq!(resolved.program, base.join("python.exe"));
        assert_eq!(resolved.runtime, Some(Runtime::Python));
        assert_eq!(resolved.venv, Some(venv));
        assert_eq!(resolved.args, [aider.to_string_lossy()]);
    }

    #[test]
    fn a_uv_launcher_names_its_python_at_the_end() {
        let folder = Folder::new();
        let python = folder.file("tool/Scripts/python.exe", "MZ");
        let mut launcher = b"MZ trampoline PK\x03\x04 archive".to_vec();
        let text = python.to_string_lossy();
        launcher.extend(text.as_bytes());
        launcher.extend((text.len() as u32).to_le_bytes());
        launcher.extend(b"UVSC");
        let tool = folder.file("bin/tool.exe", launcher);
        let (path, skip) = folder.search(&[&folder.path().join("bin")]);
        let resolved = search(&path, &skip).resolve("tool").unwrap();
        assert_eq!(resolved.program, python);
        assert_eq!(resolved.args, [tool.to_string_lossy()]);
    }

    #[test]
    fn a_scoop_shim_leads_to_its_program() {
        let folder = Folder::new();
        let real = folder.file("apps/gh/gh.exe", "MZ");
        folder.file("shims/gh.exe", "MZ shim");
        folder.file(
            "shims/gh.shim",
            format!(
                "path = \"{}\"\nargs = --flag \"two words\"\n",
                real.display()
            ),
        );
        let (path, skip) = folder.search(&[&folder.path().join("shims")]);
        let resolved = search(&path, &skip).resolve("gh").unwrap();
        assert_eq!(resolved.program, real);
        assert_eq!(resolved.args, ["--flag", "two words"]);
    }

    #[test]
    fn unknown_batch_files_and_interpreters_are_refused() {
        let folder = Folder::new();
        folder.file("bin/odd.cmd", "@echo %SOMETHING%\n%RUNNER% %*");
        folder.file("bin/tool.cmd", "@java -jar \"%~dp0tool.jar\" %*");
        folder.file("bin/java.exe", "MZ");
        let (path, skip) = folder.search(&[&folder.path().join("bin")]);
        let search = search(&path, &skip);
        assert!(matches!(
            search.resolve("odd"),
            Err(ResolveError::Unsupported { .. })
        ));
        assert!(matches!(
            search.resolve("tool"),
            Err(ResolveError::Unsupported { .. })
        ));
        assert_eq!(
            search.resolve("missing"),
            Err(ResolveError::NotFound("missing".into()))
        );
    }

    #[test]
    fn interpreters_are_told_apart_from_programs() {
        assert_eq!(
            kind(Path::new(r"C:\x\python3.12.exe")),
            Kind::Runtime(Runtime::Python)
        );
        assert_eq!(
            kind(Path::new(r"C:\x\pythonw.exe")),
            Kind::Runtime(Runtime::Python)
        );
        assert_eq!(
            kind(Path::new(r"C:\x\Node.EXE")),
            Kind::Runtime(Runtime::Node)
        );
        assert_eq!(kind(Path::new(r"C:\x\python-tool.exe")), Kind::Program);
        assert_eq!(kind(Path::new(r"C:\x\claude.exe")), Kind::Program);
    }

    #[test]
    fn command_names_are_kept_plain() {
        assert_eq!(command_name("Gemini.CMD"), "gemini");
        assert_eq!(command_name(r"C:\tools\aider.exe"), "aider");
        assert!(is_valid_command("gemini-cli"));
        assert!(!is_valid_command("a b"));
        assert!(!is_valid_command("..\\x"));
    }
}
