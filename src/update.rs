//! Finds out whether a newer Argus has been released, and downloads it.
//!
//! The only request Argus makes for itself. It asks GitHub for the latest release of
//! the repository, with a User-Agent that names nothing but the version, and can be
//! switched off in the settings. Installing the download is up to the platform.

use std::io::Read;
use std::time::Duration;

use serde::Deserialize;
use ureq::Agent;

/// Major, minor and patch, as in `Cargo.toml`.
pub type Version = [u16; 3];

const REPOSITORY: &str = "kirnalamov/argus";
const LATEST: &str = "https://api.github.com/repos/kirnalamov/argus/releases/latest";
/// The asset that is the program, and the one with its SHA-256.
pub const PROGRAM: &str = "Argus.exe";
const CHECKSUM: &str = "Argus.exe.sha256";

const TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ANSWER: u64 = 1 << 20;
const MAX_CHECKSUM: u64 = 1024;
const MAX_PROGRAM: u64 = 200 << 20;

pub type Digest = [u8; 32];

/// A release that is newer than the running program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// Such as `v0.3.0`.
    pub tag: String,
    /// The page with the release notes.
    pub page: String,
    pub program: Asset,
    pub checksum: Asset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub url: String,
    pub size: u64,
    /// What GitHub itself computed on upload, if it says.
    pub digest: Option<Digest>,
}

/// The parts of GitHub's answer that are used.
#[derive(Deserialize)]
struct RawRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<RawAsset>,
}

#[derive(Deserialize)]
struct RawAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

/// Reads `v1.2.3` or `1.2.3`. Anything else, such as `1.2.3-beta`, is not a release
/// for everyone.
pub fn parse_version(text: &str) -> Option<Version> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.');
    let mut version = [0; 3];
    for part in &mut version {
        let digits = parts.next()?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *part = digits.parse().ok()?;
    }
    parts.next().is_none().then_some(version)
}

pub fn written(version: Version) -> String {
    version.map(|part| part.to_string()).join(".")
}

/// Reads the answer to [`LATEST`]. `None` if the release is not newer than `own`.
pub fn parse_release(json: &str, own: Version) -> Result<Option<Release>, String> {
    let raw: RawRelease = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if raw.draft || raw.prerelease {
        return Ok(None);
    }
    let version = parse_version(&raw.tag_name)
        .ok_or_else(|| tf!("the release {} has no version number", raw.tag_name))?;
    if version <= own {
        return Ok(None);
    }
    let page = format!("https://github.com/{REPOSITORY}/releases/");
    if !raw.html_url.starts_with(&page) {
        return Err(tf!("unexpected address: {}", raw.html_url));
    }
    let asset = |name: &str| -> Result<Asset, String> {
        let found = raw.assets.iter().find(|asset| asset.name == name);
        let found = found.ok_or_else(|| tf!("the release has no file {}", name))?;
        // Only the files of this repository, over HTTPS. GitHub redirects them.
        let place = format!("https://github.com/{REPOSITORY}/releases/download/");
        if !found.browser_download_url.starts_with(&place) {
            return Err(tf!("unexpected address: {}", found.browser_download_url));
        }
        let digest = match found.digest.as_deref() {
            None => None,
            Some(text) => match text.strip_prefix("sha256:") {
                Some(hex) => Some(parse_hex(hex).ok_or_else(|| tf!("not a SHA-256: {}", text))?),
                // Another kind of digest says nothing that is checked here.
                None => None,
            },
        };
        Ok(Asset {
            url: found.browser_download_url.clone(),
            size: found.size,
            digest,
        })
    };
    Ok(Some(Release {
        version,
        tag: raw.tag_name.clone(),
        page: raw.html_url.clone(),
        program: asset(PROGRAM)?,
        checksum: asset(CHECKSUM)?,
    }))
}

fn parse_hex(text: &str) -> Option<Digest> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let mut digest = [0; 32];
    for (byte, pair) in digest.iter_mut().zip(text.chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(digest)
}

/// Reads a file such as `sha256sum` writes: `<hex>  Argus.exe`, or the hex alone.
pub fn parse_checksum(text: &str) -> Result<Digest, String> {
    let text = text.trim_start_matches('\u{feff}');
    let line = text.lines().map(str::trim).find(|line| !line.is_empty());
    let mut words = line.unwrap_or_default().split_whitespace();
    let not_one = || t!("the file with the checksum cannot be read").to_owned();
    let digest = words.next().and_then(parse_hex).ok_or_else(not_one)?;
    match words.next().map(|name| name.trim_start_matches('*')) {
        None => Ok(digest),
        Some(PROGRAM) if words.next().is_none() => Ok(digest),
        Some(_) => Err(not_one()),
    }
}

pub fn sha256(data: &[u8]) -> Digest {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    digest.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

/// Checks the download against everything the release says about it.
pub fn verify(release: &Release, program: &[u8], checksum: &str) -> Result<(), String> {
    let size = program.len() as u64;
    if size != release.program.size {
        let expected = release.program.size;
        return Err(tf!(
            "the download has {size} bytes instead of {expected}",
            size,
            expected
        ));
    }
    let found = sha256(program);
    let mut expected = vec![parse_checksum(checksum)?];
    expected.extend(release.program.digest);
    if expected.iter().any(|digest| *digest != found) {
        return Err(t!("the checksum of the download does not match: nothing was changed").into());
    }
    Ok(())
}

fn agent(timeout: Duration) -> Agent {
    let version = env!("CARGO_PKG_VERSION");
    Agent::config_builder()
        .timeout_global(Some(timeout))
        .https_only(true)
        // Nothing about the system or the language: only what HTTP needs.
        .user_agent(format!("Argus/{version}"))
        .accept_encoding("")
        .build()
        .into()
}

fn get(agent: &Agent, url: &str, accept: &str, limit: u64) -> Result<Vec<u8>, String> {
    agent
        .get(url)
        .header("Accept", accept)
        .call()
        .and_then(|mut reply| reply.body_mut().with_config().limit(limit).read_to_vec())
        .map_err(|e| in_words(&e))
}

/// What went wrong, for a person rather than for a programmer.
fn in_words(error: &ureq::Error) -> String {
    use std::io::ErrorKind;
    match error {
        ureq::Error::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NotConnected => t!("no connection to GitHub").into(),
            ErrorKind::TimedOut => t!("GitHub did not answer in time").into(),
            _ => error.to_string(),
        },
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            t!("no connection to GitHub").into()
        }
        ureq::Error::Timeout(_) => t!("GitHub did not answer in time").into(),
        ureq::Error::StatusCode(403 | 429) => t!("GitHub asks to wait a little").into(),
        ureq::Error::StatusCode(code) => tf!("GitHub answered with the code {code}", code),
        _ => error.to_string(),
    }
}

/// Asks GitHub for the latest release. `None` if it is not newer than `own`.
pub fn check(own: Version) -> Result<Option<Release>, String> {
    let agent = agent(TIMEOUT);
    let answer = get(&agent, LATEST, "application/vnd.github+json", MAX_ANSWER)?;
    parse_release(&String::from_utf8_lossy(&answer), own)
}

/// Reads the body piece by piece, and tells after each piece how many bytes have come.
fn get_with_progress(
    agent: &Agent,
    url: &str,
    limit: u64,
    progress: &dyn Fn(u64),
) -> Result<Vec<u8>, String> {
    let mut reply = agent
        .get(url)
        .header("Accept", "application/octet-stream")
        .call()
        .map_err(|e| in_words(&e))?;
    let mut reader = reply.body_mut().with_config().limit(limit).reader();
    read_with_progress(&mut reader, limit, progress)
}

fn read_with_progress(
    reader: &mut dyn Read,
    expected: u64,
    progress: &dyn Fn(u64),
) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(expected.min(MAX_PROGRAM) as usize);
    let mut piece = vec![0; 64 << 10];
    loop {
        match reader.read(&mut piece) {
            Ok(0) => return Ok(data),
            Ok(read) => {
                data.extend_from_slice(&piece[..read]);
                progress(data.len() as u64);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// Downloads the program and checks its SHA-256. Fails rather than return anything
/// else. `progress` hears how many bytes of the program have come.
pub fn download(release: &Release, progress: &dyn Fn(u64)) -> Result<Vec<u8>, String> {
    let checksum = get(
        &agent(TIMEOUT),
        &release.checksum.url,
        "application/octet-stream",
        MAX_CHECKSUM,
    )?;
    let size = release.program.size;
    if size > MAX_PROGRAM {
        return Err(tf!("the download has {size} bytes", size));
    }
    let program = get_with_progress(
        &agent(DOWNLOAD_TIMEOUT),
        &release.program.url,
        release.program.size,
        progress,
    )?;
    verify(release, &program, &String::from_utf8_lossy(&checksum))?;
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// Shaped like GitHub's answer, with the fields that are not read cut short.
    fn answer(tag: &str, digest: &str) -> String {
        format!(
            r#"{{
  "url": "https://api.github.com/repos/kirnalamov/argus/releases/1",
  "html_url": "https://github.com/kirnalamov/argus/releases/tag/{tag}",
  "tag_name": "{tag}",
  "name": "Argus {tag}",
  "draft": false,
  "prerelease": false,
  "author": {{ "login": "kirnalamov" }},
  "assets": [
    {{
      "name": "Argus.exe",
      "content_type": "application/x-msdownload",
      "size": 4,
      "digest": {digest},
      "browser_download_url": "https://github.com/kirnalamov/argus/releases/download/{tag}/Argus.exe"
    }},
    {{
      "name": "Argus.exe.sha256",
      "size": 76,
      "digest": null,
      "browser_download_url": "https://github.com/kirnalamov/argus/releases/download/{tag}/Argus.exe.sha256"
    }}
  ],
  "body": "Notes"
}}"#
        )
    }

    fn release(tag: &str) -> Release {
        parse_release(&answer(tag, &format!("\"sha256:{HASH}\"")), [0, 2, 1])
            .unwrap()
            .unwrap()
    }

    #[test]
    fn versions_are_read_strictly() {
        assert_eq!(parse_version("v0.2.1"), Some([0, 2, 1]));
        assert_eq!(parse_version("1.10.0"), Some([1, 10, 0]));
        for wrong in [
            "",
            "v",
            "0.2",
            "0.2.1.4",
            "0.2.1-beta",
            "v0.2.x",
            "v0..1",
            "v+1.2.3",
        ] {
            assert_eq!(parse_version(wrong), None, "{wrong}");
        }
        assert_eq!(written([0, 10, 2]), "0.10.2");
    }

    #[test]
    fn only_a_newer_version_is_offered() {
        assert!([0, 10, 0] > [0, 9, 9] && [1, 0, 0] > [0, 99, 99]);
        let offer = |tag: &str| parse_release(&answer(tag, "null"), [0, 2, 1]).unwrap();
        assert_eq!(offer("v0.2.1"), None);
        assert_eq!(offer("v0.2.0"), None);
        assert_eq!(offer("v0.1.9"), None);
        assert_eq!(offer("v0.2.2").unwrap().version, [0, 2, 2]);
        assert_eq!(offer("v0.10.0").unwrap().version, [0, 10, 0]);
        assert!(parse_release(&answer("nightly", "null"), [0, 2, 1]).is_err());
    }

    #[test]
    fn the_answer_of_github_is_understood() {
        let release = release("v0.3.0");
        assert_eq!(release.tag, "v0.3.0");
        assert_eq!(
            release.page,
            "https://github.com/kirnalamov/argus/releases/tag/v0.3.0"
        );
        assert_eq!(release.program.size, 4);
        assert_eq!(release.program.digest, parse_hex(HASH));
        assert_eq!(release.checksum.digest, None);
        assert!(release.checksum.url.ends_with("/v0.3.0/Argus.exe.sha256"));
    }

    #[test]
    fn drafts_and_previews_are_not_offered() {
        for flag in ["draft", "prerelease"] {
            let text = answer("v9.0.0", "null")
                .replace(&format!("\"{flag}\": false"), &format!("\"{flag}\": true"));
            assert_eq!(parse_release(&text, [0, 2, 1]), Ok(None), "{flag}");
        }
    }

    #[test]
    fn files_from_elsewhere_are_refused() {
        let text = answer("v0.3.0", "null");
        let missing = text.replace("\"Argus.exe.sha256\"", "\"Notes.txt\"");
        assert!(parse_release(&missing, [0, 2, 1]).is_err());
        let foreign = text.replace(
            "https://github.com/kirnalamov/argus/releases/download/v0.3.0/Argus.exe\"",
            "https://example.com/Argus.exe\"",
        );
        assert!(parse_release(&foreign, [0, 2, 1]).is_err());
        let plain = text.replace(
            "https://github.com/kirnalamov/argus/releases/download/v0.3.0/Argus.exe.",
            "http://github.com/kirnalamov/argus/releases/download/v0.3.0/Argus.exe.",
        );
        assert!(parse_release(&plain, [0, 2, 1]).is_err());
        let other = text.replace(
            "github.com/kirnalamov/argus/releases/tag",
            "github.com/other/argus/releases/tag",
        );
        assert!(parse_release(&other, [0, 2, 1]).is_err());
        assert!(parse_release("{", [0, 2, 1]).is_err());
        assert!(parse_release(&answer("v0.3.0", "\"sha256:00\""), [0, 2, 1]).is_err());
        // Unknown kinds of digests are left aside.
        let other_kind = answer("v0.3.0", "\"sha512:00\"");
        assert_eq!(
            parse_release(&other_kind, [0, 2, 1])
                .unwrap()
                .unwrap()
                .program
                .digest,
            None
        );
    }

    #[test]
    fn checksum_files_are_read() {
        let digest = parse_hex(HASH).unwrap();
        // As the workflow writes it: ASCII, two spaces, CRLF.
        for text in [
            format!("{HASH}  Argus.exe\r\n"),
            format!("{HASH} *Argus.exe\n"),
            HASH.to_uppercase(),
            format!("\u{feff}\n{HASH}\n"),
        ] {
            assert_eq!(parse_checksum(&text), Ok(digest), "{text:?}");
        }
        for wrong in [
            String::new(),
            format!("{HASH}  Other.exe"),
            format!("{HASH}  Argus.exe extra"),
            HASH[1..].to_owned(),
            HASH.replace('9', "g"),
        ] {
            assert!(parse_checksum(&wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn the_progress_is_told_piece_by_piece() {
        let data = vec![7_u8; 200 << 10];
        let heard = std::cell::RefCell::new(Vec::new());
        let read = read_with_progress(&mut data.as_slice(), data.len() as u64, &|n| {
            heard.borrow_mut().push(n);
        })
        .unwrap();
        assert_eq!(read, data);
        let heard = heard.into_inner();
        assert!(heard.len() >= 4, "{heard:?}");
        assert!(heard.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(heard.last(), Some(&(data.len() as u64)));
    }

    #[test]
    fn sha256_is_right() {
        assert_eq!(sha256(b"test"), parse_hex(HASH).unwrap());
    }

    #[test]
    fn a_download_must_match_every_checksum() {
        let release = release("v0.3.0");
        let file = format!("{HASH}  Argus.exe\r\n");
        assert_eq!(verify(&release, b"test", &file), Ok(()));
        // The same size, other bytes.
        assert!(verify(&release, b"tesT", &file).is_err());
        assert!(verify(&release, b"tests", &file).is_err());
        let other = format!("{}  Argus.exe", "0".repeat(64));
        assert!(verify(&release, b"test", &other).is_err());
        // GitHub's own digest counts, too.
        let mut wrong_digest = release.clone();
        wrong_digest.program.digest = Some([0; 32]);
        assert!(verify(&wrong_digest, b"test", &file).is_err());
        let mut no_digest = release;
        no_digest.program.digest = None;
        assert_eq!(verify(&no_digest, b"test", &file), Ok(()));
    }
}
