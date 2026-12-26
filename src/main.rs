mod docker;
mod guidance;
mod input;
mod orphans;
mod sarif;

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use volhint::baseline::{Baseline, BaselineSummary};
use volhint::compare::{Comparison, compare};
use volhint::{Compose, Container, DaemonInfo, Image, Report, audit_with_daemon_info};

static STDIN_READ: AtomicBool = AtomicBool::new(false);

const HELP: &str = concat!(
    env!("CARGO_PKG_NAME"),
    " ",
    env!("CARGO_PKG_VERSION"),
    "

Read-only checks of image-declared volumes, resolved Compose mounts and optional deployed mounts.

Offline:
  volhint --compose resolved.json --images images.json [--containers containers.json] [--daemon-info daemon.json] [--json | --sarif]
Live (local images only, never pulls or starts containers):
  volhint --live [-f compose.yaml] [-f override.yaml] [COMPOSE OPTIONS] [--docker PATH] [--timeout SECONDS] [--json | --sarif]
  Compose options: -p/--project-name NAME, --profile NAME, --env-file FILE, --project-directory DIR
Compare saved reports:
  volhint diff before.json after.json [--json | --sarif]
Check captured anonymous volumes after replacement:
  volhint orphans before.json [--docker PATH] [--timeout SECONDS] [--json | --sarif]
Review existing warnings for CI:
  volhint baseline report.json > reviewed.json
  volhint --live -f compose.yaml --baseline reviewed.json [--json | --sarif]

Explain a finding without Docker access:
  volhint --explain VH002

Inputs are standard Docker JSON: compose config --format json, image inspect, container inspect.
Exit 0: no warning observed in supported checks; 1: warning(s); 2: incomplete evidence or an error.
Add --distinct-exit-codes to audit or diff: emitted incomplete reports exit 3; errors stay 2.
Diff exits 1 for changes. With --baseline, only new warnings cause exit 1; all findings remain visible.
This does not establish application persistence, backup coverage or upgrade safety.
Live collection defaults to a 30-second total deadline (1..3600 seconds).
Each JSON file and Docker output is limited to 64 MiB. Use - for one stdin input; Unix pipes are accepted with a bounded read deadline.
Reports are limited to 64 MiB and 100,000 findings or comparison changes; hitting a resource limit exits 2.
Use --version for the installed version. Bare invocation prints this usage and exits 0.
Long value options accept --option=value; Compose file selection uses -f FILE.
With --sarif, --sarif-source FILE explicitly associates results with a source file (no inferred lines).
"
);

#[derive(Default)]
struct Args {
    compose: Option<PathBuf>,
    images: Option<PathBuf>,
    containers: Option<PathBuf>,
    daemon_info: Option<PathBuf>,
    baseline: Option<PathBuf>,
    docker: Option<PathBuf>,
    files: Vec<PathBuf>,
    compose_options: Vec<OsString>,
    live: bool,
    json: bool,
    sarif: bool,
    sarif_source: Option<PathBuf>,
    explain: Option<String>,
    timeout: Option<Duration>,
    version: bool,
    distinct_exit_codes: bool,
}

fn option_parts(value: &OsStr) -> (&OsStr, Option<&OsStr>) {
    let bytes = value.as_encoded_bytes();
    if !bytes.starts_with(b"--") {
        return (value, None);
    }
    let Some(index) = bytes.iter().position(|byte| *byte == b'=') else {
        return (value, None);
    };
    // ASCII '=' is a valid boundary in the platform's encoded OS string.
    unsafe {
        (
            OsStr::from_encoded_bytes_unchecked(&bytes[..index]),
            Some(OsStr::from_encoded_bytes_unchecked(&bytes[index + 1..])),
        )
    }
}

fn is_option(value: &OsStr) -> bool {
    matches!(
        option_parts(value).0.to_str(),
        Some(
            "--help"
                | "-h"
                | "--version"
                | "--live"
                | "--json"
                | "--distinct-exit-codes"
                | "--sarif"
                | "--sarif-source"
                | "--explain"
                | "--timeout"
                | "--compose"
                | "--images"
                | "--containers"
                | "--daemon-info"
                | "--baseline"
                | "--docker"
                | "-f"
                | "-p"
                | "--project-name"
                | "--profile"
                | "--env-file"
                | "--project-directory"
        )
    )
}

fn sarif_source_argument(
    attached: Option<&OsStr>,
    arguments: &mut impl Iterator<Item = OsString>,
    source: &mut Option<PathBuf>,
) -> Result<(), String> {
    let path = attached
        .map(OsStr::to_os_string)
        .or_else(|| arguments.next())
        .filter(|path| !path.is_empty() && path != "-" && (attached.is_some() || !is_option(path)))
        .ok_or("--sarif-source requires a real file path.")?;
    let path = PathBuf::from(path)
        .canonicalize()
        .map_err(|_| "Could not resolve the SARIF source file.")?;
    if !path.is_file() {
        return Err("--sarif-source requires a real file path.".into());
    }
    if path.to_str().is_none() {
        return Err("SARIF input file paths must be valid Unicode.".into());
    }
    if source.replace(path).is_some() {
        return Err("--sarif-source can only be supplied once.".into());
    }
    Ok(())
}

fn arguments() -> Result<Option<Args>, String> {
    let mut args = Args::default();
    let mut input = env::args_os().skip(1).peekable();
    if input.peek().is_none() {
        return Ok(None);
    }
    let mut project_name = false;
    let mut project_directory = false;
    while let Some(arg) = input.next() {
        let (option, attached) = option_parts(&arg);
        match option.to_str() {
            Some("--help" | "-h") if attached.is_none() => return Ok(None),
            Some("--version") if attached.is_none() => {
                args.version = true;
                return Ok(Some(args));
            }
            Some("--live") if attached.is_none() => args.live = true,
            Some("--json") if attached.is_none() => args.json = true,
            Some("--distinct-exit-codes") if attached.is_none() => {
                if std::mem::replace(&mut args.distinct_exit_codes, true) {
                    return Err("--distinct-exit-codes can only be supplied once.".into());
                }
            }
            Some("--sarif") if attached.is_none() => args.sarif = true,
            Some("--sarif-source") => {
                sarif_source_argument(attached, &mut input, &mut args.sarif_source)?
            }
            Some("--explain") => {
                let code = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| input.next())
                    .and_then(|code| code.into_string().ok())
                    .filter(|code| !code.is_empty() && !code.starts_with('-'))
                    .ok_or("--explain requires a finding code.")?;
                if args.explain.replace(code).is_some() {
                    return Err("--explain can only be supplied once.".into());
                }
            }
            Some("--timeout") => {
                let seconds = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| input.next())
                    .and_then(|s| s.to_str().and_then(|s| s.parse::<u64>().ok()))
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or("--timeout requires an integer from 1 to 3600 seconds.")?;
                if args.timeout.replace(Duration::from_secs(seconds)).is_some() {
                    return Err("--timeout can only be supplied once.".into());
                }
            }
            Some(
                option @ ("--compose" | "--images" | "--containers" | "--daemon-info"
                | "--baseline" | "--docker" | "-f"),
            ) => {
                let path = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| input.next())
                    .filter(|value| !value.is_empty() && (attached.is_some() || !is_option(value)))
                    .ok_or_else(|| format!("{option} requires a file path."))?;
                match option {
                    "--compose" => {
                        if args.compose.replace(path.into()).is_some() {
                            return Err("--compose can only be supplied once.".into());
                        }
                    }
                    "--images" => {
                        if args.images.replace(path.into()).is_some() {
                            return Err("--images can only be supplied once.".into());
                        }
                    }
                    "--containers" => {
                        if args.containers.replace(path.into()).is_some() {
                            return Err("--containers can only be supplied once.".into());
                        }
                    }
                    "--daemon-info" => {
                        if args.daemon_info.replace(path.into()).is_some() {
                            return Err("--daemon-info can only be supplied once.".into());
                        }
                    }
                    "--baseline" => {
                        if args.baseline.replace(path.into()).is_some() {
                            return Err("--baseline can only be supplied once.".into());
                        }
                    }
                    "--docker" => {
                        if args.docker.replace(path.into()).is_some() {
                            return Err("--docker can only be supplied once.".into());
                        }
                    }
                    _ => {
                        args.files.push(path.clone().into());
                        args.compose_options.extend([option.into(), path]);
                    }
                }
            }
            Some(
                option @ ("-p"
                | "--project-name"
                | "--profile"
                | "--env-file"
                | "--project-directory"),
            ) => {
                let value = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| input.next())
                    .filter(|value| !value.is_empty() && (attached.is_some() || !is_option(value)))
                    .ok_or_else(|| format!("{option} requires a value."))?;
                let seen = match option {
                    "-p" | "--project-name" => Some(&mut project_name),
                    "--project-directory" => Some(&mut project_directory),
                    _ => None,
                };
                if let Some(seen) = seen
                    && std::mem::replace(seen, true)
                {
                    return Err(format!("{option} can only be supplied once."));
                }
                if attached.is_some() {
                    args.compose_options.push(arg.clone());
                } else {
                    args.compose_options.extend([option.into(), value]);
                }
            }
            _ => return Err(format!("Unknown option {option:?}. Use --help for usage.")),
        }
    }
    if args.json && args.sarif {
        return Err("--json and --sarif cannot be combined.".into());
    }
    if args.sarif_source.is_some() && !args.sarif {
        return Err("--sarif-source requires --sarif.".into());
    }
    if args.explain.is_some() {
        if args.live
            || args.json
            || args.sarif
            || args.sarif_source.is_some()
            || args.distinct_exit_codes
            || args.compose.is_some()
            || args.images.is_some()
            || args.containers.is_some()
            || args.daemon_info.is_some()
            || args.baseline.is_some()
            || args.docker.is_some()
            || args.timeout.is_some()
            || !args.compose_options.is_empty()
        {
            return Err("--explain cannot be combined with audit options.".into());
        }
        return Ok(Some(args));
    }
    if args.live {
        if args.compose.is_some()
            || args.images.is_some()
            || args.containers.is_some()
            || args.daemon_info.is_some()
        {
            return Err("Live mode does not accept offline JSON inputs.".into());
        }
    } else if args.compose.is_none()
        || args.images.is_none()
        || !args.compose_options.is_empty()
        || args.docker.is_some()
    {
        return Err(
            "Offline mode requires --compose and --images; Compose options and --docker require --live.".into(),
        );
    }
    Ok(Some(args))
}

fn parse<T: DeserializeOwned>(bytes: &[u8], label: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "Invalid {label} JSON or unsupported shape at line {}, column {}. No input values were printed.",
            e.line(), e.column()
        )
    })
}

fn read<T: DeserializeOwned>(path: &PathBuf, label: &str, timeout: Duration) -> Result<T, String> {
    if path.as_os_str() == "-" {
        if STDIN_READ.swap(true, Ordering::Relaxed) {
            return Err("Standard input can only supply one JSON input per invocation.".into());
        }
        let bytes = stream(std::io::stdin(), label, timeout)?;
        return parse(&bytes, label);
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path can become a FIFO between lookup and open; inspect the opened handle.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| format!("Could not read {label} JSON file."))?;
    let metadata = file
        .metadata()
        .map_err(|_| format!("Could not inspect {label} JSON file."))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_fifo() {
            return parse(
                &stream(
                    PipeReader {
                        file,
                        received_data: false,
                    },
                    label,
                    timeout,
                )?,
                label,
            );
        }
    }
    if !metadata.is_file() {
        return Err(format!(
            "The {label} JSON input must be a readable regular file or pipe."
        ));
    }
    if metadata.len() > input::MAX_BYTES {
        return Err(format!("The {label} JSON file exceeds the 64 MiB limit."));
    }
    let bytes = input::read_limited(file).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            format!("The {label} JSON file exceeds the 64 MiB limit.")
        } else {
            format!("Could not read {label} JSON file.")
        }
    })?;
    parse(&bytes, label)
}

#[cfg(unix)]
struct PipeReader {
    file: File,
    received_data: bool,
}

#[cfg(unix)]
impl io::Read for PipeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if docker::interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match io::Read::read(&mut self.file, buffer) {
                Ok(0) if !self.received_data => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => {
                    self.received_data = true;
                    return result;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn stream(
    reader: impl io::Read + Send + 'static,
    label: &str,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    input::read_timed(reader, timeout).map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => format!("Timed out reading {label} JSON input."),
        io::ErrorKind::Interrupted => format!("Interrupted reading {label} JSON input."),
        io::ErrorKind::InvalidData => format!("The {label} JSON input exceeds the 64 MiB limit."),
        _ => format!("Could not read {label} JSON input."),
    })
}

fn daemon_id(docker: &docker::Docker) -> Result<String, String> {
    let bytes = docker.checked(
        &["info", "--format", "{{.ID}}"].map(str::to_owned),
        "Docker daemon access",
    )?;
    let id = std::str::from_utf8(&bytes)
        .map_err(|_| "Invalid Docker daemon identity output.")?
        .trim();
    if id.is_empty() {
        return Err("Docker daemon access failed: no daemon identity returned; check the Docker context, connection environment and socket access.".to_owned());
    }
    if !volhint::snapshot::valid_daemon_id(id) {
        return Err("Invalid Docker daemon identity output.".to_owned());
    }
    Ok(id.to_owned())
}

fn check_daemon(docker: &docker::Docker, expected: &str) -> Result<(), String> {
    if daemon_id(docker)? != expected {
        return Err(
            "Docker daemon identity changed during collection; evidence was discarded.".to_owned(),
        );
    }
    Ok(())
}

fn live(args: &Args) -> Result<Report, String> {
    let docker = docker::Docker::new(
        args.docker
            .as_deref()
            .unwrap_or(std::path::Path::new("docker")),
        args.timeout.unwrap_or(Duration::from_secs(30)),
    )?;
    let mut compose_args = vec![OsString::from("compose")];
    compose_args.extend(args.compose_options.iter().cloned());
    let mut config_args = compose_args.clone();
    config_args.extend(["config", "--format", "json"].map(OsString::from));
    let (status, bytes) = docker.output(&config_args, "Compose configuration")?;
    if !status.success() {
        if let Some(context) = env::var_os("DOCKER_CONTEXT").filter(|context| !context.is_empty()) {
            docker.checked(
                &[
                    OsStr::new("context"),
                    OsStr::new("inspect"),
                    OsStr::new("--format"),
                    OsStr::new("{{.Name}}"),
                    OsStr::new("--"),
                    context.as_os_str(),
                ],
                "Docker context validation (check DOCKER_CONTEXT and Docker configuration)",
            )?;
        }
        let selection = if args.files.is_empty() {
            "Check file discovery, COMPOSE_FILE and project options.".to_owned()
        } else {
            format!(
                "Could not load Compose files {:?}; check -f paths, syntax and project options.",
                args.files
            )
        };
        return Err(format!(
            "Docker failed during Compose configuration ({status}). {selection} Its stderr was omitted because it may contain expanded configuration values."
        ));
    }
    let mut compose: Compose = parse(&bytes, "Compose")?;
    let daemon_id = daemon_id(&docker)?;
    let mut image_bytes_remaining = input::MAX_BYTES;
    for (name, service) in &mut compose.services {
        if service.image.as_ref().is_none_or(String::is_empty)
            && service.build.as_ref().is_some_and(|build| !build.is_null())
        {
            let mut resolve = compose_args.clone();
            resolve.extend(["config", "--images", "--", name].map(OsString::from));
            let bytes = docker.checked(&resolve, "Compose build image resolution")?;
            image_bytes_remaining = image_bytes_remaining
                .checked_sub(bytes.len() as u64)
                .ok_or("Combined image inspection output exceeds the 64 MiB limit.")?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| "Invalid Compose image reference output.")?;
            let mut references = text.split_whitespace();
            let reference = references
                .next()
                .ok_or("Expected one image reference from Compose.")?;
            if references.next().is_some() {
                return Err("Expected one image reference from Compose.".into());
            }
            service.image = Some(reference.to_owned());
        }
    }
    let references: std::collections::BTreeSet<_> = compose
        .services
        .values()
        .filter_map(|s| s.image.clone())
        .collect();
    let mut images = Vec::new();
    for reference in references {
        let inspect = ["image", "inspect", "--", &reference].map(str::to_owned);
        let (status, bytes) = docker.output(&inspect, "local image inspection")?;
        image_bytes_remaining = image_bytes_remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("Combined image inspection output exceeds the 64 MiB limit.")?;
        if status.success() {
            let mut inspected: Vec<Image> = parse(&bytes, "image inspection")?;
            if inspected.len() != 1 {
                return Err("Expected one image from a successful image inspection.".into());
            }
            images.append(&mut inspected);
        } else if status.code() == Some(1) {
            // Failed inspect stdout may contain partial evidence and is never parsed.
            check_daemon(&docker, &daemon_id)?;
        } else {
            return Err(format!(
                "Docker failed during local image inspection ({status}). Its stderr was omitted because it may contain expanded configuration values."
            ));
        }
    }
    let mut ps = compose_args;
    ps.extend(["ps", "--all", "--quiet"].map(OsString::from));
    let ids = docker.checked(&ps, "Compose container listing")?;
    let ids = std::str::from_utf8(&ids).map_err(|_| "Invalid container listing output.")?;
    let ids: Vec<_> = ids.split_whitespace().collect();
    if ids
        .iter()
        .any(|id| !(12..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("Invalid container IDs returned by Docker.".into());
    }
    let containers: Vec<Container> = if ids.is_empty() {
        Vec::new()
    } else {
        let mut inspect = vec![
            "container".to_owned(),
            "inspect".to_owned(),
            "--".to_owned(),
        ];
        inspect.extend(ids.iter().map(|id| (*id).to_owned()));
        parse(
            &docker.checked(&inspect, "container inspection")?,
            "container inspection",
        )?
    };
    let daemon_info = if containers.iter().any(Container::has_desktop_bind_candidate) {
        Some(parse::<DaemonInfo>(
            &docker.checked(
                &[
                    "info",
                    "--format",
                    r#"{"OperatingSystem":{{json .OperatingSystem}}}"#,
                ]
                .map(str::to_owned),
                "Docker host operating system",
            )?,
            "daemon information",
        )?)
    } else {
        None
    };
    check_daemon(&docker, &daemon_id)?;
    let mut report =
        audit_with_daemon_info(&compose, &images, Some(&containers), daemon_info.as_ref());
    report.daemon_id = Some(daemon_id);
    docker.check("storage analysis")?;
    Ok(report)
}

fn display(report: &Report, baseline: Option<&BaselineSummary>) -> String {
    let mut out = String::from("Volhint storage audit\n");
    if let Some(project) = &report.project_name {
        out.push_str(&format!("Compose project: {}\n", project.escape_debug()));
    }
    for service in &report.services {
        out.push_str(&format!("\n{}\n", service.service.escape_debug()));
        if !service.volumes_from.is_empty() {
            let sources: Vec<_> = service
                .volumes_from
                .iter()
                .map(|source| source.escape_debug().to_string())
                .collect();
            out.push_str(&format!(
                "  configured volumes_from: {}\n",
                sources.join(", ")
            ));
        }
        for mount in &service.configured_mounts {
            out.push_str(&format!("  configured {mount}\n"));
        }
        for entry in &service.copied_files {
            out.push_str(&format!(
                "  {entry} (declaration only; presence, contents and file mode are not checked)\n"
            ));
        }
        if let Some(paths) = &service.image_volumes {
            for path in paths {
                out.push_str(&format!("  image volume: {}\n", path.escape_debug()));
            }
        }
        for container in &service.containers {
            // Show what the findings compare: the container as they name it, a differing
            // image, and each mount's mode and subpath.
            let identity = if container.name.is_empty() {
                &container.id
            } else {
                &container.name
            };
            out.push_str(&format!("  container {}", identity.escape_debug()));
            if let (Some(actual), Some(inspected)) = (&container.image, &service.image_id)
                && actual != inspected
                && !actual.is_empty()
            {
                out.push_str(&format!(
                    " (image {}; inspected target image {})",
                    actual.escape_debug(),
                    inspected.escape_debug()
                ));
            }
            out.push('\n');
            for mount in &container.mounts {
                // Where Compose asks for a subpath, absent evidence is not the same as none.
                let expects_subpath = service.configures_subpath(&mount.target);
                let subpath = match mount.subpath.as_deref() {
                    None if mount.kind == "volume" && expects_subpath => {
                        Some(", subpath unknown".to_owned())
                    }
                    Some(path) if !path.is_empty() => {
                        Some(format!(", subpath {}", path.escape_debug()))
                    }
                    _ => None,
                };
                out.push_str(&format!(
                    "    {}: {} -> {} ({}{}, {})\n",
                    mount.kind.escape_debug(),
                    mount.source.as_deref().unwrap_or("-").escape_debug(),
                    mount.target.escape_debug(),
                    match mount.read_only {
                        Some(true) => "ro",
                        Some(false) => "rw",
                        None => "unknown mode",
                    },
                    subpath.unwrap_or_default(),
                    mount.classification
                ));
            }
        }
        if report.actual_mounts_requested && service.containers.is_empty() {
            out.push_str("  no deployed container matched this service; actual mounts were not compared. For live inspection, check the selected project, profiles and Docker context.\n");
        }
    }
    if report.actual_mounts_requested
        && report
            .services
            .iter()
            .all(|service| service.containers.is_empty())
    {
        out.push_str("\nNo deployed containers were reported. Check the Compose project and profile options; configuration and image checks are shown above.\n");
    }
    for (index, finding) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "\n[{} {}{}] {}{}{}: {}\n",
            finding.level,
            finding.code,
            baseline
                .filter(|_| finding.level == "warning")
                .map_or("", |summary| if summary.is_reviewed(index) {
                    " reviewed"
                } else {
                    " new"
                }),
            finding
                .service
                .as_deref()
                .unwrap_or("project")
                .escape_debug(),
            finding
                .container
                .as_ref()
                .filter(|_| finding.service.is_some())
                .map(|container| format!(" container {}", container.escape_debug()))
                .unwrap_or_default(),
            finding
                .target
                .as_ref()
                .map(|p| format!(" {}", p.escape_debug()))
                .unwrap_or_default(),
            finding.message.escape_debug()
        ));
        if let Some(hint) = guidance::hint(finding) {
            out.push_str(&format!("  Hint: {hint}\n"));
        }
    }
    if report.findings.is_empty() {
        out.push_str("\nNo storage warning observed within this check's scope.\n");
    }
    if !report.complete {
        out.push_str("\nINCOMPLETE: some requested evidence could not be assessed.\n");
    }
    out.push_str("\nScope: image-declared volumes and supplied mount configuration; application writes and backups are not checked.\n");
    out
}

fn write_json(value: &impl Serialize, stdout: &mut impl Write) -> Result<(), String> {
    let mut budget = volhint::limits::ByteBudget::new(volhint::limits::MAX_REPORT_BYTES - 1);
    // Check before emitting anything so a size limit never leaves truncated JSON.
    serde_json::to_writer_pretty(&mut budget, value)
        .map_err(|_| "Report exceeds the 64 MiB output limit.")?;
    let mut buffered = BufWriter::new(stdout);
    serde_json::to_writer_pretty(&mut buffered, value).map_err(|_| "Could not write report.")?;
    buffered
        .write_all(b"\n")
        .and_then(|()| buffered.flush())
        .map_err(|_| "Could not write report.".into())
}

fn write_text(text: &str, stdout: &mut impl Write) -> Result<(), String> {
    if text.len() as u64 > volhint::limits::MAX_REPORT_BYTES {
        return Err("Report exceeds the 64 MiB output limit.".into());
    }
    stdout
        .write_all(text.as_bytes())
        .map_err(|_| "Could not write report.".into())
}

fn display_change_value(area: &str, value: &serde_json::Value) -> String {
    let text = |key: &str| {
        value[key]
            .as_str()
            .unwrap_or("<unknown>")
            .escape_debug()
            .to_string()
    };
    match area {
        "service" => {
            let mut description =
                format!("image {} (inspected {})", text("image"), text("image_id"));
            if let Some(references) = value["volumes_from"]
                .as_array()
                .filter(|values| !values.is_empty())
            {
                description.push_str(&format!(
                    "; volumes from {}",
                    references
                        .iter()
                        .map(|reference| reference
                            .as_str()
                            .unwrap_or("<unknown>")
                            .escape_debug()
                            .to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            description
        }
        "copied_file" => format!(
            "copied {} {} (declaration only)",
            text("kind"),
            text("source")
        ),
        "configured_mount" | "observed_mount" => {
            let mode = match value["read_only"].as_bool() {
                Some(true) => "read-only",
                Some(false) => "read-write",
                None => "unknown mode",
            };
            let kind = text("type");
            let source = value["source"]
                .as_str()
                .map(|s| s.escape_debug().to_string())
                .unwrap_or_else(|| match kind.as_str() {
                    "volume" => "<anonymous>".into(),
                    "tmpfs" => "<memory>".into(),
                    _ => "<unknown>".into(),
                });
            let mut description = format!("{kind} {source} ({mode})");
            if value["resolved_source"].is_string() {
                description.push_str(&format!("; engine source {}", text("resolved_source")));
            }
            if value["classification"].is_string() {
                description.push_str(&format!("; origin {}", text("classification")));
            }
            if value["subpath"].is_string() {
                description.push_str(&format!("; subpath {}", text("subpath")));
            }
            if let Some(kind) = value["declaration"]["kind"].as_str() {
                description.push_str(&format!(
                    "; {} {}",
                    kind.escape_debug(),
                    value["declaration"]["source"]
                        .as_str()
                        .unwrap_or("<unknown>")
                        .escape_debug()
                ));
            }
            description
        }
        _ => value
            .as_str()
            .unwrap_or("<unknown>")
            .escape_debug()
            .to_string(),
    }
}

fn display_comparison(comparison: &Comparison) -> String {
    let mut out = String::from("Storage comparison\n");
    for change in &comparison.changes {
        out.push_str(&format!(
            "\n{} {}: {}{}{}\n",
            change.kind,
            change.area.replace('_', " "),
            change.service.escape_debug(),
            change
                .target
                .as_ref()
                .map(|p| format!(" {}", p.escape_debug()))
                .unwrap_or_default(),
            change
                .container
                .as_ref()
                .map(|p| format!(" ({})", p.escape_debug()))
                .unwrap_or_default()
        ));
        for (label, value) in [("before", &change.before), ("after", &change.after)] {
            out.push_str(&format!(
                "  {label}: {}\n",
                value.as_ref().map_or_else(
                    || "<absent>".into(),
                    |value| display_change_value(change.area, value)
                )
            ));
        }
    }
    if comparison.complete && comparison.changes.is_empty() {
        out.push_str("\nNo storage changes found in the compared evidence.\n");
    }
    for reason in &comparison.uncertainties {
        out.push_str(&format!("\nINCOMPLETE: {}\n", reason.escape_debug()));
    }
    out.push_str("\nChanges are review signals; application data, backups and migration compatibility are not checked.\n");
    out
}

fn version() -> Result<i32, String> {
    io::stdout()
        .write_all(concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())
        .map_err(|_| "Could not write version.")?;
    Ok(0)
}

fn saved_command(command: &str) -> Result<i32, String> {
    let mut paths = Vec::new();
    let mut json = false;
    let mut sarif = false;
    let mut sarif_source = None;
    let mut distinct_exit_codes = false;
    let mut arguments = env::args_os().skip(2);
    while let Some(arg) = arguments.next() {
        let (option, attached) = option_parts(&arg);
        match option.to_str() {
            Some("--help" | "-h") if attached.is_none() => {
                io::stdout()
                    .write_all(HELP.as_bytes())
                    .map_err(|_| "Could not write help.")?;
                return Ok(0);
            }
            Some("--version") if attached.is_none() => return version(),
            Some("--json") if command == "diff" && !json && attached.is_none() => json = true,
            Some("--sarif") if command == "diff" && !sarif && attached.is_none() => sarif = true,
            Some("--sarif-source") if command == "diff" => {
                sarif_source_argument(attached, &mut arguments, &mut sarif_source)?
            }
            Some("--distinct-exit-codes")
                if command == "diff" && !distinct_exit_codes && attached.is_none() =>
            {
                distinct_exit_codes = true;
            }
            _ if arg != "-" && arg.as_encoded_bytes().starts_with(b"-") => {
                return Err(format!(
                    "Unknown option {:?} for saved reports. Use --help for usage.",
                    option_parts(&arg).0
                ));
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    if json && sarif {
        return Err("--json and --sarif cannot be combined.".into());
    }
    if sarif_source.is_some() && !sarif {
        return Err("--sarif-source requires --sarif.".into());
    }
    let expected = if command == "diff" { 2 } else { 1 };
    if paths.len() != expected {
        return Err(if command == "diff" {
            "diff requires a before report and an after report."
        } else {
            "baseline requires one complete audit report."
        }
        .into());
    }
    let report: Report = read(&paths[0], "saved audit report", Duration::from_secs(30))?;
    let mut stdout = io::stdout().lock();
    if command == "baseline" {
        let baseline = Baseline::from_report(&report).map_err(str::to_owned)?;
        write_json(&baseline, &mut stdout)?;
        return Ok(0);
    }
    let after: Report = read(&paths[1], "saved audit report", Duration::from_secs(30))?;
    let comparison = compare(&report, &after)?;
    let exit_code = if distinct_exit_codes && !comparison.complete {
        3
    } else {
        comparison.exit_code()
    };
    if sarif {
        write_json(
            &sarif::Sarif::comparison(&comparison, exit_code, &paths)?
                .with_source(sarif_source.as_deref())?,
            &mut stdout,
        )?;
    } else if json {
        write_json(&comparison, &mut stdout)?;
    } else {
        write_text(&display_comparison(&comparison), &mut stdout)?;
    }
    Ok(exit_code)
}

fn orphans_command() -> Result<i32, String> {
    let mut report_path = None;
    let mut docker_path = None;
    let mut timeout = None;
    let mut json = false;
    let mut sarif = false;
    let mut sarif_source = None;
    let mut arguments = env::args_os().skip(2);
    while let Some(arg) = arguments.next() {
        let (option, attached) = option_parts(&arg);
        match option.to_str() {
            Some("--help" | "-h") if attached.is_none() => {
                io::stdout()
                    .write_all(HELP.as_bytes())
                    .map_err(|_| "Could not write help.")?;
                return Ok(0);
            }
            Some("--version") if attached.is_none() => return version(),
            Some("--json") if attached.is_none() && !json => json = true,
            Some("--sarif") if attached.is_none() && !sarif => sarif = true,
            Some("--sarif-source") => {
                sarif_source_argument(attached, &mut arguments, &mut sarif_source)?
            }
            Some("--timeout") => {
                let seconds = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| arguments.next())
                    .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
                    .filter(|seconds| (1..=3600).contains(seconds))
                    .ok_or("--timeout requires an integer from 1 to 3600 seconds.")?;
                if timeout.replace(Duration::from_secs(seconds)).is_some() {
                    return Err("--timeout can only be supplied once.".to_owned());
                }
            }
            Some("--docker") => {
                let path = attached
                    .map(OsStr::to_os_string)
                    .or_else(|| arguments.next())
                    .filter(|path| !path.is_empty() && (attached.is_some() || !is_option(path)))
                    .ok_or("--docker requires an executable path.")?;
                if docker_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--docker can only be supplied once.".to_owned());
                }
            }
            _ if arg != "-" && arg.as_encoded_bytes().starts_with(b"-") => {
                return Err(format!(
                    "Unknown option {:?} for orphan checks. Use --help for usage.",
                    option
                ));
            }
            _ => {
                if report_path.replace(PathBuf::from(arg)).is_some() {
                    return Err("orphans requires one saved live audit report.".to_owned());
                }
            }
        }
    }
    if json && sarif {
        return Err("--json and --sarif cannot be combined.".into());
    }
    if sarif_source.is_some() && !sarif {
        return Err("--sarif-source requires --sarif.".into());
    }
    let timeout = timeout.unwrap_or(Duration::from_secs(30));
    let report_path = report_path.ok_or("orphans requires one saved live audit report.")?;
    let before: Report = read(&report_path, "saved audit report", timeout)?;
    let docker = docker::Docker::new(
        docker_path
            .as_deref()
            .unwrap_or(std::path::Path::new("docker")),
        timeout,
    )?;
    let report = orphans::collect(&before, &docker)?;
    let mut stdout = io::stdout().lock();
    if sarif {
        write_json(
            &sarif::Sarif::orphans(&report, report.exit_code(), &report_path)?
                .with_source(sarif_source.as_deref())?,
            &mut stdout,
        )?;
    } else if json {
        write_json(&report, &mut stdout)?;
    } else {
        write_text(&report.display(), &mut stdout)?;
    }
    Ok(report.exit_code())
}

#[derive(Serialize)]
struct BaselineAudit<'a> {
    #[serde(flatten)]
    report: &'a Report,
    baseline_summary: &'a BaselineSummary,
}

fn run() -> Result<i32, String> {
    let first = env::args_os().nth(1);
    if first.as_deref() == Some(OsStr::new("orphans")) {
        return orphans_command();
    }
    if let Some(command @ ("diff" | "baseline")) = first.as_deref().and_then(|arg| arg.to_str()) {
        return saved_command(command);
    }
    let Some(args) = arguments()? else {
        io::stdout()
            .write_all(HELP.as_bytes())
            .map_err(|_| "Could not write help.")?;
        return Ok(0);
    };
    if args.version {
        return version();
    }
    if let Some(code) = &args.explain {
        let metadata = volhint::findings::lookup(&code.to_ascii_uppercase())
            .ok_or("Unknown finding code. Use a supported VH finding code from the reference.")?;
        write_text(
            &format!(
                "{} ({}): {}\n\n{}\n",
                metadata.code, metadata.level, metadata.title, metadata.explanation
            ),
            &mut io::stdout().lock(),
        )?;
        return Ok(0);
    }
    let timeout = args.timeout.unwrap_or(Duration::from_secs(30));
    let mut report = if args.live {
        live(&args)?
    } else {
        let compose: Compose = read(
            args.compose.as_ref().expect("validated arguments"),
            "Compose",
            timeout,
        )?;
        let images: Vec<Image> = read(
            args.images.as_ref().expect("validated arguments"),
            "image inspection",
            timeout,
        )?;
        let containers: Option<Vec<Container>> = args
            .containers
            .as_ref()
            .map(|p| read(p, "container inspection", timeout))
            .transpose()?;
        let daemon_info: Option<DaemonInfo> = args
            .daemon_info
            .as_ref()
            .map(|path| read(path, "daemon information", timeout))
            .transpose()?;
        audit_with_daemon_info(
            &compose,
            &images,
            containers.as_deref(),
            daemon_info.as_ref(),
        )
    };
    let assessment = args
        .baseline
        .as_ref()
        .map(|path| {
            let baseline: Baseline = read(path, "reviewed baseline", timeout)?;
            baseline.apply(&report).map_err(str::to_owned)
        })
        .transpose()?;
    if let Some(summary) = &assessment {
        for (index, finding) in report.findings.iter_mut().enumerate() {
            if finding.level == "warning" {
                finding.baseline_status = Some(if summary.is_reviewed(index) {
                    "reviewed"
                } else {
                    "new"
                });
            }
        }
    }
    let exit_code = if args.distinct_exit_codes && !report.complete {
        3
    } else {
        assessment
            .as_ref()
            .map_or_else(|| report.exit_code(), |summary| summary.exit_code(&report))
    };
    let mut stdout = io::stdout().lock();
    if args.sarif {
        let sources = if args.live {
            sarif::compose_sources(&args.files)?
        } else {
            vec![args.compose.as_ref().expect("validated arguments").clone()]
        };
        write_json(
            &sarif::Sarif::new(&report, assessment.as_ref(), exit_code, &sources)?
                .with_source(args.sarif_source.as_deref())?,
            &mut stdout,
        )?;
    } else if args.json {
        if let Some(summary) = &assessment {
            write_json(
                &BaselineAudit {
                    report: &report,
                    baseline_summary: summary,
                },
                &mut stdout,
            )?;
        } else {
            write_json(&report, &mut stdout)?;
        }
    } else {
        let mut text = display(&report, assessment.as_ref());
        if let Some(summary) = &assessment {
            text.push_str(&format!(
                "\nBaseline: {} reviewed warning(s), {} new warning(s), {} stale warning(s).",
                summary.existing_warnings, summary.new_warnings, summary.stale_warnings
            ));
            text.push('\n');
        }
        write_text(&text, &mut stdout)?;
    }
    Ok(exit_code)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            ExitCode::from(if docker::interrupted() { 130 } else { 2 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_sarif_leaves_no_partial_output() {
        let compose: Compose =
            serde_json::from_str(include_str!("../tests/fixtures/shadowed-compose.json")).unwrap();
        let images: Vec<Image> =
            serde_json::from_str(include_str!("../tests/fixtures/images.json")).unwrap();
        let mut report = volhint::audit(&compose, &images, None);
        report.findings[0].message = "x".repeat(volhint::limits::MAX_REPORT_BYTES as usize);
        let mut output = Vec::new();
        assert!(
            write_json(
                &sarif::Sarif::new(
                    &report,
                    None,
                    report.exit_code(),
                    &[PathBuf::from(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/tests/fixtures/shadowed-compose.json"
                    ))]
                )
                .unwrap(),
                &mut output
            )
            .is_err()
        );
        assert!(output.is_empty());
    }

    #[test]
    fn oversized_json_leaves_no_partial_output() {
        let value = "x".repeat(volhint::limits::MAX_REPORT_BYTES as usize);
        let mut output = Vec::new();
        assert!(write_json(&value, &mut output).is_err());
        assert!(output.is_empty());
    }
}
