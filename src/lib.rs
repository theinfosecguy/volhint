pub mod baseline;
mod inheritance;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub mod compare;
pub mod findings;
pub mod limits;
pub mod snapshot;

#[derive(Deserialize)]
pub struct Compose {
    pub name: Option<String>,
    pub services: BTreeMap<String, Service>,
    #[serde(default)]
    volumes: BTreeMap<String, Volume>,
    #[serde(default)]
    secrets: BTreeMap<String, FileDefinition>,
    #[serde(default)]
    configs: BTreeMap<String, FileDefinition>,
}

#[derive(Deserialize)]
pub struct Service {
    pub image: Option<String>,
    pub build: Option<Value>,
    #[serde(default)]
    volumes: Vec<Mount>,
    #[serde(default)]
    tmpfs: Vec<String>,
    #[serde(default)]
    secrets: Vec<FileReference>,
    #[serde(default)]
    configs: Vec<FileReference>,
    volumes_from: Option<Value>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Mount {
    #[serde(rename = "type")]
    kind: String,
    source: Option<String>,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declaration: Option<FileDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume: Option<ComposeVolumeOptions>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct FileDeclaration {
    kind: String,
    source: String,
}

impl FileDeclaration {
    fn valid(&self) -> bool {
        matches!(self.kind.as_str(), "secret" | "config")
            && !self.source.is_empty()
            && self
                .source
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    }
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedFile {
    declaration: FileDeclaration,
    target: String,
}

impl CopiedFile {
    fn valid(&self) -> bool {
        self.declaration.valid()
            && normalize_path(&self.target).is_ok_and(|target| target == self.target)
    }
}

impl std::fmt::Display for CopiedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "copied {} {} -> {}",
            self.declaration.kind.escape_debug(),
            self.declaration.source.escape_debug(),
            self.target.escape_debug()
        )
    }
}

#[derive(Deserialize)]
struct FileDefinition {
    file: Option<String>,
    #[serde(default)]
    external: bool,
    environment: Option<String>,
    content: Option<String>,
    driver: Option<serde::de::IgnoredAny>,
    template_driver: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum FileReference {
    Short(String),
    Long {
        source: String,
        target: Option<String>,
    },
}

impl std::fmt::Display for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = self.source.as_deref().filter(|source| !source.is_empty());
        let source = source.unwrap_or(match self.kind.as_str() {
            "volume" => "<anonymous>",
            "tmpfs" => "<memory>",
            _ => "<missing>",
        });
        write!(
            f,
            "{}: {} -> {} ({})",
            self.kind.escape_debug(),
            source.escape_debug(),
            self.target.escape_debug(),
            match self.read_only {
                Some(true) => "ro",
                Some(false) => "rw",
                None => "unknown mode",
            }
        )
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct ComposeVolumeOptions {
    subpath: Option<String>,
}

impl Mount {
    fn subpath(&self) -> Option<&str> {
        self.volume.as_ref()?.subpath.as_deref()
    }
}

#[derive(Deserialize)]
struct Volume {
    name: Option<String>,
    #[serde(default)]
    external: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Image {
    pub id: Option<String>,
    repo_tags: Option<Vec<String>>,
    repo_digests: Option<Vec<String>>,
    config: Option<ImageConfig>,
    os: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImageConfig {
    volumes: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DaemonInfo {
    operating_system: String,
}

impl DaemonInfo {
    fn desktop(&self) -> bool {
        self.operating_system == "Docker Desktop"
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Container {
    id: String,
    name: String,
    image: Option<String>,
    config: Option<ContainerConfig>,
    host_config: Option<HostConfig>,
    mounts: Option<Vec<ActualMount>>,
}

impl Container {
    pub fn has_desktop_bind_candidate(&self) -> bool {
        self.mounts.iter().flatten().any(|mount| {
            mount.kind == "bind"
                && mount
                    .source
                    .as_deref()
                    .is_some_and(|source| source == "/host_mnt" || source.starts_with("/host_mnt/"))
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerConfig {
    labels: Option<BTreeMap<String, String>>,
    volumes: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HostConfig {
    mounts: Option<Vec<HostMount>>,
    binds: Option<Vec<String>>,
    tmpfs: Option<BTreeMap<String, String>>,
    volumes_from: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HostMount {
    #[serde(rename = "Type")]
    kind: Option<String>,
    source: Option<String>,
    target: String,
    read_only: Option<bool>,
    volume_options: Option<HostVolumeOptions>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HostVolumeOptions {
    subpath: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ActualMount {
    #[serde(rename = "Type")]
    kind: String,
    name: Option<String>,
    source: Option<String>,
    destination: String,
    #[serde(rename = "RW")]
    rw: Option<bool>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Report {
    schema_version: u8,
    #[serde(default)]
    pub tool_version: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub daemon_id: Option<String>,
    pub complete: bool,
    pub actual_mounts_requested: bool,
    pub services: Vec<ServiceReport>,
    pub findings: Vec<Finding>,
    #[serde(skip)]
    used_bytes: u64,
    #[serde(skip)]
    limited: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ServiceReport {
    pub service: String,
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    pub image_volumes: Option<Vec<String>>,
    pub configured_mounts: Vec<Mount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copied_files: Vec<CopiedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes_from: Vec<String>,
    pub containers: Vec<ContainerReport>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ContainerReport {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub mounts: Vec<ObservedMount>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ObservedMount {
    #[serde(rename = "type", alias = "kind")]
    pub kind: String,
    pub source: Option<String>,
    pub target: String,
    pub classification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Finding {
    #[serde(deserialize_with = "findings::deserialize_code")]
    pub code: String,
    pub level: String,
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub target: Option<String>,
    pub message: String,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub baseline_status: Option<&'static str>,
}

impl Report {
    fn limit(&mut self) {
        if !self.limited {
            self.limited = true;
            self.complete = false;
            self.findings.push(Finding {
                code: "VH006".into(),
                level: "unknown".into(),
                service: None,
                container: None,
                target: None,
                message: "The audit reached its report resource limit; remaining evidence was not assessed.".into(),
                baseline_status: None,
            });
        }
    }

    fn reserve(&mut self, value: &impl Serialize) -> bool {
        if self.limited {
            return false;
        }
        let mut budget = limits::ByteBudget::new(limits::MAX_REPORT_BYTES - self.used_bytes);
        if serde_json::to_writer(&mut budget, value).is_err() {
            self.limit();
            false
        } else {
            self.used_bytes = limits::MAX_REPORT_BYTES - budget.remaining();
            true
        }
    }

    fn finding(
        &mut self,
        code: &'static str,
        service: Option<&str>,
        container: Option<&str>,
        target: Option<&str>,
        message: impl Into<String>,
    ) {
        if self.limited {
            return;
        }
        if self.findings.len() >= limits::MAX_FINDINGS {
            self.limit();
            return;
        }
        // Charge replica identity before copying it into each finding.
        if container.is_some() && !self.reserve(&container) {
            return;
        }
        let level = findings::lookup(code).expect("known finding code").level;
        let finding = Finding {
            code: code.to_owned(),
            level: level.to_owned(),
            service: service.map(str::to_owned),
            container: container.map(str::to_owned),
            target: target.map(str::to_owned),
            message: message.into(),
            baseline_status: None,
        };
        if self.reserve(&finding) {
            self.complete &= level != "unknown";
            self.findings.push(finding);
        }
    }

    pub fn exit_code(&self) -> i32 {
        if !self.complete {
            2
        } else if self.findings.iter().any(|f| f.level == "warning") {
            1
        } else {
            0
        }
    }
}

pub fn normalize_path(path: &str) -> Result<String, &'static str> {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return Err("only absolute Linux paths without NUL or backslash are supported");
    }
    let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| matches!(*p, "." | "..")) {
        return Err("dot and parent path components require manual inspection");
    }
    Ok(format!("/{}", parts.join("/")))
}

pub fn normalize_bind_source(path: &str) -> Result<String, &'static str> {
    let drive = path.as_bytes().get(1) == Some(&b':')
        && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic);
    let unc = path.starts_with(r"\\");
    if !drive && !unc {
        return normalize_path(path);
    }
    let path = path.replace('\\', "/");
    let rest = if drive {
        path.get(2..)
            .filter(|rest| rest.starts_with('/'))
            .ok_or("drive-relative bind sources require manual inspection")?
    } else {
        &path[2..]
    };
    let parts: Vec<_> = rest.split('/').filter(|part| !part.is_empty()).collect();
    if (unc && (parts.len() < 2 || rest.starts_with('/')))
        || parts.iter().any(|part| {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || ["COM", "LPT"].into_iter().any(|prefix| {
                    stem.strip_prefix(prefix).is_some_and(|number| {
                        let mut characters = number.chars();
                        matches!(characters.next(), Some('1'..='9' | '¹' | '²' | '³'))
                            && characters.next().is_none()
                    })
                });
            device
                || part.ends_with(['.', ' '])
                || part.chars().any(|character| {
                    character.is_control()
                        || matches!(character, ':' | '<' | '>' | '"' | '|' | '?' | '*')
                })
        })
    {
        return Err("ambiguous Windows bind source requires manual inspection");
    }
    if drive {
        Ok(format!(
            "{}:/{}",
            path[..1].to_ascii_uppercase(),
            parts.join("/")
        ))
    } else {
        Ok(format!(r"\\{}", parts.join(r"\")))
    }
}

fn normalize_subpath(path: &str) -> Result<String, &'static str> {
    if path.len() > 4096 || path.starts_with('/') || path.contains(['\\', '\0']) {
        return Err("Volume subpath must be a bounded relative Linux path.");
    }
    let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() > 256 || parts.iter().any(|part| matches!(*part, "." | "..")) {
        return Err("Volume subpath has ambiguous or excessive path components.");
    }
    Ok(parts.join("/"))
}

fn actual_subpaths(container: &Container) -> BTreeMap<String, Result<String, &'static str>> {
    let observed: BTreeMap<_, _> = container
        .mounts
        .iter()
        .flatten()
        .filter_map(|mount| {
            normalize_path(&mount.destination)
                .ok()
                .map(|target| (target, mount))
        })
        .collect();
    let mut paths = BTreeMap::new();
    let Some(host) = &container.host_config else {
        return paths;
    };
    let mut seen = BTreeSet::new();
    for mount in host.mounts.iter().flatten() {
        let Ok(target) = normalize_path(&mount.target) else {
            continue;
        };
        if !seen.insert(target.clone()) {
            paths.insert(
                target,
                Err("Duplicate volume subpath evidence in HostConfig."),
            );
            continue;
        }
        // Docker omits the options of a volume mount that selects the volume root.
        if mount.volume_options.is_none() && mount.kind.as_deref() != Some("volume") {
            continue;
        }
        let identity_conflict = observed.get(&target).is_some_and(|actual| {
            actual.kind != "volume"
                || mount.source.as_ref().zip(actual.name.as_ref()).is_some_and(
                    |(configured, observed)| !configured.is_empty() && configured != observed,
                )
        });
        let subpath = if identity_conflict {
            Err("Volume subpath options conflict with the observed volume identity.")
        } else if mount.kind.as_deref() == Some("volume") {
            normalize_subpath(
                mount
                    .volume_options
                    .as_ref()
                    .and_then(|options| options.subpath.as_deref())
                    .unwrap_or(""),
            )
        } else {
            Err("Volume subpath options do not belong to a volume mount.")
        };
        paths.insert(target, subpath);
    }
    // Neither HostConfig.Binds nor a declared anonymous volume can select a subpath, so a
    // volume that one of them accounts for is mounted at its root.
    let mut roots = BTreeMap::new();
    for bind in host.binds.iter().flatten() {
        let (source, target) = bind_parts(bind);
        if let Ok(target) = normalize_path(target) {
            roots
                .entry(target)
                .and_modify(|previous| {
                    if *previous != Some(source) {
                        *previous = None;
                    }
                })
                .or_insert(Some(source));
        }
    }
    if host
        .volumes_from
        .as_ref()
        .is_none_or(|links| links.is_empty())
    {
        let declared = container
            .config
            .as_ref()
            .and_then(|config| config.volumes.as_ref());
        for target in declared.into_iter().flat_map(|volumes| volumes.keys()) {
            if let Ok(target) = normalize_path(target) {
                roots.entry(target).or_insert(Some(None));
            }
        }
    }
    for (target, source) in roots {
        if let Some(source) = source
            && !seen.contains(&target)
            && observed.get(&target).is_some_and(|actual| {
                actual.kind == "volume"
                    && source.is_none_or(|source| actual.name.as_deref() == Some(source))
            })
        {
            paths.insert(target, Ok(String::new()));
        }
    }
    paths
}

fn image_key(reference: &str) -> String {
    let (repository, digest) = reference
        .split_once('@')
        .map_or((reference, None), |(r, d)| (r, Some(d)));
    let mut repository = repository.to_owned();
    if digest.is_some() {
        let last_slash = repository.rfind('/').map_or(0, |i| i + 1);
        if let Some(colon) = repository[last_slash..].find(':') {
            repository.truncate(last_slash + colon);
        }
    } else if !repository.rsplit('/').next().unwrap_or("").contains(':') {
        repository.push_str(":latest");
    }
    for prefix in ["docker.io/", "index.docker.io/", "registry-1.docker.io/"] {
        if let Some(rest) = repository.strip_prefix(prefix) {
            repository = rest.to_owned();
            break;
        }
    }
    if !repository.contains('/') {
        repository = format!("library/{repository}");
    }
    match digest {
        Some(digest) => format!("{repository}@{digest}"),
        None => repository,
    }
}

fn image_id_hex(reference: &str) -> Option<&str> {
    let hex = reference.strip_prefix("sha256:").unwrap_or(reference);
    ((4..=64).contains(&hex.len())
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(hex)
}

fn volume_name(compose: &Compose, source: &str) -> Option<String> {
    let volume = compose.volumes.get(source)?;
    volume.name.clone().or_else(|| {
        if volume.external {
            Some(source.to_owned())
        } else {
            compose.name.as_ref().map(|p| format!("{p}_{source}"))
        }
    })
}

fn bind_parts(bind: &str) -> (Option<&str>, &str) {
    // The last Linux target separator follows any Windows drive colon.
    let (source, target) = bind.rfind(":/").map_or((None, bind), |separator| {
        (Some(&bind[..separator]), &bind[separator + 1..])
    });
    (source, target.split(':').next().unwrap_or(target))
}

fn actual_bind_sources(container: &Container) -> BTreeMap<String, Option<&str>> {
    let mut sources = BTreeMap::new();
    let Some(host) = &container.host_config else {
        return sources;
    };
    let mounts = host
        .mounts
        .iter()
        .flatten()
        .filter(|mount| mount.kind.as_deref() == Some("bind"))
        .map(|mount| (mount.target.as_str(), mount.source.as_deref()));
    let binds = host.binds.iter().flatten().map(|bind| {
        let (source, target) = bind_parts(bind);
        (target, source)
    });
    for (target, source) in mounts.chain(binds) {
        if let Ok(target) = normalize_path(target) {
            sources
                .entry(target)
                .and_modify(|previous| {
                    if *previous != source {
                        *previous = None;
                    }
                })
                .or_insert(source);
        }
    }
    sources
}

fn normalize_actual_bind_source(
    path: &str,
    declared: Option<&str>,
    configured: Option<&str>,
    desktop: bool,
) -> Result<String, &'static str> {
    let observed = normalize_bind_source(path)?;
    let Some(mut declared) = declared.and_then(|source| normalize_bind_source(source).ok()) else {
        return Ok(observed);
    };
    if desktop && declared == observed {
        // Compose may name Docker Desktop's own path; then the engine rewrote nothing.
        if configured
            .and_then(|source| normalize_bind_source(source).ok())
            .is_some_and(|configured| configured == observed)
        {
            return Ok(observed);
        }
        if let Some(host) = declared.strip_prefix("/host_mnt/") {
            declared = format!("/{host}");
        } else if declared == "/host_mnt" {
            declared = "/".to_owned();
        }
    }
    let mac_alias = declared.starts_with('/')
        && observed
            .strip_prefix("/host_mnt")
            .is_some_and(|source| source == declared || source.is_empty() && declared == "/");
    let windows_alias = declared.as_bytes().get(1) == Some(&b':')
        && declared
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && observed
            .strip_prefix("/run/desktop/mnt/host/")
            .is_some_and(|host| {
                host.as_bytes()
                    .first()
                    .is_some_and(|drive| drive.eq_ignore_ascii_case(&declared.as_bytes()[0]))
                    && host.get(1..) == Some(declared[2..].trim_end_matches('/'))
            });
    Ok(if mac_alias || windows_alias {
        declared
    } else {
        observed
    })
}

fn actual_origins(container: &Container) -> BTreeMap<String, &'static str> {
    let mut origins = BTreeMap::new();
    let Some(host) = &container.host_config else {
        return origins;
    };
    for mount in host.mounts.iter().flatten() {
        origins.entry(mount.target.clone()).or_insert_with(|| {
            if mount.source.as_ref().is_none_or(|s| s.is_empty()) {
                "anonymous_volume"
            } else {
                "explicit_or_reused_volume"
            }
        });
    }
    for bind in host.binds.iter().flatten() {
        let (source, target) = bind_parts(bind);
        let origin = if source.is_some() {
            "explicit_or_reused_volume"
        } else {
            "anonymous_volume"
        };
        origins.entry(target.to_owned()).or_insert(origin);
    }
    let mut normalized = BTreeMap::new();
    for (target, origin) in origins {
        let target = normalize_path(&target).unwrap_or(target);
        normalized
            .entry(target)
            .and_modify(|previous| {
                if *previous != origin {
                    *previous = "volume_origin_unknown";
                }
            })
            .or_insert(origin);
    }
    if host.volumes_from.as_ref().is_some_and(|v| !v.is_empty()) {
        return normalized;
    }
    for target in container
        .config
        .as_ref()
        .and_then(|c| c.volumes.as_ref())
        .into_iter()
        .flat_map(|v| v.keys())
    {
        let target = normalize_path(target).unwrap_or_else(|_| target.clone());
        normalized.entry(target).or_insert("anonymous_volume");
    }
    normalized
}

fn tmpfs_read_only(options: &str) -> bool {
    // Docker applies the last ro/rw flag, with read-write as the default.
    options
        .split(',')
        .fold(false, |read_only, option| match option {
            "ro" => true,
            "rw" => false,
            _ => read_only,
        })
}

fn diagnostic_identity(value: &str) -> String {
    let mut characters = value.chars();
    let prefix: String = characters.by_ref().take(256).collect();
    format!(
        "{prefix:?}{}",
        if characters.next().is_some() {
            "..."
        } else {
            ""
        }
    )
}

type ImageIndexes<'a> = (
    BTreeMap<&'a str, usize>,
    BTreeMap<&'a str, usize>,
    BTreeMap<String, usize>,
);

fn image_indexes(images: &[Image]) -> ImageIndexes<'_> {
    let mut image_ids = BTreeMap::new();
    let mut image_hex_ids = BTreeMap::new();
    let mut image_names = BTreeMap::new();
    for (index, image) in images.iter().enumerate() {
        if let Some(id) = image.id.as_deref() {
            if let Some(hex) = image_id_hex(id).filter(|hex| hex.len() == 64) {
                image_hex_ids.entry(hex).or_insert(index);
            } else {
                image_ids.entry(id).or_insert(index);
            }
        }
        for tag in image
            .repo_tags
            .iter()
            .chain(image.repo_digests.iter())
            .flatten()
        {
            image_names.entry(image_key(tag)).or_insert(index);
        }
    }
    (image_ids, image_hex_ids, image_names)
}

fn service_image<'a>(
    service: &Service,
    images: &'a [Image],
    (image_ids, image_hex_ids, image_names): &ImageIndexes<'_>,
) -> Option<&'a Image> {
    service.image.as_deref().and_then(|reference| {
        if let Some(hex) = image_id_hex(reference) {
            let index = if hex.len() == 64 {
                image_hex_ids.get(hex).copied()
            } else if let Some(index) = image_names.get(&image_key(reference)) {
                Some(*index)
            } else {
                let mut matches = image_hex_ids
                    .range(hex..)
                    .take_while(|(id, _)| id.starts_with(hex));
                let (_, index) = matches.next()?;
                matches.next().is_none().then_some(*index)
            };
            return index.map(|index| &images[index]);
        }
        image_ids
            .get(reference)
            .into_iter()
            .chain(image_names.get(&image_key(reference)))
            .min()
            .map(|&index| &images[index])
    })
}

fn associate_containers<'a>(
    compose: &Compose,
    containers: Option<&'a [Container]>,
    report: &Report,
) -> (BTreeMap<&'a str, Vec<&'a Container>>, Vec<&'a Container>) {
    let mut by_service: BTreeMap<&str, Vec<&Container>> = BTreeMap::new();
    let mut unassociated = Vec::new();
    for container in containers.unwrap_or_default() {
        if report.limited {
            break;
        }
        let labels = container.config.as_ref().and_then(|c| c.labels.as_ref());
        let service = labels.and_then(|l| l.get("com.docker.compose.service"));
        let project = labels.and_then(|l| l.get("com.docker.compose.project"));
        if service.is_none_or(|s| !compose.services.contains_key(s))
            || compose
                .name
                .as_ref()
                .filter(|p| !p.is_empty())
                .is_none_or(|p| project != Some(p))
        {
            unassociated.push(container);
        } else if labels
            .and_then(|labels| labels.get("com.docker.compose.oneoff"))
            .is_some_and(|oneoff| oneoff.eq_ignore_ascii_case("true"))
        {
            continue;
        } else if let Some(service) = service {
            by_service.entry(service).or_default().push(container);
        }
    }
    (by_service, unassociated)
}

fn configured_mounts(
    compose: &Compose,
    name: &str,
    service: &Service,
    report: &mut Report,
) -> (
    Vec<Mount>,
    Vec<CopiedFile>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    let mut copied_files = Vec::new();
    let mut copied_targets = BTreeSet::new();
    let mut mounts: Vec<_> = service
        .volumes
        .iter()
        .cloned()
        .map(|mut mount| {
            mount.declaration = None;
            mount
        })
        .collect();
    mounts.extend(service.tmpfs.iter().map(|target| {
        Mount {
            kind: "tmpfs".to_owned(),
            source: None,
            target: target.split(':').next().unwrap_or(target).to_owned(),
            read_only: Some(
                target
                    .split_once(':')
                    .is_some_and(|(_, options)| tmpfs_read_only(options)),
            ),
            volume: None,
            resolved_source: None,
            declaration: None,
        }
    }));
    for (kind, references, definitions, base) in [
        (
            "secret",
            &service.secrets,
            &compose.secrets,
            "/run/secrets/",
        ),
        ("config", &service.configs, &compose.configs, "/"),
    ] {
        // Compose keeps the last secret or config at each raw target.
        for reference in references.iter().rev() {
            let (source, target) = match reference {
                FileReference::Short(source) => (source, None),
                FileReference::Long { source, target } => (source, target.as_deref()),
            };
            let definition = definitions.get(source).filter(|definition| {
                !definition.external
                    && definition.driver.is_none()
                    && definition.template_driver.is_none()
                    && usize::from(definition.file.is_some())
                        + usize::from(definition.environment.is_some())
                        + usize::from(definition.content.is_some())
                        == 1
            });
            if definition.is_some_and(|definition| {
                definition
                    .environment
                    .as_ref()
                    .is_some_and(|name| !name.is_empty())
                    || kind == "config" && definition.content.is_some()
            }) {
                if copied_files.len() >= limits::MAX_FINDINGS {
                    report.limit();
                    break;
                }
                if !report.reserve(&(kind, source, target)) {
                    break;
                }
                let target = target.filter(|target| !target.is_empty()).unwrap_or(source);
                let target = if target.starts_with('/') {
                    target.to_owned()
                } else {
                    format!("{base}{target}")
                };
                let entry = CopiedFile {
                    declaration: FileDeclaration {
                        kind: kind.to_owned(),
                        source: source.clone(),
                    },
                    target: match normalize_path(&target) {
                        Ok(target) => target,
                        Err(reason) => {
                            report.finding("VH007", Some(name), None, Some(&target), reason);
                            continue;
                        }
                    },
                };
                if !entry.valid() || !copied_targets.insert(entry.target.clone()) {
                    report.finding(
                        "VH007",
                        Some(name),
                        None,
                        Some(&entry.target),
                        "Invalid or duplicate copied-file declaration identity or target.",
                    );
                } else if report.reserve(&entry) {
                    copied_files.push(entry);
                }
                continue;
            }
            let file = definition
                .filter(|definition| {
                    definition.environment.is_none() && definition.content.is_none()
                })
                .and_then(|definition| definition.file.as_deref())
                .filter(|file| !file.is_empty());
            let Some(file) = file else {
                report.finding("VH006", Some(name), None, None,
                    "A declared secret or config has an unsupported or ambiguous source; its storage could not be established.");
                continue;
            };
            // Charge shared file paths before copying them into every service's evidence.
            if !report.reserve(&(kind, source, target, file)) {
                break;
            }
            let target = target.filter(|target| !target.is_empty()).unwrap_or(source);
            mounts.push(Mount {
                kind: "bind".to_owned(),
                source: Some(file.to_owned()),
                target: if target.starts_with('/') {
                    target.to_owned()
                } else {
                    format!("{base}{target}")
                },
                read_only: Some(true),
                resolved_source: None,
                declaration: Some(FileDeclaration {
                    kind: kind.to_owned(),
                    source: source.clone(),
                }),
                volume: None,
            });
        }
    }
    let mut seen = BTreeMap::new();
    let mut anonymous_warning_targets = BTreeSet::new();
    mounts.retain_mut(|mount| {
        if report.limited {
            return false;
        }
        // Compose defaults omitted modes; saved reports retain missing evidence.
        mount.read_only = Some(mount.read_only.unwrap_or(false));
        mount.resolved_source = if mount.kind == "volume" {
            mount.source.as_deref().filter(|source| !source.is_empty())
                .and_then(|source| volume_name(compose, source))
        } else {
            None
        };
        if !report.reserve(&mount.resolved_source) {
            return false;
        }
        let target = match normalize_path(&mount.target) {
            Ok(target) => target,
            Err(reason) => {
                report.finding("VH007", Some(name), None, Some(&mount.target), reason);
                return false;
            }
        };
        let raw_target = std::mem::replace(&mut mount.target, target);
        let declared_file = mount.declaration.is_some();
        if mount.declaration.as_ref().is_some_and(|declaration| !declaration.valid()) {
            report.finding("VH007", Some(name), None, Some(&mount.target), "Invalid secret or config declaration identity.");
            mount.declaration = None;
        }
        if let Some(previous) = seen.get(&mount.target) {
            if !declared_file || previous != &raw_target {
                report.finding("VH007", Some(name), None, Some(&mount.target), "Duplicate mount target.");
            }
            return false;
        }
        if !report.reserve(&raw_target) {
            return false;
        }
        seen.insert(mount.target.clone(), raw_target);
        if !matches!(mount.kind.as_str(), "bind" | "volume" | "tmpfs") {
            report.finding("VH007", Some(name), None, Some(&mount.target), "Unsupported mount type; persistence was not assessed.");
        }
        if let Some(path) = mount.subpath() {
            match normalize_subpath(path) {
                Ok(path) if path.is_empty() => mount.volume = None,
                Ok(path) if mount.kind == "volume" && mount.source.as_ref().is_some_and(|source| !source.is_empty()) => {
                    mount.volume = Some(ComposeVolumeOptions { subpath: Some(path) });
                }
                Ok(_) => report.finding("VH007", Some(name), None, Some(&mount.target), "Volume subpaths require a named volume source."),
                Err(reason) => report.finding("VH007", Some(name), None, Some(&mount.target), reason),
            }
        } else {
            mount.volume = None;
        }
        if mount.kind == "bind" {
            match mount.source.as_deref().map(normalize_bind_source) {
                Some(Ok(source)) => mount.source = Some(source),
                _ => report.finding("VH007", Some(name), None, Some(&mount.target), "Bind mount source is missing or is not a supported absolute host path."),
            }
        } else if mount.kind == "volume" && mount.source.as_ref().is_none_or(|s| s.is_empty()) {
            report.finding("VH003", Some(name), None, Some(&mount.target), "Compose explicitly requests an anonymous volume. A later down/up will not automatically reattach it.");
            anonymous_warning_targets.insert(mount.target.clone());
        } else if mount.kind == "tmpfs" {
            report.finding("VH100", Some(name), None, Some(&mount.target), "Explicit tmpfs: this storage is intentionally transient.");
        }
        true
    });
    let direct_targets = seen.into_keys().collect();
    (
        mounts,
        copied_files,
        direct_targets,
        anonymous_warning_targets,
    )
}

fn new_report(project_name: Option<&str>, actual_mounts_requested: bool) -> Report {
    Report {
        schema_version: 5,
        tool_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        project_name: project_name
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        daemon_id: None,
        complete: true,
        actual_mounts_requested,
        services: Vec::new(),
        findings: Vec::new(),
        used_bytes: 0,
        limited: false,
    }
}

pub fn audit(compose: &Compose, images: &[Image], containers: Option<&[Container]>) -> Report {
    audit_with_daemon_info(compose, images, containers, None)
}

pub fn audit_with_daemon_info(
    compose: &Compose,
    images: &[Image],
    containers: Option<&[Container]>,
    daemon_info: Option<&DaemonInfo>,
) -> Report {
    let desktop = daemon_info.is_some_and(DaemonInfo::desktop);
    let mut report = new_report(compose.name.as_deref(), containers.is_some());
    if compose.services.is_empty() {
        report.finding("VH006", None, None, None, "No services to inspect.");
    }
    let indexes = image_indexes(images);
    let service_images: BTreeMap<_, _> = compose
        .services
        .iter()
        .map(|(name, service)| (name.as_str(), service_image(service, images, &indexes)))
        .collect();
    let (by_service, unassociated) = associate_containers(compose, containers, &report);
    let mut inheritance = inheritance::Inheritance::new(
        compose,
        containers.unwrap_or_default(),
        &by_service,
        &service_images,
        desktop,
    );
    for (name, service) in &compose.services {
        if !report.reserve(&(name, &service.image)) {
            break;
        }
        let (mut mounts, copied_files, direct_targets, mut anonymous_warning_targets) =
            configured_mounts(compose, name, service, &mut report);
        let copied_targets: BTreeSet<_> = copied_files
            .iter()
            .map(|entry| entry.target.as_str())
            .collect();
        let mut volumes_from = Vec::new();
        let (expected_links, inherited, inheritance_unknown) = match inheritance
            .references(service.volumes_from.as_ref(), &mut report)
            .and_then(|references| {
                volumes_from = references
                    .iter()
                    .map(inheritance::Reference::canonical)
                    .collect();
                inheritance.desired(&references, &mut report)
            }) {
            Ok(desired) => (desired.links, desired.mounts, false),
            Err(reason) => {
                report.finding("VH007", Some(name), None, None, reason);
                (Vec::new(), BTreeMap::new(), true)
            }
        };
        for (target, inherited) in &inherited {
            if !direct_targets.contains(target) {
                if !report.reserve(&inherited.mount) {
                    break;
                }
                mounts.push(inherited.mount.clone());
                if inherited.origin == "anonymous_volume"
                    && anonymous_warning_targets.insert(target.clone())
                {
                    report.finding("VH003", Some(name), None, Some(target), "A volumes_from source uses an anonymous volume. A later down/up will not automatically reattach its storage.");
                }
            }
        }
        let mounts_by_target: BTreeMap<_, _> = mounts
            .iter()
            .map(|mount| (mount.target.as_str(), mount))
            .collect();
        let image = service_images[name.as_str()];
        let image_volumes = match image {
            Some(image) if image.os.as_deref().is_some_and(|os| os != "linux") => {
                report.finding(
                    "VH007",
                    Some(name),
                    None,
                    None,
                    "Only Linux image paths are supported.",
                );
                None
            }
            Some(Image {
                config: Some(config),
                ..
            }) => {
                let mut paths = Vec::new();
                for path in config.volumes.iter().flat_map(|v| v.keys()) {
                    if report.limited {
                        break;
                    }
                    match normalize_path(path) {
                        Ok(path) => paths.push(path),
                        Err(reason) => {
                            report.finding("VH007", Some(name), None, Some(path), reason)
                        }
                    }
                }
                paths.sort_unstable();
                paths.dedup();
                Some(paths)
            }
            _ => {
                let message = match service.image.as_deref() {
                    Some(reference) => format!("Image metadata for {} is unavailable. Supply a locally available image inspection.", reference.escape_debug()),
                    None => "Image metadata is missing. Supply an explicit image reference and its locally available image inspection.".to_owned(),
                };
                report.finding("VH004", Some(name), None, None, message);
                None
            }
        };
        // Charge shared image declarations before expanding them for every service.
        if !report.reserve(&(
            image.and_then(|image| image.id.as_deref()),
            &image_volumes,
            &mounts,
            &volumes_from,
        )) {
            report.services.push(ServiceReport {
                service: name.clone(),
                image: service.image.clone(),
                image_id: None,
                image_volumes: None,
                configured_mounts: Vec::new(),
                copied_files,
                volumes_from: Vec::new(),
                containers: Vec::new(),
            });
            break;
        }
        let image_volume_targets: BTreeSet<_> =
            image_volumes.iter().flatten().map(String::as_str).collect();
        for path in image_volumes.iter().flatten() {
            if report.limited {
                break;
            }
            if mounts_by_target.contains_key(path.as_str()) {
                continue;
            }
            if inheritance_unknown {
                continue;
            }
            anonymous_warning_targets.insert(path.clone());
            let mut upper = path.as_str();
            let parent = loop {
                let Some((target, mount)) = mounts_by_target.range(..=upper).next_back() else {
                    break None;
                };
                if *target == "/"
                    || path
                        .strip_prefix(*target)
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    break Some(mount);
                }
                // Skip sibling subtrees instead of looking up every path component.
                let common = path
                    .bytes()
                    .zip(target.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                let boundary = path.as_bytes()[..=common]
                    .iter()
                    .rposition(|&b| b == b'/')
                    .unwrap();
                upper = if boundary == 0 {
                    "/"
                } else {
                    &path[..boundary]
                };
            };
            if let Some(parent) = parent {
                report.finding("VH002", Some(name), None, Some(path), format!("The image declares a volume here, inside the {} mount at {}. Docker creates a separate anonymous child volume, hiding this part of the parent mount; writes here do not reach the parent source.", parent.kind, parent.target));
            } else {
                let prefix = format!("{}/", path.trim_end_matches('/'));
                let child = mounts_by_target
                    .range(prefix.as_str()..)
                    .next()
                    .filter(|(target, _)| target.starts_with(&prefix))
                    .map(|(_, mount)| mount);
                let mut message = "The image declares this volume, but Compose supplies no exact mount. Docker creates an anonymous volume; a later down/up will not automatically reattach it.".to_owned();
                if let Some(child) = child {
                    message.push_str(&format!(" The configured {} mount at {} is below this volume and does not cover it.", child.kind, child.target));
                }
                report.finding("VH001", Some(name), None, Some(path), message);
            }
        }
        let mut container_reports = Vec::new();
        for container in by_service.get(name.as_str()).into_iter().flatten() {
            let container_name = if container.name.is_empty() {
                container.id.as_str()
            } else {
                container.name.as_str()
            };
            if !report.reserve(&(&container.id, &container.name, &container.image)) {
                break;
            }
            let mut subpaths = actual_subpaths(container);
            let bind_sources = actual_bind_sources(container);
            let has_inherited = container
                .host_config
                .as_ref()
                .and_then(|host| host.volumes_from.as_ref())
                .is_some_and(|links| !links.is_empty());
            let actual_inherited = if has_inherited {
                match inheritance.resolve(container, &mut report) {
                    Ok(mounts) => Some(mounts),
                    Err(reason) => {
                        report.finding("VH006", Some(name), Some(container_name), None, reason);
                        None
                    }
                }
            } else {
                None
            };
            let bind_source = |target: &str| {
                bind_sources.get(target).copied().unwrap_or_else(|| {
                    actual_inherited
                        .as_ref()
                        .and_then(|mounts| mounts.get(target))
                        .filter(|inherited| inherited.mount.kind == "bind")
                        .and_then(|inherited| inherited.mount.source.as_deref())
                })
            };
            if !inheritance_unknown && (!expected_links.is_empty() || has_inherited) {
                match inheritance.links(container, &mut report) {
                    Ok(actual) if actual != expected_links => report.finding("VH005", Some(name), Some(container_name), None, "Observed volumes_from source containers or access modes differ from Compose."),
                    Err(reason) => report.finding("VH006", Some(name), Some(container_name), None, reason),
                    _ => {}
                }
            }
            if let Some(actual) = &actual_inherited {
                for (target, inherited) in actual.iter() {
                    if let Some(path) = inherited.mount.subpath().or(inherited.root.then_some("")) {
                        subpaths
                            .entry(target.clone())
                            .or_insert_with(|| Ok(path.to_owned()));
                    }
                }
            }
            for (target, subpath) in &subpaths {
                if let Err(reason) = subpath {
                    report.finding(
                        "VH007",
                        Some(name),
                        Some(container_name),
                        Some(target),
                        *reason,
                    );
                }
            }
            match (
                image
                    .and_then(|i| i.id.as_deref())
                    .filter(|id| !id.is_empty()),
                container.image.as_deref().filter(|id| !id.is_empty()),
            ) {
                (Some(expected), Some(actual)) if expected != actual => {
                    report.finding("VH005", Some(name), Some(container_name), None, "A supplied container uses a different image ID from the inspected target image.");
                }
                (None, _) | (_, None) => {
                    report.finding("VH006", Some(name), Some(container_name), None, "The inspected image ID or container Image evidence is missing; the deployed image could not be compared.");
                }
                _ => {}
            }
            let Some(actual) = &container.mounts else {
                report.finding(
                    "VH006",
                    Some(name),
                    Some(container_name),
                    None,
                    "Container Mounts evidence is missing.",
                );
                continue;
            };
            let mut actual = actual.clone();
            let mut tmpfs_modes = BTreeMap::new();
            if let Some(host) = &container.host_config {
                let modes = host
                    .tmpfs
                    .iter()
                    .flat_map(|m| m.iter())
                    .map(|(target, options)| (target, !tmpfs_read_only(options)))
                    .chain(
                        host.mounts
                            .iter()
                            .flatten()
                            .filter(|mount| mount.kind.as_deref() == Some("tmpfs"))
                            .filter_map(|mount| mount.read_only.map(|ro| (&mount.target, !ro))),
                    );
                for (target, rw) in modes {
                    if let Ok(target) = normalize_path(target)
                        && tmpfs_modes
                            .insert(target.clone(), rw)
                            .is_some_and(|previous| previous != rw)
                    {
                        report.finding(
                            "VH007",
                            Some(name),
                            Some(container_name),
                            Some(&target),
                            "Conflicting tmpfs read-only evidence in HostConfig.",
                        );
                    }
                }
            }
            for mount in &mut actual {
                if mount.kind == "tmpfs"
                    && let Ok(target) = normalize_path(&mount.destination)
                    && let Some(&rw) = tmpfs_modes.get(&target)
                {
                    if mount.rw.is_some_and(|actual_rw| actual_rw != rw) {
                        report.finding(
                            "VH007",
                            Some(name),
                            Some(container_name),
                            Some(&target),
                            "Observed tmpfs RW mode conflicts with HostConfig.",
                        );
                    } else {
                        mount.rw = Some(rw);
                    }
                }
            }
            let mut actual_by_target = BTreeMap::new();
            let mut actual_raw_targets = BTreeSet::new();
            let mut actual_targets = Vec::new();
            for (index, mount) in actual.iter().enumerate() {
                let target = normalize_path(&mount.destination);
                if let Ok(target) = &target {
                    actual_by_target.entry(target.clone()).or_insert(index);
                }
                actual_raw_targets.insert(mount.destination.clone());
                actual_targets.push(target);
            }
            for target in container
                .host_config
                .as_ref()
                .and_then(|h| h.tmpfs.as_ref())
                .into_iter()
                .flat_map(|t| t.keys())
            {
                let normalized = normalize_path(target);
                if !actual_raw_targets.contains(target)
                    && !normalized
                        .as_ref()
                        .is_ok_and(|target| actual_by_target.contains_key(target))
                {
                    if let Ok(target) = &normalized {
                        actual_by_target
                            .entry(target.clone())
                            .or_insert(actual.len());
                    }
                    actual_raw_targets.insert(target.clone());
                    let rw = normalized
                        .as_ref()
                        .ok()
                        .and_then(|target| tmpfs_modes.get(target))
                        .copied();
                    actual_targets.push(normalized);
                    actual.push(ActualMount {
                        kind: "tmpfs".to_owned(),
                        name: None,
                        source: None,
                        destination: target.clone(),
                        rw,
                    });
                }
            }
            let mut origins = actual_origins(container);
            if let Some(actual) = &actual_inherited {
                for (target, inherited) in actual.iter() {
                    origins.insert(target.clone(), inherited.origin);
                }
            }
            let mut observed = Vec::new();
            let mut observed_targets = BTreeSet::new();
            for (actual, target) in actual.iter().zip(&actual_targets) {
                if report.limited {
                    break;
                }
                let target = match target {
                    Ok(target) => target.clone(),
                    Err(reason) => {
                        report.finding(
                            "VH007",
                            Some(name),
                            Some(container_name),
                            Some(&actual.destination),
                            *reason,
                        );
                        continue;
                    }
                };
                if !observed_targets.insert(target.clone()) {
                    report.finding(
                        "VH007",
                        Some(name),
                        Some(container_name),
                        Some(&target),
                        "Duplicate observed mount target; supplied evidence is ambiguous.",
                    );
                }
                let configured = mounts_by_target.get(target.as_str()).copied();
                if matches!(actual.kind.as_str(), "bind" | "volume" | "tmpfs")
                    && actual.rw.is_none()
                {
                    report.finding(
                        "VH006",
                        Some(name),
                        Some(container_name),
                        Some(&target),
                        "Observed mount RW mode is missing; the mode could not be compared.",
                    );
                }
                let classification = match actual.kind.as_str() {
                    "bind" => "bind",
                    "tmpfs" => "tmpfs",
                    "volume" if origins.get(&target) == Some(&"volume_origin_unknown") => {
                        "volume_origin_unknown"
                    }
                    "volume"
                        if !direct_targets.contains(&target)
                            && (has_inherited || inherited.contains_key(&target)) =>
                    {
                        actual_inherited
                            .as_ref()
                            .and_then(|mounts| mounts.get(&target))
                            .map_or("volume_origin_unknown", |mount| mount.origin)
                    }
                    "volume"
                        if configured.is_some_and(|m| {
                            m.resolved_source.as_ref().is_some_and(|source| {
                                !source.is_empty() && actual.name.as_ref() == Some(source)
                            })
                        }) =>
                    {
                        "named_volume"
                    }
                    "volume" => origins
                        .get(&target)
                        .copied()
                        .unwrap_or("volume_origin_unknown"),
                    _ => "unsupported",
                };
                if classification == "unsupported" {
                    report.finding(
                        "VH007",
                        Some(name),
                        Some(container_name),
                        Some(&target),
                        "Unsupported observed mount type.",
                    );
                }
                if classification == "volume_origin_unknown" {
                    report.finding("VH006", Some(name), Some(container_name), Some(&target), "The supplied evidence cannot establish this volume's origin; its name alone does not establish whether it is anonymous.");
                }
                if classification == "anonymous_volume"
                    && anonymous_warning_targets.insert(target.clone())
                {
                    report.finding("VH003", Some(name), Some(container_name), Some(&target), "The supplied container uses an anonymous volume. A later down/up will not automatically reattach it.");
                }
                if configured.is_none()
                    && actual.kind == "bind"
                    && copied_targets.contains(target.as_str())
                {
                    report.finding("VH006", Some(name), Some(container_name), Some(&target),
                        "A copied-file declaration does not establish this observed bind mount's source.");
                } else if configured.is_none() && !image_volume_targets.contains(target.as_str()) {
                    report.finding("VH006", Some(name), Some(container_name), Some(&target), "Observed mount is absent from configured mounts and image volume declarations. It may come from an unsupported config, secret, or external setup; this check does not assess it.");
                }
                observed.push(ObservedMount {
                    kind: actual.kind.clone(),
                    source: if actual.kind == "volume" {
                        actual.name.clone()
                    } else if actual.kind == "bind" {
                        let configured_source = configured
                            .filter(|mount| mount.kind == "bind")
                            .and_then(|mount| mount.source.as_deref());
                        match actual.source.as_deref().map(|source| normalize_actual_bind_source(source, bind_source(&target), configured_source, desktop)) {
                            Some(Ok(source)) => Some(source),
                            _ => {
                                report.finding("VH007", Some(name), Some(container_name), Some(&actual.destination),
                                    "Observed bind source is missing or is not a supported absolute host path.");
                                actual.source.clone()
                            }
                        }
                    } else {
                        actual.source.clone()
                    },
                    subpath: (actual.kind == "volume")
                        .then(|| {
                            subpaths
                                .get(&target)
                                .and_then(|path| path.as_ref().ok())
                                .cloned()
                        })
                        .flatten(),
                    target,
                    classification: classification.to_owned(),
                    read_only: actual.rw.map(|rw| !rw),
                });
            }
            for configured in &mounts {
                if report.limited {
                    break;
                }
                let actual = actual_by_target
                    .get(&configured.target)
                    .map(|&index| &actual[index]);
                let Some(actual) = actual else {
                    report.finding(
                        "VH005",
                        Some(name),
                        Some(container_name),
                        Some(&configured.target),
                        "Configured mount is absent from the supplied container.",
                    );
                    continue;
                };
                let mut mismatch = actual.kind != configured.kind;
                if configured.kind == "bind" {
                    mismatch |= actual.source.as_deref().and_then(|p| {
                        normalize_actual_bind_source(
                            p,
                            bind_source(&configured.target),
                            configured.source.as_deref(),
                            desktop,
                        )
                        .ok()
                    }) != configured.source;
                } else if configured.kind == "volume"
                    && actual.kind == "volume"
                    && configured.source.as_ref().is_some_and(|s| !s.is_empty())
                {
                    if let Some(expected) = configured.resolved_source.as_ref() {
                        if let Some(actual) = actual.name.as_ref().filter(|name| !name.is_empty()) {
                            mismatch |= actual != expected;
                        } else {
                            report.finding("VH006", Some(name), Some(container_name), Some(&configured.target), "Observed volume engine name is missing; the source could not be compared.");
                        }
                    } else {
                        report.finding("VH006", Some(name), Some(container_name), Some(&configured.target), "Named volume's engine name could not be resolved from the Compose volume declarations and project name.");
                    }
                }
                if configured.kind == "volume"
                    && actual.kind == "volume"
                    && configured.subpath().is_none_or(|path| {
                        normalize_subpath(path).is_ok()
                            && configured
                                .source
                                .as_ref()
                                .is_some_and(|source| !source.is_empty())
                    })
                {
                    match subpaths.get(&configured.target) {
                        Some(Ok(path)) => mismatch |= path != configured.subpath().unwrap_or(""),
                        None if configured.subpath().is_some() => report.finding("VH006", Some(name), Some(container_name), Some(&configured.target), "Observed volume subpath options are missing; the selected content could not be compared."),
                        _ => {}
                    }
                }
                mismatch |= actual.rw.is_some_and(|rw| Some(rw) == configured.read_only);
                if mismatch {
                    report.finding("VH005", Some(name), Some(container_name), Some(&configured.target), "Observed mount type, source, subpath, or read-only mode differs from Compose. Equivalent symlink or daemon paths require manual verification.");
                }
            }
            if !report.reserve(&observed) {
                break;
            }
            let container_report = ContainerReport {
                id: container.id.clone(),
                name: container.name.clone(),
                image: container.image.clone(),
                mounts: observed,
            };
            container_reports.push(container_report);
        }
        report.services.push(ServiceReport {
            service: name.clone(),
            image: service.image.clone(),
            image_id: image
                .and_then(|image| image.id.clone())
                .filter(|id| !id.is_empty()),
            image_volumes,
            configured_mounts: mounts,
            copied_files,
            volumes_from,
            containers: container_reports,
        });
    }
    for container in unassociated {
        if !inheritance.used.contains(&inheritance::key(container)) {
            report.finding("VH006", None, Some(if container.name.is_empty() { &container.id } else { &container.name }), None, format!("Supplied container {} (ID {}) could not be associated with this Compose project; its mounts were not audited.", diagnostic_identity(&container.name), diagnostic_identity(&container.id)));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_use_components_and_reject_dot_navigation() {
        assert_eq!(normalize_path("//data///db/"), Ok("/data/db".into()));
        for path in ["/data/../db", "/data/./db", "data", "C:\\data", "/data\0db"] {
            assert!(normalize_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn docker_hub_aliases_and_digest_tags_match() {
        assert_eq!(
            image_key("redis"),
            image_key("docker.io/library/redis:latest")
        );
        assert_eq!(image_key("index.docker.io/redis:7"), image_key("redis:7"));
        assert_eq!(
            image_key("redis:7@sha256:abc"),
            image_key("redis@sha256:abc")
        );
        assert_ne!(image_key("registry.test/redis"), image_key("redis"));
        assert_eq!(image_key("localhost:5000/a"), "localhost:5000/a:latest");
    }
}
