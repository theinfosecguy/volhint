use crate::{
    Compose, Container, Mount, Report, actual_bind_sources, actual_origins, actual_subpaths,
    limits, normalize_actual_bind_source, normalize_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

#[derive(Clone)]
pub(super) struct InheritedMount {
    pub mount: Mount,
    pub origin: &'static str,
}

pub(super) struct Reference<'a> {
    source: &'a str,
    external: bool,
    read_only: bool,
}

impl<'a> Reference<'a> {
    pub fn parse(value: &'a str, compose: bool) -> Result<Self, &'static str> {
        let (external, value) = if compose {
            value
                .strip_prefix("container:")
                .map_or((false, value), |source| (true, source))
        } else {
            (true, value)
        };
        let (source, read_only) = match value.split_once(':') {
            Some((source, "ro")) => (source, true),
            Some((source, "rw")) => (source, false),
            Some(_) => return Err("Unsupported volumes_from access mode or reference."),
            None => (value, false),
        };
        let source = if external {
            source.strip_prefix('/').unwrap_or(source)
        } else {
            source
        };
        if source.is_empty()
            || source.len() > 256
            || !source
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        {
            return Err("Invalid volumes_from source identity.");
        }
        Ok(Self {
            source,
            external,
            read_only,
        })
    }

    pub fn canonical(&self) -> String {
        format!(
            "{}{}:{}",
            if self.external { "container:" } else { "" },
            self.source,
            if self.read_only { "ro" } else { "rw" }
        )
    }
}

type Mounts = BTreeMap<String, InheritedMount>;
type Resolution = Result<Rc<Mounts>, &'static str>;
type Links = Vec<(usize, bool)>;

#[derive(Default)]
pub(super) struct Desired {
    pub links: Links,
    pub mounts: Mounts,
}

pub(super) struct Inheritance<'a> {
    compose: &'a Compose,
    service_images: &'a BTreeMap<&'a str, Option<&'a crate::Image>>,
    configured_only: bool,
    configured_cache: BTreeMap<&'a str, Resolution>,
    configured_visiting: BTreeSet<&'a str>,
    desktop: bool,
    by_service: &'a BTreeMap<&'a str, Vec<&'a Container>>,
    service_by_container: BTreeMap<usize, (&'a str, &'a crate::Service)>,
    identities: BTreeMap<&'a str, Option<&'a Container>>,
    cache: BTreeMap<usize, Resolution>,
    visiting: BTreeSet<usize>,
    pub used: BTreeSet<usize>,
    remaining: usize,
}

pub(super) fn key(container: &Container) -> usize {
    container as *const Container as usize
}

impl<'a> Inheritance<'a> {
    pub fn new(
        compose: &'a Compose,
        containers: &'a [Container],
        by_service: &'a BTreeMap<&'a str, Vec<&'a Container>>,
        service_images: &'a BTreeMap<&'a str, Option<&'a crate::Image>>,
        desktop: bool,
    ) -> Self {
        let mut identities: BTreeMap<&str, Option<&Container>> = BTreeMap::new();
        for container in containers {
            for identity in [
                container.id.as_str(),
                container.name.strip_prefix('/').unwrap_or(&container.name),
            ] {
                if identity.is_empty() {
                    continue;
                }
                identities
                    .entry(identity)
                    .and_modify(|existing| {
                        if existing.is_some_and(|previous| !std::ptr::eq(previous, container)) {
                            *existing = None;
                        }
                    })
                    .or_insert(Some(container));
            }
        }
        let service_by_container = by_service
            .iter()
            .flat_map(|(name, containers)| {
                containers
                    .iter()
                    .map(|container| (key(container), (*name, &compose.services[*name])))
            })
            .collect();
        Self {
            compose,
            service_images,
            configured_only: containers.is_empty(),
            configured_cache: BTreeMap::new(),
            configured_visiting: BTreeSet::new(),
            desktop,
            by_service,
            service_by_container,
            identities,
            cache: BTreeMap::new(),
            visiting: BTreeSet::new(),
            used: BTreeSet::new(),
            remaining: limits::MAX_FINDINGS,
        }
    }

    fn step(&mut self, report: &mut Report) -> Result<(), &'static str> {
        if report.limited || self.remaining == 0 {
            report.limit();
            return Err("Inheritance analysis resource limit reached.");
        }
        self.remaining -= 1;
        Ok(())
    }

    fn source(&self, reference: &Reference<'_>) -> Result<&'a Container, &'static str> {
        if reference.external {
            self.identities.get(reference.source).copied().flatten().ok_or("A volumes_from container source is missing or ambiguous in supplied inspections.")
        } else {
            match self.by_service.get(reference.source).map(Vec::as_slice) {
                Some([container]) => Ok(*container),
                _ => Err("A volumes_from service source is missing or has ambiguous replicas."),
            }
        }
    }

    pub fn references<'b>(
        &mut self,
        value: Option<&'b serde_json::Value>,
        report: &mut Report,
    ) -> Result<Vec<Reference<'b>>, &'static str> {
        let values = match value {
            None | Some(serde_json::Value::Null) => return Ok(Vec::new()),
            Some(serde_json::Value::Array(values)) => values,
            _ => return Err("volumes_from must be a list of source references."),
        };
        let mut references = Vec::new();
        for value in values {
            self.step(report)?;
            let reference = Reference::parse(
                value
                    .as_str()
                    .ok_or("volumes_from contains a non-string reference.")?,
                true,
            )?;
            if !report.reserve(&reference.canonical()) {
                return Err("Inheritance evidence resource limit reached.");
            }
            references.push(reference);
        }
        Ok(references)
    }

    pub fn desired(
        &mut self,
        references: &[Reference<'_>],
        report: &mut Report,
    ) -> Result<Desired, &'static str> {
        let mut desired = Desired::default();
        for reference in references {
            let resolved = if self.configured_only && !reference.external {
                self.resolve_configured(reference.source, report)?
            } else {
                let source = self.source(reference)?;
                desired.links.push((key(source), reference.read_only));
                self.resolve(source, report)?
            };
            self.extend(&mut desired.mounts, &resolved, reference.read_only, report)?;
        }
        Ok(desired)
    }

    fn resolve_configured(&mut self, name: &str, report: &mut Report) -> Resolution {
        self.step(report)?;
        let (name, service) = self
            .compose
            .services
            .get_key_value(name)
            .ok_or("A volumes_from service source is absent from Compose.")?;
        if let Some(cached) = self.configured_cache.get(name.as_str()) {
            return cached.clone();
        }
        if self.configured_visiting.len() >= 128 || !self.configured_visiting.insert(name.as_str())
        {
            return Err("Cyclic or excessively deep volumes_from inheritance.");
        }
        let resolved = self
            .resolve_configured_inner(name, service, report)
            .map(Rc::new);
        self.configured_visiting.remove(name.as_str());
        self.configured_cache
            .insert(name.as_str(), resolved.clone());
        resolved
    }

    fn resolve_configured_inner(
        &mut self,
        name: &str,
        service: &crate::Service,
        report: &mut Report,
    ) -> Result<Mounts, &'static str> {
        let references = self.references(service.volumes_from.as_ref(), report)?;
        let mut mounts = self.desired(&references, report)?.mounts;
        let mut proof = crate::new_report(None, false);
        let (direct, _, direct_targets, _) =
            crate::configured_mounts(self.compose, name, service, &mut proof);
        if !proof.complete {
            return Err("A volumes_from source has unsupported configured mount evidence.");
        }
        for mut mount in direct {
            self.step(report)?;
            if mount.kind == "tmpfs" {
                mounts.remove(&mount.target);
                continue;
            }
            let origin = if mount.kind == "bind" {
                "bind"
            } else if mount.source.as_ref().is_none_or(|source| source.is_empty()) {
                "anonymous_volume"
            } else {
                mount.source =
                    Some(mount.resolved_source.clone().ok_or(
                        "A volumes_from source volume engine name could not be resolved.",
                    )?);
                "named_volume"
            };
            mount.declaration = None;
            if !report.reserve(&mount) {
                return Err("Inheritance evidence resource limit reached.");
            }
            mounts.insert(mount.target.clone(), InheritedMount { mount, origin });
        }
        let image = self
            .service_images
            .get(name)
            .copied()
            .flatten()
            .filter(|image| image.os.as_deref().is_none_or(|os| os == "linux"))
            .and_then(|image| image.config.as_ref())
            .ok_or("A volumes_from source is missing supported image volume declarations.")?;
        for target in image.volumes.iter().flat_map(|volumes| volumes.keys()) {
            self.step(report)?;
            let target = normalize_path(target)?;
            if mounts.contains_key(&target) || direct_targets.contains(&target) {
                continue;
            }
            let mount = Mount {
                kind: "volume".to_owned(),
                source: None,
                target: target.clone(),
                read_only: Some(false),
                resolved_source: None,
                declaration: None,
                volume: None,
            };
            if !report.reserve(&mount) {
                return Err("Inheritance evidence resource limit reached.");
            }
            mounts.insert(
                target,
                InheritedMount {
                    mount,
                    origin: "anonymous_volume",
                },
            );
        }
        Ok(mounts)
    }

    pub fn links(
        &mut self,
        container: &Container,
        report: &mut Report,
    ) -> Result<Vec<(usize, bool)>, &'static str> {
        container
            .host_config
            .as_ref()
            .and_then(|host| host.volumes_from.as_ref())
            .ok_or("HostConfig.VolumesFrom evidence is missing.")?
            .iter()
            .map(|value| {
                self.step(report)?;
                let reference = Reference::parse(value, false)?;
                Ok((key(self.source(&reference)?), reference.read_only))
            })
            .collect()
    }

    /// Names a container's observed sources as Compose references, which survive recreation.
    pub fn observed_references(&self, container: &Container) -> Option<Vec<String>> {
        let links = container.host_config.as_ref()?.volumes_from.as_ref()?;
        links
            .iter()
            .map(|value| {
                let link = Reference::parse(value, false).ok()?;
                let source = self.source(&link).ok()?;
                let mode = if link.read_only { "ro" } else { "rw" };
                let service = self
                    .service_by_container
                    .get(&key(source))
                    .map(|(service, _)| *service)
                    // Only a sole replica is identified by its service alone.
                    .filter(|service| self.by_service.get(service).is_some_and(|c| c.len() == 1));
                let name = match service {
                    Some(service) => format!("{service}:{mode}"),
                    None => {
                        let name = source.name.trim_start_matches('/');
                        let name = if name.is_empty() { &source.id } else { name };
                        format!("container:{name}:{mode}")
                    }
                };
                // A name that cannot be read back as a reference is left unrecorded.
                Reference::parse(&name, true)
                    .is_ok_and(|parsed| parsed.canonical() == name)
                    .then_some(name)
            })
            .collect()
    }

    fn extend(
        &mut self,
        mounts: &mut Mounts,
        source: &Mounts,
        read_only: bool,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        for (target, inherited) in source {
            self.step(report)?;
            if !report.reserve(&(target, &inherited.mount, inherited.origin)) {
                return Err("Inheritance evidence resource limit reached.");
            }
            let mut inherited = inherited.clone();
            // Engine inheritance can restrict a source mount, but cannot make it writable.
            inherited.mount.read_only = inherited.mount.read_only.map(|source| source || read_only);
            mounts.insert(target.clone(), inherited);
        }
        Ok(())
    }

    pub fn resolve(&mut self, container: &'a Container, report: &mut Report) -> Resolution {
        self.used.insert(key(container));
        if let Some(cached) = self.cache.get(&key(container)) {
            return cached.clone();
        }
        if self.visiting.len() >= 128 || !self.visiting.insert(key(container)) {
            return Err("Cyclic or excessively deep volumes_from inheritance.");
        }
        let resolved = self.resolve_inner(container, report).map(Rc::new);
        self.visiting.remove(&key(container));
        self.cache.insert(key(container), resolved.clone());
        resolved
    }

    fn resolve_inner(
        &mut self,
        container: &'a Container,
        report: &mut Report,
    ) -> Result<Mounts, &'static str> {
        self.step(report)?;
        let mut inherited = BTreeMap::new();
        for value in container
            .host_config
            .as_ref()
            .and_then(|host| host.volumes_from.as_ref())
            .into_iter()
            .flatten()
        {
            self.step(report)?;
            let reference = Reference::parse(value, false)?;
            let source = self.source(&reference)?;
            let source_mounts = self.resolve(source, report)?;
            self.extend(&mut inherited, &source_mounts, reference.read_only, report)?;
        }
        let mut direct = BTreeMap::new();
        for (target, origin) in actual_origins(container) {
            let target = normalize_path(&target)?;
            if origin == "volume_origin_unknown" {
                return Err("An inherited source has conflicting direct mount origin evidence.");
            }
            direct.insert(target, origin);
        }
        let subpaths = actual_subpaths(container);
        let bind_sources = actual_bind_sources(container);
        let mut named_sources = BTreeMap::new();
        let mut configured_binds = BTreeMap::new();
        if let Some((name, service)) = self.service_by_container.get(&key(container)).copied() {
            // Charge declarations before expanding shared file definitions for each container.
            for count in [
                service.volumes.len(),
                service.tmpfs.len(),
                service.secrets.len(),
                service.configs.len(),
            ] {
                for _ in 0..count {
                    self.step(report)?;
                }
            }
            if !report.reserve(&(
                &service.volumes,
                &service.tmpfs,
                &service.secrets,
                &service.configs,
            )) {
                return Err("Inheritance evidence resource limit reached.");
            }
            let mut proof = crate::new_report(None, false);
            // Discarded duplicate declarations still consume the cumulative expansion budget.
            proof.used_bytes = report.used_bytes;
            let (configured, _, _, _) =
                crate::configured_mounts(self.compose, name, service, &mut proof);
            report.used_bytes = proof.used_bytes;
            if proof.limited || !report.reserve(&configured) {
                report.limit();
                return Err("Inheritance evidence resource limit reached.");
            }
            for mount in configured {
                if mount.kind == "bind"
                    && let Some(source) = mount.source
                {
                    configured_binds.insert(mount.target, source);
                } else if mount.kind == "volume"
                    && let Some(source) = mount.resolved_source
                {
                    named_sources.insert(mount.target, source);
                }
            }
        }
        let anonymous_targets: BTreeSet<_> = container
            .config
            .as_ref()
            .and_then(|config| config.volumes.as_ref())
            .into_iter()
            .flat_map(|volumes| volumes.keys())
            .filter_map(|target| normalize_path(target).ok())
            .collect();
        let mut mounts = BTreeMap::new();
        let actual = container
            .mounts
            .as_ref()
            .ok_or("A volumes_from source is missing its Mounts evidence.")?;
        for actual in actual {
            self.step(report)?;
            let target = normalize_path(&actual.destination)?;
            let parent = inherited
                .get(&target)
                .filter(|_| !direct.contains_key(&target));
            let source = match actual.kind.as_str() {
                "bind" => Some(normalize_actual_bind_source(
                    actual
                        .source
                        .as_deref()
                        .ok_or("An inherited bind source is missing.")?,
                    bind_sources.get(&target).copied().unwrap_or_else(|| {
                        parent.and_then(|parent| parent.mount.source.as_deref())
                    }),
                    configured_binds
                        .get(&target)
                        .map(String::as_str)
                        .or_else(|| parent.and_then(|parent| parent.mount.source.as_deref())),
                    self.desktop,
                )?),
                "volume" => Some(
                    actual
                        .name
                        .clone()
                        .filter(|name| !name.is_empty())
                        .ok_or("An inherited volume engine name is missing.")?,
                ),
                _ => return Err("A volumes_from source contains an unsupported mount type."),
            };
            let read_only = !actual
                .rw
                .ok_or("An inherited mount access mode is missing.")?;
            let subpath = match subpaths.get(&target) {
                Some(Ok(path)) => (!path.is_empty()).then(|| path.clone()),
                Some(Err(reason)) => return Err(reason),
                None => parent.and_then(|inherited| inherited.mount.subpath().map(str::to_owned)),
            };
            if let Some(parent) = parent
                && (parent.mount.kind != actual.kind
                    || parent.mount.source != source
                    || parent.mount.read_only != Some(read_only)
                    || parent.mount.subpath() != subpath.as_deref())
            {
                return Err(
                    "An inherited source mount conflicts with its source container evidence.",
                );
            }
            let named = named_sources.get(&target) == source.as_ref();
            let origin = if actual.kind == "bind" {
                "bind"
            } else if let Some(parent) = parent {
                parent.origin
            } else if named {
                "named_volume"
            } else {
                direct
                    .get(&target)
                    .copied()
                    .or_else(|| {
                        (container.host_config.is_some() && anonymous_targets.contains(&target))
                            .then_some("anonymous_volume")
                    })
                    .unwrap_or("volume_origin_unknown")
            };
            let mount = Mount {
                kind: actual.kind.clone(),
                resolved_source: if actual.kind == "volume" {
                    source.clone()
                } else {
                    None
                },
                source,
                target: target.clone(),
                read_only: Some(read_only),
                volume: subpath.map(|subpath| crate::ComposeVolumeOptions {
                    subpath: Some(subpath),
                }),
                declaration: None,
            };
            if !report.reserve(&mount) {
                return Err("Inheritance evidence resource limit reached.");
            }
            if mounts
                .insert(target, InheritedMount { mount, origin })
                .is_some()
            {
                return Err("A volumes_from source has duplicate mount targets.");
            }
        }
        Ok(mounts)
    }
}
