use crate::orphans::OrphanReport;
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use volhint::baseline::BaselineSummary;
use volhint::compare::{Change, Comparison};
use volhint::findings::{FINDING_CODES, FindingMetadata};
use volhint::{Finding, Report};

#[derive(Serialize)]
pub(crate) struct Sarif<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Run<'a> {
    tool: Tool,
    results: Results<'a>,
    invocations: [Invocation; 1],
    artifacts: Vec<Artifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    automation_details: Option<AutomationDetails>,
    properties: RunProperties<'a>,
}

#[derive(Serialize)]
struct AutomationDetails {
    id: &'static str,
}

#[derive(Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<Rule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: &'static str,
    short_description: Message<'static>,
    full_description: Message<'static>,
    default_configuration: Configuration,
}

#[derive(Serialize)]
struct Configuration {
    level: &'static str,
}

#[derive(Clone, Serialize)]
struct Message<'a> {
    text: Cow<'a, str>,
}

#[derive(Clone, PartialEq, Serialize)]
struct ArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
struct Artifact {
    location: ArtifactLocation,
    roles: [&'static str; 1],
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_location: Option<PhysicalLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logical_locations: Vec<LogicalLocation>,
    message: Message<'static>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LogicalLocation {
    name: String,
    fully_qualified_name: String,
    kind: &'static str,
}

#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: ArtifactLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
    exit_code: i32,
    working_directory: ArtifactLocation,
    tool_execution_notifications: Vec<Notification>,
}

#[derive(Serialize)]
struct Notification {
    level: &'static str,
    message: Message<'static>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum RunProperties<'a> {
    Audit {
        complete: bool,
        actual_mounts_requested: bool,
        project_name: &'a Option<String>,
        daemon_id: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        baseline_summary: Option<&'a BaselineSummary>,
    },
    Comparison {
        complete: bool,
        uncertainties: &'a BTreeSet<String>,
    },
    Orphans {
        complete: bool,
        project_name: &'a str,
        daemon_id: &'a str,
        candidate_count: usize,
        uncertainties: &'a BTreeSet<&'static str>,
    },
}

#[derive(Clone, Copy)]
enum Evidence<'a> {
    Audit(&'a [Finding]),
    Comparison(&'a [Change]),
    Orphans(&'a [String]),
}

struct Results<'a> {
    evidence: Evidence<'a>,
    locations: Vec<Option<Location>>,
    source: Option<Location>,
}

impl Results<'_> {
    fn operand_locations(&self, index: usize) -> (Vec<Location>, Vec<Location>) {
        let input = self.locations[index].as_ref();
        if let Some(source) = &self.source {
            let related = input
                .filter(|input| input.physical_location != source.physical_location)
                .cloned()
                .into_iter()
                .collect();
            (vec![source.clone()], related)
        } else {
            (input.cloned().into_iter().collect(), Vec::new())
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: Message<'a>,
    locations: Vec<Location>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related_locations: Vec<Location>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressions: Option<[Suppression; 1]>,
    properties: ResultProperties<'a>,
}

#[derive(Serialize)]
struct Suppression {
    kind: &'static str,
    status: &'static str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ResultProperties<'a> {
    Audit {
        evidence_level: &'a str,
        service: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        container: &'a Option<String>,
        target: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        baseline_status: Option<&'a str>,
    },
    Comparison {
        change: &'a Change,
    },
    Orphan {
        volume: &'a str,
    },
}

fn level(evidence_level: &str) -> &'static str {
    match evidence_level {
        "info" => "note",
        _ => "warning",
    }
}

impl Serialize for Results<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = match self.evidence {
            Evidence::Audit(findings) => findings.len(),
            Evidence::Comparison(changes) => changes.len(),
            Evidence::Orphans(orphans) => orphans.len(),
        };
        let mut results = serializer.serialize_seq(Some(count))?;
        match self.evidence {
            Evidence::Audit(findings) => {
                let mut seen = BTreeSet::new();
                let sources: Vec<_> = self
                    .locations
                    .iter()
                    .flatten()
                    .filter(|location| {
                        seen.insert(
                            &location
                                .physical_location
                                .as_ref()
                                .unwrap()
                                .artifact_location
                                .uri,
                        )
                    })
                    .cloned()
                    .collect();
                let single_source =
                    sources.len() == 1 && self.locations.iter().all(Option::is_some);
                let source = self
                    .source
                    .as_ref()
                    .or_else(|| single_source.then(|| &sources[0]));
                for finding in findings {
                    let mut location = Location {
                        physical_location: source
                            .and_then(|source| source.physical_location.clone()),
                        logical_locations: finding
                            .service
                            .iter()
                            .map(|service| LogicalLocation {
                                name: service.clone(),
                                fully_qualified_name: format!("services/{service}"),
                                kind: "module",
                            })
                            .collect(),
                        message: Message {
                            text: Cow::Borrowed(
                                "Analysis context; the precise declaration source and line are not known.",
                            ),
                        },
                    };
                    if let Some(source) = source {
                        location.message = source.message.clone();
                    }
                    let locations = if location.physical_location.is_some()
                        || !location.logical_locations.is_empty()
                    {
                        vec![location]
                    } else {
                        Vec::new()
                    };
                    results.serialize_element(&SarifResult {
                        rule_id: &finding.code,
                        level: level(&finding.level),
                        message: Message {
                            text: Cow::Borrowed(&finding.message),
                        },
                        locations,
                        related_locations: sources
                            .iter()
                            .filter(|input| {
                                source.is_none_or(|source| {
                                    input.physical_location != source.physical_location
                                })
                            })
                            .cloned()
                            .collect(),
                        suppressions: (finding.level == "warning"
                            && finding.baseline_status == Some("reviewed"))
                        .then_some([Suppression {
                            kind: "external",
                            status: "accepted",
                        }]),
                        properties: ResultProperties::Audit {
                            evidence_level: &finding.level,
                            service: &finding.service,
                            container: &finding.container,
                            target: &finding.target,
                            baseline_status: finding.baseline_status,
                        },
                    })?;
                }
            }
            Evidence::Comparison(changes) => {
                for change in changes {
                    let index = usize::from(change.kind != "removed");
                    let (mut locations, related_locations) = self.operand_locations(index);
                    // Say where the change is, in the message and as audit results do. The
                    // values are as raw here as in the properties; JSON encoding escapes them.
                    let mut text =
                        format!("Storage inventory changed: {} {}", change.area, change.kind);
                    if !change.service.is_empty() {
                        text.push_str(&format!(" for service {}", change.service));
                        let service = LogicalLocation {
                            name: change.service.clone(),
                            fully_qualified_name: format!("services/{}", change.service),
                            kind: "module",
                        };
                        match locations.first_mut() {
                            Some(location) => location.logical_locations.push(service),
                            None => locations.push(Location {
                                physical_location: None,
                                logical_locations: vec![service],
                                message: Message {
                                    text: Cow::Borrowed(
                                        "Analysis context; the precise declaration source and line are not known.",
                                    ),
                                },
                            }),
                        }
                    }
                    if let Some(container) = &change.container {
                        text.push_str(&format!(", container {container}"));
                    }
                    if let Some(target) = &change.target {
                        text.push_str(&format!(", at {target}"));
                    }
                    text.push('.');
                    results.serialize_element(&SarifResult {
                        rule_id: "volhint/diff",
                        level: "warning",
                        message: Message {
                            text: Cow::Owned(text),
                        },
                        locations,
                        related_locations,
                        suppressions: None,
                        properties: ResultProperties::Comparison { change },
                    })?;
                }
            }
            Evidence::Orphans(orphans) => {
                for volume in orphans {
                    let (locations, related_locations) = self.operand_locations(0);
                    results.serialize_element(&SarifResult {
                        rule_id: "volhint/orphan",
                        level: "warning",
                        message: Message { text: Cow::Owned(format!("Captured anonymous volume is currently unattached: {volume}. Review its data before making changes.")) },
                        locations,
                        related_locations,
                        suppressions: None,
                        properties: ResultProperties::Orphan { volume },
                    })?;
                }
            }
        }
        results.end()
    }
}

fn absolute_uri(path: &str, windows: bool) -> String {
    let path = if windows {
        let path = path
            .strip_prefix(r"\\?\")
            .unwrap_or(path)
            .replace('\\', "/");
        path.strip_prefix("UNC/")
            .map_or_else(|| path.clone(), |rest| format!("//{rest}"))
    } else {
        path.to_owned()
    };
    let mut uri = if path.starts_with("//") {
        "file:".to_owned()
    } else if path.starts_with('/') {
        "file://".to_owned()
    } else {
        "file:///".to_owned()
    };
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}").unwrap();
        }
    }
    uri
}

pub(crate) fn compose_sources(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    #[cfg(not(unix))]
    {
        Ok(paths.to_vec())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::path::Component;
        let current = std::env::current_dir()
            .map_err(|_| "Could not resolve the SARIF working directory.")?;
        let identity = std::fs::metadata(&current)
            .map_err(|_| "Could not resolve the SARIF working directory.")?;
        let cwd = std::env::var_os("PWD")
            .map(PathBuf::from)
            .filter(|path| {
                path.is_absolute()
                    && path.metadata().is_ok_and(|metadata| {
                        metadata.dev() == identity.dev() && metadata.ino() == identity.ino()
                    })
            })
            .unwrap_or(current);
        Ok(paths
            .iter()
            .map(|path| {
                if path.as_os_str() == "-" {
                    return path.clone();
                }
                // Compose cleans paths against Go's validated logical working directory.
                let mut source = PathBuf::new();
                for component in cwd.join(path).components() {
                    if component == Component::ParentDir {
                        source.pop();
                    } else {
                        source.push(component.as_os_str());
                    }
                }
                source
            })
            .collect())
    }
}

fn artifact_location(path: &Path, root: Option<&Path>) -> Result<ArtifactLocation, String> {
    let path = path
        .canonicalize()
        .map_err(|_| "Could not resolve a SARIF input file location.")?;
    let relative = root
        .and_then(|root| path.strip_prefix(root).ok())
        .filter(|path| !path.as_os_str().is_empty());
    let path = relative
        .unwrap_or(&path)
        .to_str()
        .ok_or("SARIF input file paths must be valid Unicode.")?;
    Ok(ArtifactLocation {
        uri: if relative.is_some() {
            // Encoding as a URI path also escapes colons in relative file names.
            absolute_uri(path, cfg!(windows))
                .trim_start_matches("file:///")
                .replace(':', "%3A")
        } else {
            absolute_uri(path, cfg!(windows))
        },
    })
}

impl Sarif<'_> {
    pub(crate) fn with_source(mut self, source: Option<&Path>) -> Result<Self, String> {
        if let Some(source) = source {
            let cwd = std::env::current_dir()
                .and_then(|path| path.canonicalize())
                .map_err(|_| "Could not resolve the SARIF working directory.")?;
            let location = artifact_location(source, Some(&cwd))?;
            let run = &mut self.runs[0];
            if !run
                .artifacts
                .iter()
                .any(|artifact| artifact.location == location)
            {
                run.artifacts.push(Artifact {
                    location: location.clone(),
                    roles: ["analysisTarget"],
                });
            }
            run.results.source = Some(Location {
                physical_location: Some(PhysicalLocation {
                    artifact_location: location,
                }),
                logical_locations: Vec::new(),
                message: Message {
                    text: Cow::Borrowed(
                        "User-associated source artifact; the precise declaration and line are not known.",
                    ),
                },
            });
        }
        Ok(self)
    }

    fn log<'a>(
        evidence: Evidence<'a>,
        properties: RunProperties<'a>,
        rules: Vec<Rule>,
        paths: &[PathBuf],
        complete: bool,
        exit_code: i32,
        category: Option<&'static str>,
    ) -> Result<Sarif<'a>, String> {
        let cwd = std::env::current_dir()
            .and_then(|path| path.canonicalize())
            .map_err(|_| "Could not resolve the SARIF working directory.")?;
        let sources: Vec<_> = paths
            .iter()
            .map(|path| {
                if path.as_os_str() == "-" {
                    Ok(None)
                } else {
                    artifact_location(path, Some(&cwd)).map(Some)
                }
            })
            .collect::<Result<_, _>>()?;
        let mut seen = BTreeSet::new();
        let artifacts = sources
            .iter()
            .flatten()
            .filter(|location| seen.insert(&location.uri))
            .cloned()
            .map(|location| Artifact {
                location,
                roles: ["analysisTarget"],
            })
            .collect();
        let locations = sources.into_iter().map(|source| source.map(|artifact_location| Location {
            physical_location: Some(PhysicalLocation { artifact_location }),
            logical_locations: Vec::new(),
            message: Message { text: Cow::Borrowed("Whole analysis input artifact; the precise declaration source and line are not known.") },
        })).collect();
        let mut working_directory = artifact_location(&cwd, None)?;
        if !working_directory.uri.ends_with('/') {
            working_directory.uri.push('/');
        }
        // Audits explain missing evidence in unknown results; other runs list uncertainties.
        let incomplete = if matches!(evidence, Evidence::Audit(_)) {
            "Analysis is incomplete; some requested evidence could not be assessed. See result properties for details."
        } else {
            "Analysis is incomplete; some requested evidence could not be assessed. See the uncertainties in the run properties."
        };
        Ok(Sarif {
            schema: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            version: "2.1.0",
            runs: [Run {
                tool: Tool {
                    driver: Driver {
                        name: env!("CARGO_PKG_NAME"),
                        version: env!("CARGO_PKG_VERSION"),
                        information_uri: env!("CARGO_PKG_REPOSITORY"),
                        rules,
                    },
                },
                results: Results {
                    evidence,
                    locations,
                    source: None,
                },
                invocations: [Invocation {
                    execution_successful: complete,
                    exit_code,
                    working_directory,
                    tool_execution_notifications: if complete {
                        Vec::new()
                    } else {
                        vec![Notification {
                            level: "warning",
                            message: Message {
                                text: Cow::Borrowed(incomplete),
                            },
                        }]
                    },
                }],
                artifacts,
                automation_details: category.map(|id| AutomationDetails { id }),
                properties,
            }],
        })
    }

    pub(crate) fn new<'a>(
        report: &'a Report,
        summary: Option<&'a BaselineSummary>,
        exit_code: i32,
        paths: &[PathBuf],
    ) -> Result<Sarif<'a>, String> {
        Self::log(
            Evidence::Audit(&report.findings),
            RunProperties::Audit {
                complete: report.complete,
                actual_mounts_requested: report.actual_mounts_requested,
                project_name: &report.project_name,
                daemon_id: &report.daemon_id,
                baseline_summary: summary,
            },
            FINDING_CODES
                .iter()
                .map(|metadata: &FindingMetadata| Rule {
                    id: metadata.code,
                    short_description: Message {
                        text: Cow::Borrowed(metadata.title),
                    },
                    full_description: Message {
                        text: Cow::Borrowed(metadata.explanation),
                    },
                    default_configuration: Configuration {
                        level: level(metadata.level),
                    },
                })
                .collect(),
            paths,
            report.complete,
            exit_code,
            None,
        )
    }

    pub(crate) fn comparison<'a>(
        comparison: &'a Comparison,
        exit_code: i32,
        paths: &[PathBuf],
    ) -> Result<Sarif<'a>, String> {
        Self::log(
            Evidence::Comparison(&comparison.changes),
            RunProperties::Comparison {
                complete: comparison.complete,
                uncertainties: &comparison.uncertainties,
            },
            vec![Rule {
                id: "volhint/diff",
                short_description: Message {
                    text: Cow::Borrowed("Storage inventory changed"),
                },
                full_description: Message {
                    text: Cow::Borrowed(
                        "Saved audit reports contain a storage inventory change. Review the before and after evidence; a change alone does not establish data loss or unsafe storage.",
                    ),
                },
                default_configuration: Configuration { level: "warning" },
            }],
            paths,
            comparison.complete,
            exit_code,
            Some("volhint/diff/"),
        )
    }

    pub(crate) fn orphans<'a>(
        report: &'a OrphanReport,
        exit_code: i32,
        path: &Path,
    ) -> Result<Sarif<'a>, String> {
        Self::log(
            Evidence::Orphans(&report.orphans),
            RunProperties::Orphans {
                complete: report.complete,
                project_name: &report.project_name,
                daemon_id: &report.daemon_id,
                candidate_count: report.candidate_count,
                uncertainties: &report.uncertainties,
            },
            vec![Rule {
                id: "volhint/orphan",
                short_description: Message {
                    text: Cow::Borrowed("Captured anonymous volume is unattached"),
                },
                full_description: Message {
                    text: Cow::Borrowed(
                        "A proven anonymous volume from the saved report exists without a current container attachment. This is a review signal, not permission to remove data.",
                    ),
                },
                default_configuration: Configuration { level: "warning" },
            }],
            &[path.to_owned()],
            report.complete,
            exit_code,
            Some("volhint/orphans/"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_uris_encode_reserved_unicode_and_windows_paths() {
        assert_eq!(
            absolute_uri("/workspace/a b#c%é.json", false),
            "file:///workspace/a%20b%23c%25%C3%A9.json"
        );
        assert_eq!(
            absolute_uri(r"C:\work space\a#b.json", true),
            "file:///C:/work%20space/a%23b.json"
        );
        assert_eq!(
            absolute_uri(r"\\?\C:\work space\a#b.json", true),
            "file:///C:/work%20space/a%23b.json"
        );
        assert_eq!(
            absolute_uri(r"\\?\UNC\server\share\a#b.json", true),
            "file://server/share/a%23b.json"
        );
        assert_eq!(
            absolute_uri(r"/workspace/a\b.json", false),
            "file:///workspace/a%5Cb.json"
        );
    }
}
