use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use volhint::baseline::BaselineSummary;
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
struct Run<'a> {
    tool: Tool,
    results: Results<'a>,
    invocations: [Invocation; 1],
    properties: RunProperties<'a>,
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

#[derive(Serialize)]
struct Message<'a> {
    text: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
    exit_code: i32,
    tool_execution_notifications: Vec<Notification>,
}

#[derive(Serialize)]
struct Notification {
    level: &'static str,
    message: Message<'static>,
}

#[derive(Serialize)]
struct RunProperties<'a> {
    complete: bool,
    actual_mounts_requested: bool,
    project_name: &'a Option<String>,
    daemon_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_summary: Option<&'a BaselineSummary>,
}

struct Results<'a>(&'a [Finding]);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: Message<'a>,
    properties: ResultProperties<'a>,
}

#[derive(Serialize)]
struct ResultProperties<'a> {
    evidence_level: &'a str,
    service: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container: &'a Option<String>,
    target: &'a Option<String>,
}

fn level(evidence_level: &str) -> &'static str {
    match evidence_level {
        "info" => "note",
        _ => "warning",
    }
}

impl Serialize for Results<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut results = serializer.serialize_seq(Some(self.0.len()))?;
        for finding in self.0 {
            results.serialize_element(&SarifResult {
                rule_id: &finding.code,
                level: level(&finding.level),
                message: Message {
                    text: &finding.message,
                },
                properties: ResultProperties {
                    evidence_level: &finding.level,
                    service: &finding.service,
                    container: &finding.container,
                    target: &finding.target,
                },
            })?;
        }
        results.end()
    }
}

impl Sarif<'_> {
    pub(crate) fn new<'a>(
        report: &'a Report,
        summary: Option<&'a BaselineSummary>,
        exit_code: i32,
    ) -> Sarif<'a> {
        Sarif {
            schema: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            version: "2.1.0",
            runs: [Run {
                tool: Tool {
                    driver: Driver {
                        name: env!("CARGO_PKG_NAME"),
                        version: env!("CARGO_PKG_VERSION"),
                        information_uri: env!("CARGO_PKG_REPOSITORY"),
                        rules: FINDING_CODES
                            .iter()
                            .map(|metadata: &FindingMetadata| Rule {
                                id: metadata.code,
                                short_description: Message {
                                    text: metadata.title,
                                },
                                full_description: Message {
                                    text: metadata.explanation,
                                },
                                default_configuration: Configuration {
                                    level: level(metadata.level),
                                },
                            })
                            .collect(),
                    },
                },
                results: Results(&report.findings),
                invocations: [Invocation {
                    execution_successful: report.complete,
                    exit_code,
                    tool_execution_notifications: if report.complete {
                        Vec::new()
                    } else {
                        vec![Notification {
                            level: "warning",
                            message: Message {
                                text: "Analysis is incomplete; some requested evidence could not be assessed. See findings for details.",
                            },
                        }]
                    },
                }],
                properties: RunProperties {
                    complete: report.complete,
                    actual_mounts_requested: report.actual_mounts_requested,
                    project_name: &report.project_name,
                    daemon_id: &report.daemon_id,
                    baseline_summary: summary,
                },
            }],
        }
    }
}
