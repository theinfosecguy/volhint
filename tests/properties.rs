use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, normalize_bind_source, normalize_path};

struct Seed(u64);

impl Seed {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((self.0 >> 32) as usize) % bound
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            values.swap(index, self.next(index + 1));
        }
    }
}

#[test]
fn bounded_path_variants_are_equivalent_and_idempotent() {
    let mut seed = Seed(0x5648_0031_d15c_a11e);
    for _ in 0..128 {
        let parts: Vec<_> = (0..1 + seed.next(8))
            .map(|_| format!("part{}", seed.next(10_000)))
            .collect();
        let linux = format!("/{}", parts.join("/"));
        let redundant = format!("///{}///", parts.join("//"));
        assert_eq!(normalize_path(&redundant).unwrap(), linux);
        assert_eq!(normalize_path(&linux).unwrap(), linux);
        assert_eq!(normalize_bind_source(&redundant).unwrap(), linux);
        let drive = format!("C:/{}", parts.join("/"));
        let drive_variant = format!("c:\\{}\\", parts.join("\\\\"));
        assert_eq!(normalize_bind_source(&drive_variant).unwrap(), drive);
        assert_eq!(normalize_bind_source(&drive).unwrap(), drive);
        let unc = format!(r"\\server\share\{}", parts.join(r"\"));
        let unc_variant = format!(r"\\server//share//{}//", parts.join("//"));
        assert_eq!(normalize_bind_source(&unc_variant).unwrap(), unc);
        assert_eq!(normalize_bind_source(&unc).unwrap(), unc);
        for dot in [".", ".."] {
            assert!(normalize_path(&format!("/{dot}/{}", parts.join("/"))).is_err());
            assert!(normalize_bind_source(&format!("C:/{dot}/{}", parts.join("/"))).is_err());
        }
    }
    for invalid in [
        "relative",
        "C:relative",
        r"\\server",
        r"\\?\C:\data",
        "C:/NUL",
        "C:/data. ",
        "C:/a\0b",
    ] {
        assert!(normalize_bind_source(invalid).is_err(), "{invalid:?}");
    }
}

struct Case {
    compose: Value,
    images: Value,
    containers: Value,
    exit: i32,
}

fn case(seed: &mut Seed, scenario: usize) -> Case {
    let mut services = serde_json::Map::new();
    let mut volumes = serde_json::Map::new();
    let mut images = Vec::new();
    let mut containers = Vec::new();
    for service in 0..1 + seed.next(5) {
        let name = format!("service{service}");
        let reference = format!("property:{service}");
        let image_id = format!("sha256:property{service}");
        let mut desired = Vec::new();
        let mut observed = Vec::new();
        let mut host_mounts = Vec::new();
        let mut image_volumes = serde_json::Map::new();
        for mount in 0..1 + seed.next(4) {
            let target = format!("/data/p{mount}");
            let kind = if service == 0 && mount == 0 && scenario == 1 {
                3
            } else if service == 0 && mount == 0 && scenario == 3 {
                0
            } else {
                seed.next(3)
            };
            let read_only = seed.next(2) == 0;
            let (configured, actual, host) = match kind {
                0 => {
                    let source = format!("/host/{name}/p{mount}");
                    (
                        json!({"type":"bind","source":source,"target":target,"read_only":read_only}),
                        json!({"Type":"bind","Source":source,"Destination":target,"RW":!read_only}),
                        json!({"Type":"bind","Source":source,"Target":target,"ReadOnly":read_only}),
                    )
                }
                1 => {
                    let source = format!("v{service}_{mount}");
                    let engine = format!("property_{source}");
                    volumes.insert(source.clone(), json!({"name":engine}));
                    (
                        json!({"type":"volume","source":source,"target":target,"read_only":read_only}),
                        json!({"Type":"volume","Name":engine,"Destination":target,"RW":!read_only}),
                        json!({"Type":"volume","Source":engine,"Target":target,"ReadOnly":read_only}),
                    )
                }
                2 => (
                    json!({"type":"tmpfs","target":target,"read_only":read_only}),
                    json!({"Type":"tmpfs","Destination":target,"RW":!read_only}),
                    json!({"Type":"tmpfs","Target":target,"ReadOnly":read_only}),
                ),
                _ => (
                    json!({"type":"volume","target":target,"read_only":read_only}),
                    json!({"Type":"volume","Name":format!("anonymous_{service}_{mount}"),"Destination":target,"RW":!read_only}),
                    json!({"Type":"volume","Target":target,"ReadOnly":read_only}),
                ),
            };
            desired.push(configured);
            observed.push(actual);
            host_mounts.push(host);
            image_volumes.insert(target, json!({}));
        }
        services.insert(name.clone(), json!({"image":reference,"volumes":desired}));
        if scenario != 2 || service != 0 {
            images.push(json!({"Id":image_id,"RepoTags":[reference],"Os":"linux",
                               "Config":{"Volumes":image_volumes}}));
        }
        for replica in 0..1 + seed.next(2) {
            let mut actual = observed.clone();
            if scenario == 3 && service == 0 && replica == 0 {
                actual[0].as_object_mut().unwrap().remove("RW");
            }
            containers.push(json!({"Id":format!("id-{service}-{replica}"),
                "Name":format!("/property-{name}-{replica}"),"Image":image_id,
                "Config":{"Labels":{"com.docker.compose.project":"property", "com.docker.compose.service":name},"Volumes":image_volumes},
                "HostConfig":{"Mounts":host_mounts},"Mounts":actual}));
        }
    }
    Case {
        compose: json!({"name":"property","services":services,"volumes":volumes}),
        images: json!(images),
        containers: json!(containers),
        exit: match scenario {
            0 => 0,
            1 => 1,
            _ => 2,
        },
    }
}

fn inspect(case: &Case) -> Report {
    let compose: Compose = serde_json::from_value(case.compose.clone()).unwrap();
    let images: Vec<Image> = serde_json::from_value(case.images.clone()).unwrap();
    let containers: Vec<Container> = serde_json::from_value(case.containers.clone()).unwrap();
    audit(&compose, &images, Some(&containers))
}

fn sort_values(values: &mut Value) {
    values
        .as_array_mut()
        .unwrap()
        .sort_by_cached_key(|value| serde_json::to_string(value).unwrap());
}

fn canonical(report: &Report) -> Value {
    let mut value = serde_json::to_value(report).unwrap();
    for service in value["services"].as_array_mut().unwrap() {
        sort_values(&mut service["configured_mounts"]);
        if service["image_volumes"].is_array() {
            sort_values(&mut service["image_volumes"]);
        }
        for container in service["containers"].as_array_mut().unwrap() {
            sort_values(&mut container["mounts"]);
        }
        sort_values(&mut service["containers"]);
    }
    sort_values(&mut value["services"]);
    sort_values(&mut value["findings"]);
    value
}

#[test]
fn seeded_audits_preserve_evidence_privacy_exit_policy_and_round_trips() {
    let mut seed = Seed(0x5648_0031_f17e_5eed);
    for index in 0..32 {
        let mut input = case(&mut seed, index % 4);
        let report = inspect(&input);
        assert_eq!(report.exit_code(), input.exit, "case {index}");
        report.validate_snapshot().unwrap();
        let encoded = serde_json::to_vec(&report).unwrap();
        let restored: Report = serde_json::from_slice(&encoded).unwrap();
        restored.validate_snapshot().unwrap();
        assert_eq!(serde_json::to_vec(&restored).unwrap(), encoded);
        assert_eq!(restored.exit_code(), input.exit);
        let expected = canonical(&report);
        for _ in 0..3 {
            seed.shuffle(input.images.as_array_mut().unwrap());
            seed.shuffle(input.containers.as_array_mut().unwrap());
            for service in input.compose["services"]
                .as_object_mut()
                .unwrap()
                .values_mut()
            {
                seed.shuffle(service["volumes"].as_array_mut().unwrap());
            }
            for container in input.containers.as_array_mut().unwrap() {
                seed.shuffle(container["Mounts"].as_array_mut().unwrap());
                seed.shuffle(container["HostConfig"]["Mounts"].as_array_mut().unwrap());
            }
            assert_eq!(
                canonical(&inspect(&input)),
                expected,
                "ordering case {index}"
            );
        }
        let secret = format!("private-canary-{index}-{}-秘密", seed.next(100_000));
        input.compose["x-private"] = json!(&secret);
        for service in input.compose["services"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            service["environment"] = json!({"PASSWORD":secret});
            service["labels"] = json!({"private":secret});
            service["command"] = json!(["private", secret]);
        }
        for image in input.images.as_array_mut().unwrap() {
            image["Config"]["Env"] = json!([format!("PASSWORD={secret}")]);
            image["Config"]["Labels"] = json!({"private":secret});
            for value in image["Config"]["Volumes"]
                .as_object_mut()
                .unwrap()
                .values_mut()
            {
                *value = json!({"private":secret});
            }
        }
        for container in input.containers.as_array_mut().unwrap() {
            container["Config"]["Env"] = json!([format!("PASSWORD={secret}")]);
            container["Config"]["Labels"]["private"] = json!(&secret);
        }
        let private = inspect(&input);
        assert_eq!(canonical(&private), expected, "privacy case {index}");
        let serialized = serde_json::to_string(&private).unwrap();
        assert!(!serialized.contains(&secret));
        assert!(!serialized.contains("PASSWORD"));
    }
}
