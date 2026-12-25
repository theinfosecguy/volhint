#!/usr/bin/env python3
"""Check large synthetic offline inventories without contacting Docker."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
DEADLINE_SECONDS = 30
MAX_COUNT = 50_000
MAX_INPUT_BYTES = 64 * 1024 * 1024
SECRET = "offline-stress-secret-must-not-appear-in-reports"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive_count(value):
    try:
        count = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("count must be an integer") from error
    if not 1 <= count <= MAX_COUNT:
        raise argparse.ArgumentTypeError(f"count must be between 1 and {MAX_COUNT}")
    return count


def inputs(service_count, mounts_per_service):
    compose = {"name": "offline-stress", "services": {}}
    images, containers = [], []
    for index in range(service_count):
        service = f"service-{index}"
        reference = f"offline-stress:image-{index}"
        image_id = f"sha256:{index + 1:064x}"
        mounts = [{"type": "bind", "source": f"/host/{service}/p{part}",
                   "target": f"/data/p{part}", "read_only": False}
                  for part in range(mounts_per_service)]
        volumes = {mount["target"]: {} for mount in mounts}
        compose["services"][service] = {
            "image": reference, "volumes": mounts,
            "environment": {"STRESS_SECRET": SECRET},
        }
        images.append({"Id": image_id, "RepoTags": [reference], "Os": "linux",
                       "Config": {"Volumes": volumes, "Env": ["STRESS_SECRET=" + SECRET]}})
        containers.append({
            "Id": f"{index + 1:064x}", "Name": f"/offline-stress-{service}-1", "Image": image_id,
            "Config": {"Labels": {"com.docker.compose.project": "offline-stress",
                                  "com.docker.compose.service": service},
                       "Volumes": volumes, "Env": ["STRESS_SECRET=" + SECRET]},
            "HostConfig": {"Mounts": [
                {"Type": "bind", "Source": mount["source"], "Target": mount["target"],
                 "ReadOnly": False} for mount in mounts]},
            "Mounts": [{"Type": "bind", "Source": mount["source"],
                        "Destination": mount["target"], "RW": True} for mount in mounts],
        })
    return {"compose": compose, "images": images, "containers": containers}


def unique_rows(rows, key):
    require(isinstance(rows, list), "inventory must be an array")
    indexed = {row[key]: row for row in rows}
    require(len(indexed) == len(rows), f"duplicate inventory {key}")
    return indexed


def validate_report(report, supplied):
    require(isinstance(report, dict), "report must be an object")
    require(type(report.get("schema_version")) is int and report["schema_version"] == 5,
            "unexpected report schema version")
    require(isinstance(report.get("tool_version"), str) and report["tool_version"],
            "missing tool version")
    require(report.get("project_name") == supplied["compose"]["name"], "project identity differs")
    require("daemon_id" in report and report["daemon_id"] is None, "unexpected offline daemon identity")
    require(report.get("complete") is True, "report is incomplete")
    require(report.get("actual_mounts_requested") is True, "observed mounts were not assessed")
    require(report.get("findings") == [], "unexpected findings")
    services = unique_rows(report.get("services"), "service")
    desired = supplied["compose"]["services"]
    require(services.keys() == desired.keys(), "service inventory differs from supplied services")
    actual = {c["Config"]["Labels"]["com.docker.compose.service"]: c
              for c in supplied["containers"]}
    mount_count = 0
    for name, configured in desired.items():
        service = services[name]
        expected_mounts = {mount["target"]: mount for mount in configured["volumes"]}
        require(service.get("image") == configured["image"], "service image differs")
        require(service.get("image_id") == actual[name]["Image"], "inspected image identity differs")
        require(sorted(service["image_volumes"]) == sorted(expected_mounts),
                "image volume inventory differs")
        require(unique_rows(service["configured_mounts"], "target") == expected_mounts,
                "configured mount inventory differs")
        require(all(mount.get("read_only") is False for mount in service["configured_mounts"]),
                "configured access mode is not a boolean false")
        observed = unique_rows(service["containers"], "id")
        container = actual[name]
        require(list(observed) == [container["Id"]], "container identity differs")
        require(observed[container["Id"]]["name"] == container["Name"], "container name differs")
        require(observed[container["Id"]].get("image") == container["Image"],
                "container image identity differs")
        expected_observed = {
            target: {"type": "bind", "source": mount["source"], "target": target,
                     "classification": "bind", "read_only": False}
            for target, mount in expected_mounts.items()
        }
        require(unique_rows(observed[container["Id"]]["mounts"], "target") == expected_observed,
                "observed mount inventory differs")
        require(all(mount.get("read_only") is False
                    for mount in observed[container["Id"]]["mounts"]),
                "observed access mode is not a boolean false")
        mount_count += len(expected_mounts)
    return {"services_verified": len(services), "configured_mounts_verified": mount_count,
            "observed_mounts_verified": mount_count}


def run_auditor(command, stdout, stderr, deadline=DEADLINE_SECONDS):
    """Clean up the owned Unix process group, or only the direct child elsewhere."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                               start_new_session=os.name == "posix")
    try:
        return process.wait(timeout=deadline)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f"auditor exceeded its {deadline}-second deadline") from error
    finally:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            elif process.poll() is None:
                process.kill()
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired as error:
            raise TimeoutError("auditor did not exit after cleanup") from error


def run_case(binary, name, service_count, mounts_per_service):
    result = {"name": name, "services": service_count,
              "mounts": service_count * mounts_per_service, "input_sha256": {}, "input_bytes": {}}
    started = None
    try:
        supplied = inputs(service_count, mounts_per_service)
        with tempfile.TemporaryDirectory(prefix="volhint-offline-stress-") as temporary:
            directory = Path(temporary)
            command = [str(binary)]
            for kind, value in supplied.items():
                data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
                result["input_bytes"][kind] = len(data)
                require(sum(result["input_bytes"].values()) <= MAX_INPUT_BYTES,
                        "generated inputs exceed the 64 MiB limit")
                path = directory / (kind + ".json")
                path.write_bytes(data)
                result["input_sha256"][kind] = hashlib.sha256(data).hexdigest()
                command.extend(["--" + kind, str(path)])
            output, errors = directory / "stdout.json", directory / "stderr.txt"
            with output.open("wb") as stdout, errors.open("wb") as stderr:
                started = time.monotonic()
                result["exit_code"] = run_auditor(command + ["--json"], stdout, stderr)
                result["elapsed_seconds"] = time.monotonic() - started
            raw, diagnostic = output.read_bytes(), errors.read_bytes()
            require(SECRET.encode() not in raw and SECRET.encode() not in diagnostic,
                    "secret sentinel appeared in auditor output")
            require(result["exit_code"] == 0, "auditor did not exit zero")
            require(not diagnostic, "auditor wrote unexpected stderr")
            parsed = json.loads(raw)
            require(SECRET not in json.dumps(parsed, ensure_ascii=False),
                    "secret sentinel appeared in the decoded report")
            result.update(validate_report(parsed, supplied))
            result.update(status="passed", output_bytes=len(raw), secret_value_absent=True)
    except (OSError, ValueError, KeyError, TypeError) as error:
        result.update(status="failed", error=str(error))
        if started is not None and "elapsed_seconds" not in result:
            result["elapsed_seconds"] = time.monotonic() - started
        if isinstance(error, TimeoutError):
            result["timed_out"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    executable = "volhint.exe" if os.name == "nt" else "volhint"
    parser.add_argument("--audit", type=Path, default=ROOT / "target/release" / executable)
    parser.add_argument("--services", type=positive_count, default=10_000)
    parser.add_argument("--mounts", type=positive_count, default=10_000)
    parser.add_argument("--report", type=Path, help="also write the JSON evidence to this file")
    args = parser.parse_args()
    try:
        binary = args.audit.resolve(strict=True)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    except OSError as error:
        parser.error(str(error))
    cases = [run_case(binary, "unique-images-and-services", args.services, 1),
             run_case(binary, "many-mounts", 1, args.mounts)]
    passed = all(case["status"] == "passed" for case in cases)
    report = {"schema_version": 1, "status": "passed" if passed else "failed",
              "binary": str(binary), "binary_sha256": digest,
              "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "deadline_seconds_per_case": DEADLINE_SECONDS, "cases": cases}
    encoded = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.write_text(encoded)
    print(encoded, end="")
    return 0 if passed else 1


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
