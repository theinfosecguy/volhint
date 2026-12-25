use crate::input::read_limited;
use process_wrap::std::{CommandWrap, KillOnDrop};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

pub struct Docker {
    executable: PathBuf,
    deadline: Instant,
}

impl Docker {
    pub fn new(executable: &Path, timeout: Duration) -> Result<Self, String> {
        ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed))
            .map_err(|_| "Could not install the interrupt handler.")?;
        Ok(Self {
            executable: executable.to_owned(),
            deadline: Instant::now() + timeout,
        })
    }

    pub fn checked(&self, args: &[impl AsRef<OsStr>], stage: &str) -> Result<Vec<u8>, String> {
        let (status, output) = self.output(args, stage)?;
        if status.success() {
            Ok(output)
        } else {
            Err(format!(
                "Docker failed during {stage} ({status}). Its stderr was omitted because it may contain expanded configuration values."
            ))
        }
    }

    pub fn output(
        &self,
        args: &[impl AsRef<OsStr>],
        stage: &str,
    ) -> Result<(ExitStatus, Vec<u8>), String> {
        let mut command = Command::new(&self.executable);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut command = CommandWrap::from(command);
        #[cfg(unix)]
        command.wrap(process_wrap::std::ProcessGroup::leader());
        #[cfg(windows)]
        command.wrap(process_wrap::std::JobObject);
        // The guard must be outermost so timeout and interrupt cleanup reaches descendants.
        command.wrap(KillOnDrop);
        self.check(stage)?;
        let mut child = command.spawn().map_err(|_| {
            format!("Could not run Docker executable for {stage}; check --docker or PATH and daemon access.")
        })?;
        let stdout = child
            .stdout()
            .take()
            .ok_or("Could not capture Docker output.")?;
        let (send, receive) = mpsc::sync_channel(1);
        let reader = thread::Builder::new()
            .name("docker-output".into())
            .spawn(move || {
                let _ = send.send(read_limited(stdout));
            })
            .map_err(|_| "Could not start the Docker output reader.")?;
        let mut output = None;
        let mut status = None;
        loop {
            self.check(stage)?;
            if status.is_none() {
                status = child
                    .try_wait()
                    .map_err(|_| format!("Could not wait for Docker during {stage}."))?;
            }
            if output.is_none() {
                match receive.recv_timeout(POLL_INTERVAL) {
                    Ok(Ok(bytes)) => output = Some(bytes),
                    Ok(Err(error)) => {
                        return Err(if error.kind() == std::io::ErrorKind::InvalidData {
                            format!("Docker output during {stage} exceeds the 64 MiB limit.")
                        } else {
                            format!("Could not read Docker output during {stage}.")
                        });
                    }
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(format!("Could not collect Docker output during {stage}."));
                    }
                }
            } else if status.is_none() {
                thread::sleep(POLL_INTERVAL);
            }
            if let (Some(status), Some(_)) = (status, output.as_ref()) {
                reader
                    .join()
                    .map_err(|_| "Could not join the Docker output reader.")?;
                self.check(stage)?;
                return Ok((status, output.expect("output received")));
            }
        }
    }

    pub fn check(&self, stage: &str) -> Result<(), String> {
        if interrupted() {
            Err(format!("Interrupted during {stage}."))
        } else if Instant::now() >= self.deadline {
            Err(format!(
                "Live inspection timed out during {stage}; use --timeout SECONDS to allow more time."
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    use std::time::SystemTime;

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn literal(value: &str) -> String {
        format!("'{}'", value.replace('\'', "''"))
    }

    #[test]
    fn job_timeout_stops_ready_descendants_including_an_exited_parent() {
        let directory = Temp(std::env::temp_dir().join(format!(
            "volhint-job-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos()
        )));
        fs::create_dir(&directory.0).unwrap();
        for (index, timeout) in [(0, false), (1, true), (2, true)] {
            let ready = directory.0.join(format!("ready-{index}"));
            let late = directory.0.join(format!("late-{index}"));
            let child_script = format!(
                "$ErrorActionPreference='Stop'; Set-Content -LiteralPath {} -Value ready; Start-Sleep -Seconds {}; Set-Content -LiteralPath {} -Value survived",
                literal(ready.to_str().unwrap()),
                if timeout { 5 } else { 1 },
                literal(late.to_str().unwrap())
            );
            let arguments = literal(&format!(
                "-NoProfile -NonInteractive -Command \"{child_script}\""
            ));
            let script = format!(
                "$ErrorActionPreference='Stop'; $child=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList {arguments} -NoNewWindow -PassThru; {}",
                if index == 2 {
                    "exit 0"
                } else {
                    "$child.WaitForExit()"
                }
            );
            let docker = Docker {
                executable: "powershell.exe".into(),
                deadline: Instant::now() + Duration::from_secs(if timeout { 3 } else { 15 }),
            };
            let result = docker.output(
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                "owned cleanup fixture",
            );
            assert!(
                ready.is_file(),
                "the owned child must start before cleanup can be assessed"
            );
            if timeout {
                assert!(result.unwrap_err().contains("timed out"));
                // Helpers end after five seconds even if job cleanup regresses.
                thread::sleep(Duration::from_millis(5200));
                assert!(!late.exists(), "a timed-out job descendant remained alive");
            } else {
                assert!(result.unwrap().0.success());
                assert_eq!(fs::read_to_string(late).unwrap().trim(), "survived");
            }
        }
    }
}
