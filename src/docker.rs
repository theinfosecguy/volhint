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
