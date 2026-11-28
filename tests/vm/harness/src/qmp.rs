//! A minimal QMP client: the handshake, commands, and events written to a log.
//!
//! QMP is QEMU's JSON control protocol: QEMU sends a greeting, the client
//! sends `qmp_capabilities`, and from then on each command gets one `return`
//! or `error` reply, with asynchronous `event` messages in between. Every
//! message is one JSON object on a line. See the QMP specification in QEMU's
//! `docs/interop/qmp-spec.rst`.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::{Map, Value};

/// Errors talking QMP.
#[derive(Debug, thiserror::Error)]
pub enum QmpError {
    /// The socket failed or timed out.
    #[error("QMP socket: {0}")]
    Io(#[from] io::Error),
    /// QEMU sent something that is not QMP.
    #[error("QMP protocol: {0}")]
    Protocol(String),
    /// QEMU refused a command.
    #[error("QMP command {command} failed: {class}: {desc}")]
    Command {
        /// The command.
        command: String,
        /// QEMU's error class.
        class: String,
        /// QEMU's description.
        desc: String,
    },
}

/// A QMP connection.
pub struct Qmp {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    log: Box<dyn Write + Send>,
}

impl std::fmt::Debug for Qmp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qmp").finish_non_exhaustive()
    }
}

impl Qmp {
    /// Reads the greeting and negotiates capabilities. Every message, in
    /// both directions, is copied to `log`.
    ///
    /// # Errors
    ///
    /// The socket fails, the greeting does not arrive within `timeout`, or
    /// QEMU refuses `qmp_capabilities`.
    pub fn handshake(
        stream: UnixStream,
        log: Box<dyn Write + Send>,
        timeout: Duration,
    ) -> Result<Self, QmpError> {
        stream.set_read_timeout(Some(timeout))?;
        let writer = stream.try_clone()?;
        let mut qmp = Self {
            reader: BufReader::new(stream),
            writer,
            log,
        };
        let greeting = qmp.read_message()?;
        if greeting.get("QMP").is_none() {
            return Err(QmpError::Protocol(format!(
                "expected a greeting, got {greeting}"
            )));
        }
        qmp.execute("qmp_capabilities", None, timeout)?;
        Ok(qmp)
    }

    /// Runs a command and returns its `return` value. Events that arrive
    /// before the reply are logged and skipped.
    ///
    /// # Errors
    ///
    /// The socket fails or times out, or QEMU replies with an error.
    pub fn execute(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, QmpError> {
        let mut request = Map::new();
        request.insert("execute".to_owned(), Value::String(command.to_owned()));
        if let Some(arguments) = arguments {
            request.insert("arguments".to_owned(), arguments);
        }
        let line = Value::Object(request).to_string();
        let _ = writeln!(self.log, "-> {line}");
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.reader.get_ref().set_read_timeout(Some(timeout))?;
        loop {
            let message = self.read_message()?;
            if message.get("event").is_some() {
                continue;
            }
            if let Some(value) = message.get("return") {
                return Ok(value.clone());
            }
            if let Some(error) = message.get("error") {
                let field = |key: &str| {
                    error
                        .get(key)
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                        .to_owned()
                };
                return Err(QmpError::Command {
                    command: command.to_owned(),
                    class: field("class"),
                    desc: field("desc"),
                });
            }
            return Err(QmpError::Protocol(format!("unexpected message {message}")));
        }
    }

    fn read_message(&mut self) -> Result<Value, QmpError> {
        let mut line = String::new();
        loop {
            line.clear();
            if self.reader.read_line(&mut line)? == 0 {
                return Err(QmpError::Protocol("QEMU closed the QMP socket".to_owned()));
            }
            if !line.trim().is_empty() {
                break;
            }
        }
        let _ = writeln!(self.log, "<- {}", line.trim_end());
        let _ = self.log.flush();
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| QmpError::Protocol(format!("not JSON ({e}): {}", line.trim_end())))?;
        if !value.is_object() {
            return Err(QmpError::Protocol(format!("not a JSON object: {value}")));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Qmp, QmpError};
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    /// A fake QEMU that answers a scripted conversation and returns what it
    /// received.
    fn fake_qemu(replies: Vec<&'static str>) -> (UnixStream, std::thread::JoinHandle<Vec<String>>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let mut writer = theirs.try_clone().unwrap();
            let mut reader = BufReader::new(theirs);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\r\n")
                .unwrap();
            let mut received = Vec::new();
            for reply in replies {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                received.push(line.trim_end().to_owned());
                writer.write_all(reply.as_bytes()).unwrap();
            }
            received
        });
        (ours, handle)
    }

    const T: Duration = Duration::from_secs(10);

    #[test]
    fn handshake_commands_and_events() {
        let (stream, qemu) = fake_qemu(vec![
            "{\"return\": {}}\r\n",
            "{\"timestamp\": {}, \"event\": \"POWERDOWN\"}\r\n{\"return\": {}}\r\n",
            "{\"error\": {\"class\": \"GenericError\", \"desc\": \"no display\"}}\r\n",
        ]);
        let mut qmp = Qmp::handshake(stream, Box::new(std::io::sink()), T).unwrap();
        assert_eq!(qmp.execute("system_powerdown", None, T).unwrap(), json!({}));
        let error = qmp
            .execute(
                "screendump",
                Some(json!({"filename": "/x.png", "format": "png"})),
                T,
            )
            .unwrap_err();
        assert!(
            matches!(&error, QmpError::Command { class, desc, .. } if class == "GenericError" && desc == "no display"),
            "{error}"
        );
        drop(qmp);
        let received = qemu.join().unwrap();
        assert_eq!(received[0], "{\"execute\":\"qmp_capabilities\"}");
        assert_eq!(received[1], "{\"execute\":\"system_powerdown\"}");
        assert_eq!(
            received[2],
            "{\"arguments\":{\"filename\":\"/x.png\",\"format\":\"png\"},\"execute\":\"screendump\"}"
        );
    }

    #[test]
    fn a_closed_socket_is_a_protocol_error() {
        let (stream, qemu) = fake_qemu(vec![]);
        qemu.join().unwrap();
        // Either the write of qmp_capabilities or the read of its reply
        // notices, depending on timing.
        let error = Qmp::handshake(stream, Box::new(std::io::sink()), T).unwrap_err();
        assert!(
            matches!(&error, QmpError::Protocol(m) if m.contains("closed"))
                || matches!(&error, QmpError::Io(_)),
            "{error}"
        );
    }
}
