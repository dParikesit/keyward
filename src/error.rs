//! Exit codes shared by every interface. Domain code tags an error with the
//! reason a script can act on; anything untagged is a plain failure (1).
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The command failed.
    Failed = 1,
    /// A required argument is missing or a value is invalid.
    Input = 2,
    /// The agent is locked or not running.
    Locked = 3,
    /// The vault and its Git remote diverged, or the remote is newer.
    Conflict = 4,
    /// The named vault, key, host or entry does not exist.
    NotFound = 5,
}

impl Code {
    /// The stable name used in JSON error reports.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Input => "input",
            Self::Locked => "agent_locked",
            Self::Conflict => "conflict",
            Self::NotFound => "not_found",
        }
    }
}

/// An error with a specific exit code. Use it as the root of an error chain;
/// added context keeps the code.
#[derive(Debug)]
pub struct Exit {
    code: Code,
    message: String,
}

impl Exit {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn input(message: impl Into<String>) -> Self {
        Self::new(Code::Input, message)
    }
    pub fn locked(message: impl Into<String>) -> Self {
        Self::new(Code::Locked, message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(Code::Conflict, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(Code::NotFound, message)
    }
    pub fn failed(message: impl Into<String>) -> Self {
        Self::new(Code::Failed, message)
    }
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Exit {}

/// The exit code for an error: the outermost tag in its chain, else 1.
pub fn code(err: &anyhow::Error) -> Code {
    err.downcast_ref::<Exit>()
        .or_else(|| err.chain().find_map(|e| e.downcast_ref::<Exit>()))
        .map_or(Code::Failed, |e| e.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result, bail, ensure};

    #[test]
    fn codes_survive_context_and_default_to_failure() {
        fn inner() -> Result<()> {
            bail!(Exit::not_found("unknown key"))
        }
        fn check(ok: bool) -> Result<()> {
            ensure!(ok, Exit::input("bad label"));
            Ok(())
        }
        let err = inner().context("one").context("two").unwrap_err();
        assert_eq!(code(&err), Code::NotFound);
        assert_eq!(format!("{err:#}"), "two: one: unknown key");
        assert_eq!(code(&check(false).unwrap_err()), Code::Input);
        let plain: Result<()> = Err(anyhow::anyhow!("plain"));
        assert_eq!(code(&plain.context("outer").unwrap_err()), Code::Failed);
        let io = std::fs::read("/nonexistent/keyward").context(Exit::locked("locked"));
        assert_eq!(code(&io.unwrap_err()), Code::Locked);
    }
}
