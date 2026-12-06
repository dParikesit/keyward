//! `kw` as the signing program of git and other tools.
//!
//! With GnuPG's arguments it acts as `gpg.program`: `kw --status-fd=2 -bsau
//! KEY` signs stdin and `kw --status-fd=1 --keyid-format=long --verify SIG -`
//! verifies, with the status lines git reads. With `-Y` it acts as
//! `gpg.ssh.program`: `-Y sign` runs ssh-keygen against the keyward agent's
//! socket, every other `-Y` operation runs ssh-keygen as it is.
//!
//! Nothing here prompts or decrypts the vault: signing needs an unlocked
//! agent, verification the certificates cached at unlock.
use crate::{
    Paths, agent,
    error::{self, Exit},
    gpg::{
        self,
        status::{Made, Outcome, Signer},
    },
    ui::Waiting,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use sequoia_openpgp::{Fingerprint, KeyID};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::FromRawFd,
        unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The program `kw` was invoked as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// GnuPG's arguments: `gpg.program`.
    Gpg,
    /// ssh-keygen's `-Y` operations: `gpg.ssh.program`.
    SshKeygen,
}

/// Which program the arguments (after argv\[0\]) call `kw` as: GnuPG-style
/// options where `kw` takes a command, or `-Y`. `None` for `kw`'s own
/// commands and flags.
pub fn detect(args: &[OsString]) -> Option<Program> {
    let first = args.first()?.to_str()?;
    if first.starts_with("-Y") {
        return Some(Program::SshKeygen);
    }
    let own = ["--json", "--no-input", "-h", "--help", "-V", "--version"];
    (first.starts_with('-') && first != "-" && !own.contains(&first)).then_some(Program::Gpg)
}

/// Runs `kw` as `program` with `args` (after argv\[0\]).
pub fn run(program: Program, args: &[OsString]) -> ExitCode {
    let result = match program {
        Program::Gpg => gpg_main(args),
        Program::SshKeygen => ssh_keygen(args),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            // GnuPG's style: git shows these lines after its own message.
            eprintln!("kw: {err:#}");
            ExitCode::from(error::code(&err) as u8)
        }
    }
}

/// The GnuPG options `kw` understands.
#[derive(Debug, Default, PartialEq)]
struct GpgArgs {
    status_fd: Option<i32>,
    user: Option<String>,
    detach: bool,
    sign: bool,
    armor: bool,
    verify: bool,
    output: Option<PathBuf>,
    files: Vec<OsString>,
}

const UNSUPPORTED: &str = "kw acts as gpg only to make detached signatures (--detach-sign, \
     -bsau KEY) and to verify them (--verify SIGNATURE FILE)";

// Options that change nothing for kw: output detail, keyrings it does not
// use, agents and pinentry (kw never prompts).
const IGNORED_FLAGS: &[&str] = &[
    "batch",
    "no-tty",
    "yes",
    "quiet",
    "verbose",
    "no-verbose",
    "no-greeting",
    "no-permission-warning",
    "no-auto-check-trustdb",
    "use-agent",
    "no-use-agent",
    "utf8-strings",
    "with-colons",
    "textmode",
];
const IGNORED_VALUES: &[&str] = &[
    "keyid-format",
    "digest-algo",
    "pinentry-mode",
    "trust-model",
    "display-charset",
    "compress-level",
    "logger-fd",
];

fn parse(args: &[OsString]) -> Result<GpgArgs> {
    let mut parsed = GpgArgs::default();
    let mut rest = args.iter();
    let text = |arg: &OsStr| -> Result<String> {
        arg.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Exit::input("option values must be UTF-8").into())
    };
    let fd = |value: &str| -> Result<i32> {
        value
            .parse()
            .ok()
            .filter(|fd| *fd >= 0)
            .ok_or_else(|| Exit::input(format!("invalid --status-fd {value:?}")).into())
    };
    while let Some(arg) = rest.next() {
        let bytes = arg.as_encoded_bytes();
        if arg == "-" || !bytes.starts_with(b"-") {
            parsed.files.push(arg.clone());
            continue;
        }
        if arg == "--" {
            parsed.files.extend(rest.by_ref().cloned());
            break;
        }
        let option = text(arg)?;
        if let Some(long) = option.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            let mut value = || -> Result<String> {
                match &inline {
                    Some(value) => Ok(value.clone()),
                    None => text(
                        rest.next()
                            .ok_or_else(|| Exit::input(format!("--{name} needs a value")))?,
                    ),
                }
            };
            match name {
                "status-fd" => parsed.status_fd = Some(fd(&value()?)?),
                "local-user" => parsed.user = Some(value()?),
                "default-key" => {
                    let key = value()?;
                    parsed.user.get_or_insert(key);
                }
                "output" => parsed.output = Some(value()?.into()),
                "detach-sign" => parsed.detach = true,
                "sign" => parsed.sign = true,
                "armor" | "armour" => parsed.armor = true,
                "verify" => parsed.verify = true,
                name if IGNORED_FLAGS.contains(&name) && inline.is_none() => {}
                name if IGNORED_VALUES.contains(&name) => {
                    value()?;
                }
                _ => bail!(Exit::input(format!(
                    "unsupported option --{name}: {UNSUPPORTED}"
                ))),
            }
            continue;
        }
        // A cluster of short options such as -bsau KEY; u and o take the
        // rest of the cluster or the next argument.
        for (at, c) in option[1..].char_indices() {
            match c {
                'b' => parsed.detach = true,
                's' => parsed.sign = true,
                'a' => parsed.armor = true,
                'q' | 'v' => {}
                'u' | 'o' => {
                    let tail = &option[1 + at + 1..];
                    let value = if tail.is_empty() {
                        text(
                            rest.next()
                                .ok_or_else(|| Exit::input(format!("-{c} needs a value")))?,
                        )?
                    } else {
                        tail.to_owned()
                    };
                    if c == 'u' {
                        parsed.user = Some(value);
                    } else {
                        parsed.output = Some(value.into());
                    }
                    break;
                }
                _ => bail!(Exit::input(format!(
                    "unsupported option -{c}: {UNSUPPORTED}"
                ))),
            }
        }
    }
    Ok(parsed)
}

/// GnuPG status lines on the descriptor of --status-fd.
struct StatusFd(Option<File>);

impl StatusFd {
    fn open(fd: Option<i32>) -> Result<Self> {
        let Some(fd) = fd else {
            return Ok(Self(None));
        };
        // A duplicate: dropping it never closes the descriptor we were given.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        ensure!(
            dup >= 0,
            Exit::input(format!("--status-fd {fd} is not open"))
        );
        Ok(Self(Some(unsafe { File::from_raw_fd(dup) })))
    }

    fn line(&mut self, text: &str) -> Result<()> {
        if let Some(out) = &mut self.0 {
            out.write_all(format!("[GNUPG:] {text}\n").as_bytes())?;
        }
        Ok(())
    }
}

fn gpg_main(args: &[OsString]) -> Result<ExitCode> {
    let args = parse(args)?;
    let mut status = StatusFd::open(args.status_fd)?;
    if args.verify {
        ensure!(
            !(args.detach || args.sign),
            Exit::input("--verify cannot be combined with signing options")
        );
        return verify(args, &mut status);
    }
    ensure!(args.detach || args.sign, Exit::input(UNSUPPORTED));
    ensure!(
        args.detach,
        Exit::input("kw makes only detached signatures; add -b (--detach-sign)")
    );
    sign(args, &mut status)
}

fn secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn sign(args: GpgArgs, status: &mut StatusFd) -> Result<ExitCode> {
    let p = Paths::discover()?;
    super::gpg::agent_ready(&p)?;
    let chosen = gpg::choose(args.user.as_deref())?;
    if let Some(reason) = gpg::agent_holds(&p, &chosen)? {
        bail!(Exit::locked(format!(
            "{reason}; run kw agent unlock in a terminal"
        )));
    }
    status.line(&format!("KEY_CONSIDERED {} 0", chosen.cert.fingerprint()))?;
    let (input, file) = match args.files.as_slice() {
        [] => (gpg::Signed::stdin(), PathBuf::from("-")),
        [file] => {
            let file = PathBuf::from(file);
            (gpg::Signed::open(&file)?, file)
        }
        _ => bail!(Exit::input("kw signs one file at a time")),
    };
    // Like gpg: stdin signs to stdout, FILE to FILE.asc or FILE.sig.
    let dst = gpg::signature_path(&file, args.armor, args.output)?;
    let signature = gpg::agent_signature(&p, &chosen, input)?;
    let made = Made::parse(&signature)?;
    let bytes = if args.armor {
        gpg::armored(&signature)?
    } else {
        signature
    };
    gpg::write_signature(&dst, &bytes)?;
    status.line(&format!(
        "SIG_CREATED D {} {} {:02x} {} {}",
        made.pk_algo,
        made.hash_algo,
        made.class,
        secs(made.created),
        chosen.signer
    ))?;
    Ok(ExitCode::SUCCESS)
}

fn verify(args: GpgArgs, status: &mut StatusFd) -> Result<ExitCode> {
    let (signature, data) = match args.files.as_slice() {
        [signature] => {
            let path = Path::new(signature);
            let data = path
                .extension()
                .filter(|e| *e == "asc" || *e == "sig")
                .map(|_| path.with_extension(""))
                .ok_or_else(|| {
                    Exit::input("--verify needs the signature and the signed file (- for stdin)")
                })?;
            (path.to_owned(), data)
        }
        [signature, data] => (PathBuf::from(signature), PathBuf::from(data)),
        _ => bail!(Exit::input(
            "--verify needs the signature and one signed file (- for stdin)"
        )),
    };
    ensure!(
        signature != Path::new("-") || data != Path::new("-"),
        Exit::input("only one input can be stdin")
    );
    let bytes = gpg::read_small(&signature)?;
    // One signature block, nothing after it (like kw gpg verify).
    gpg::single_block(&bytes).map_err(|e| Exit::input(format!("{e:#}")))?;
    let keys = gpg::known()?;
    let input: Box<dyn Read + Send + Sync> = if data == Path::new("-") {
        Box::new(Waiting(io::stdin()))
    } else {
        Box::new(Waiting(
            File::open(&data).with_context(|| format!("open {}", data.display()))?,
        ))
    };
    let outcome = gpg::status::verify(&keys, &bytes, input)?;
    report(&outcome, status)
}

fn date(time: SystemTime) -> String {
    let (y, m, d, ..) = gpg::civil(time);
    format!("{y:04}-{m:02}-{d:02}")
}

fn keyid(fp: &Fingerprint) -> String {
    KeyID::from(fp).to_hex()
}

fn validsig(who: &Signer, made: &Made) -> String {
    format!(
        "VALIDSIG {} {} {} {} {} 0 {} {} {:02x} {}",
        who.key,
        date(made.created),
        secs(made.created),
        made.expires.map_or(0, secs),
        made.version,
        made.pk_algo,
        made.hash_algo,
        made.class,
        who.primary
    )
}

fn made_by(who: &Signer, made: &Made) {
    eprintln!("kw: Signature made {}", gpg::utc(made.created));
    eprintln!("kw:                using key {}", who.key);
}

/// Writes GnuPG's status lines and messages for `outcome`.
fn report(outcome: &Outcome, status: &mut StatusFd) -> Result<ExitCode> {
    status.line("NEWSIG")?;
    let named = |who: &Signer| {
        let label = if who.label.is_empty() {
            String::new()
        } else {
            format!(" (keyward key {})", who.label)
        };
        format!("\"{}\"{label}", crate::cli::visible(&who.user_id))
    };
    let uid = |who: &Signer| crate::cli::visible(&who.user_id);
    match outcome {
        Outcome::Good(who, made) => {
            status.line(&format!("KEY_CONSIDERED {} 0", who.primary))?;
            status.line(&format!("GOODSIG {} {}", keyid(&who.key), uid(who)))?;
            status.line(&validsig(who, made))?;
            let trust = if who.own { "ULTIMATE" } else { "FULLY" };
            status.line(&format!("TRUST_{trust} 0 pgp"))?;
            made_by(who, made);
            eprintln!(
                "kw: Good signature from {} [{}]",
                named(who),
                trust.to_lowercase()
            );
            Ok(ExitCode::SUCCESS)
        }
        Outcome::ExpiredKey(who, made) | Outcome::RevokedKey(who, made) => {
            let revoked = matches!(outcome, Outcome::RevokedKey(..));
            let tag = if revoked { "REVKEYSIG" } else { "EXPKEYSIG" };
            status.line(&format!("KEY_CONSIDERED {} 0", who.primary))?;
            status.line(&format!("{tag} {} {}", keyid(&who.key), uid(who)))?;
            status.line(&validsig(who, made))?;
            made_by(who, made);
            eprintln!(
                "kw: The signature from {} matches, but the key is {}",
                named(who),
                if revoked { "revoked" } else { "expired" }
            );
            Ok(ExitCode::from(error::Code::Failed as u8))
        }
        Outcome::Bad(who, made) => {
            status.line(&format!("KEY_CONSIDERED {} 0", who.primary))?;
            status.line(&format!("BADSIG {} {}", keyid(&who.key), uid(who)))?;
            made_by(who, made);
            eprintln!("kw: BAD signature from {}", named(who));
            Ok(ExitCode::from(error::Code::Failed as u8))
        }
        Outcome::NoKey(id, fingerprint, made) => {
            let id = id.as_ref().map_or_else(|| "0".repeat(16), KeyID::to_hex);
            status.line(&format!(
                "ERRSIG {id} {} {} {:02x} {} 9 {}",
                made.pk_algo,
                made.hash_algo,
                made.class,
                secs(made.created),
                fingerprint
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), Fingerprint::to_hex)
            ))?;
            status.line(&format!("NO_PUBKEY {id}"))?;
            eprintln!("kw: Signature made {}", gpg::utc(made.created));
            eprintln!(
                "kw: Can't check signature: no certificate for key {id} among the vault's keys \
                 (cached at kw agent unlock; kw gpg import adds certificates)"
            );
            Ok(ExitCode::from(error::Code::NotFound as u8))
        }
        Outcome::Error(id, made, reason) => {
            let id = id.as_ref().map_or_else(|| "0".repeat(16), KeyID::to_hex);
            let (pk, hash, class, time) = made.as_ref().map_or((0, 0, 0, 0), |m| {
                (m.pk_algo, m.hash_algo, m.class, secs(m.created))
            });
            status.line(&format!("ERRSIG {id} {pk} {hash} {class:02x} {time} 4 -"))?;
            eprintln!("kw: Can't check signature: {reason}");
            Ok(ExitCode::from(error::Code::Failed as u8))
        }
    }
}

/// The ssh-keygen that `kw` passes `-Y` operations to: the first on PATH
/// that is not `kw` itself, else /usr/bin/ssh-keygen.
fn real_ssh_keygen() -> Result<PathBuf> {
    let me = env::current_exe().and_then(fs::canonicalize).ok();
    let path = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path).filter(|d| d.is_absolute()) {
        let candidate = dir.join("ssh-keygen");
        let executable = fs::metadata(&candidate)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        if executable && fs::canonicalize(&candidate).ok() != me {
            return Ok(candidate);
        }
    }
    let fallback = PathBuf::from("/usr/bin/ssh-keygen");
    ensure!(
        fallback.is_file(),
        "ssh-keygen (OpenSSH 8.2 or later) is not on PATH"
    );
    Ok(fallback)
}

/// The value of option `-f` (or `-fVALUE`) among ssh-keygen arguments.
fn ssh_option(args: &[OsString], name: char) -> Option<&OsStr> {
    let flag = format!("-{name}");
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if *arg == *flag {
            return it.next().map(OsString::as_os_str);
        }
        if let Some(value) = arg.to_str().and_then(|a| a.strip_prefix(flag.as_str()))
            && !value.is_empty()
        {
            return Some(OsStr::new(value));
        }
    }
    None
}

/// The key blobs the agent at `socket` offers; `None` if it is not running.
pub(crate) fn agent_identities(socket: &Path) -> Result<Option<Vec<Vec<u8>>>> {
    let mut s = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e).context("connect to the keyward agent"),
    };
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(&[0, 0, 0, 1, 11])?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!((1..=256 * 1024).contains(&len), "invalid agent reply");
    let mut reply = vec![0; len];
    s.read_exact(&mut reply)?;
    let (&code, mut rest) = reply.split_first().context("invalid agent reply")?;
    ensure!(code == 12, "invalid agent reply");
    let take = |rest: &mut &[u8]| -> Result<Vec<u8>> {
        let (n, tail) = rest.split_at_checked(4).context("invalid agent reply")?;
        let n = u32::from_be_bytes(n.try_into()?) as usize;
        let (value, tail) = tail.split_at_checked(n).context("invalid agent reply")?;
        *rest = tail;
        Ok(value.to_vec())
    };
    let (count, tail) = rest.split_at_checked(4).context("invalid agent reply")?;
    rest = tail;
    let count = u32::from_be_bytes(count.try_into()?);
    let mut blobs = Vec::new();
    for _ in 0..count {
        blobs.push(take(&mut rest)?);
        take(&mut rest)?; // comment
    }
    Ok(Some(blobs))
}

/// The public key in an OpenSSH public or private key file.
pub(crate) fn ssh_public_key(path: &Path) -> Option<ssh_key::PublicKey> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    let text = text.strip_prefix("key::").unwrap_or(text);
    ssh_key::PublicKey::from_openssh(text.lines().next()?)
        .ok()
        .or_else(|| {
            ssh_key::PrivateKey::from_openssh(text)
                .ok()
                .map(|k| k.public_key().clone())
        })
}

fn ssh_keygen(args: &[OsString]) -> Result<ExitCode> {
    let operation = match args.first().and_then(|a| a.to_str()) {
        Some("-Y") => args.get(1).and_then(|a| a.to_str()).unwrap_or_default(),
        Some(first) => first.strip_prefix("-Y").unwrap_or_default(),
        None => "",
    };
    let real = real_ssh_keygen()?;
    let mut command = Command::new(&real);
    command.args(args);
    if operation == "sign" {
        let p = Paths::discover()?;
        super::gpg::agent_ready(&p)?;
        let socket = agent::socket(&p);
        if let Some(key) = ssh_option(args, 'f').and_then(|f| ssh_public_key(Path::new(f))) {
            let blob = key.to_bytes()?;
            let loaded = agent_identities(&socket)?.unwrap_or_default();
            ensure!(
                loaded.contains(&blob),
                Exit::locked(format!(
                    "SSH key {} is not in the keyward agent: it is not in the vault, or was \
                     added after kw agent unlock",
                    key.fingerprint(ssh_key::HashAlg::Sha256)
                ))
            );
        }
        command.env("SSH_AUTH_SOCK", socket);
    }
    let err = command.exec();
    Err(anyhow!(err).context(format!("could not run {}", real.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn gnupg_and_ssh_keygen_arguments_select_the_program() {
        assert_eq!(
            detect(&args(&["--status-fd=2", "-bsau", "KEY"])),
            Some(Program::Gpg)
        );
        assert_eq!(
            detect(&args(&[
                "--keyid-format=long",
                "--status-fd=1",
                "--verify",
                "s",
                "-"
            ])),
            Some(Program::Gpg)
        );
        assert_eq!(detect(&args(&["-bsau", "KEY"])), Some(Program::Gpg));
        assert_eq!(
            detect(&args(&["-Y", "sign", "-n", "git", "-f", "k", "f"])),
            Some(Program::SshKeygen)
        );
        for own in [
            &["gpg", "list"][..],
            &["--json", "gpg", "list"],
            &["--no-input", "key", "list"],
            &["--help"],
            &["-V"],
            &[],
        ] {
            assert_eq!(detect(&args(own)), None, "{own:?}");
        }
    }

    #[test]
    fn git_signing_and_verification_arguments_parse() {
        let sign = parse(&args(&["--status-fd=2", "-bsau", "ABCD!"])).unwrap();
        assert_eq!(
            sign,
            GpgArgs {
                status_fd: Some(2),
                user: Some("ABCD!".into()),
                detach: true,
                sign: true,
                armor: true,
                ..Default::default()
            }
        );
        let verify = parse(&args(&[
            "--keyid-format=long",
            "--status-fd=1",
            "--verify",
            "/tmp/sig",
            "-",
        ]))
        .unwrap();
        assert!(verify.verify);
        assert_eq!(verify.status_fd, Some(1));
        assert_eq!(verify.files, args(&["/tmp/sig", "-"]));
        let long = parse(&args(&[
            "--local-user",
            "me@example.invalid",
            "--detach-sign",
            "--armor",
            "-o",
            "out.asc",
            "--batch",
            "--digest-algo",
            "SHA512",
            "--",
            "-file",
        ]))
        .unwrap();
        assert_eq!(long.user.as_deref(), Some("me@example.invalid"));
        assert_eq!(long.output, Some(PathBuf::from("out.asc")));
        assert_eq!(long.files, args(&["-file"]));
        assert_eq!(
            parse(&args(&["-uKEY", "-b"])).unwrap().user.as_deref(),
            Some("KEY")
        );
        for bad in [
            &["--encrypt"][..],
            &["-e"],
            &["--status-fd=x"],
            &["-u"],
            &["--clearsign"],
        ] {
            let err = parse(&args(bad)).unwrap_err();
            assert_eq!(error::code(&err), error::Code::Input, "{bad:?}");
        }
    }

    #[test]
    fn ssh_keygen_options_are_found() {
        let list = args(&["-Y", "sign", "-n", "git", "-f", "/k.pub", "-U", "/buf"]);
        assert_eq!(ssh_option(&list, 'f'), Some(OsStr::new("/k.pub")));
        assert_eq!(
            ssh_option(&args(&["-Ysign", "-f/k"]), 'f'),
            Some(OsStr::new("/k"))
        );
        assert_eq!(ssh_option(&args(&["-Y", "verify"]), 'f'), None);
    }
}
