//! `sshp gpg`: OpenPGP keys, detached signatures and their verification.
use super::{Yes, visible};
use crate::{
    Paths, agent,
    error::{self, Code, Exit},
    gpg::{self, Info},
    ui::{Choice, PassphraseArgs, Ui},
};
use anyhow::{Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum GpgCommand {
    /// List OpenPGP keys: fingerprint, storage, signing capability and expiry
    List,
    /// Show one OpenPGP key: user IDs, subkeys, storage and validity
    Show {
        /// Label of the key
        label: Option<String>,
    },
    /// Store an OpenPGP key or certificate, or refresh a stored public certificate
    #[command(
        long_about = "Store an OpenPGP key or certificate, or refresh a stored public \
certificate.

FILE holds one binary or armored secret key or public certificate (up to 1 MiB). A secret key \
keeps its passphrase protection inside the encrypted vault. To keep signing material out of Git, \
store an armored secret key in a fnox secret and pass --fnox-secret instead.

With --refresh, FILE is an updated public certificate of the key already stored as LABEL: new \
subkeys, expiry and revocations are merged; the primary fingerprint must match."
    )]
    Import {
        /// Label for the key: letters, digits, '-', '_' or '.'
        label: Option<String>,
        /// Secret key or public certificate file, or - for stdin
        #[arg(conflicts_with = "fnox_secret")]
        file: Option<PathBuf>,
        /// Name of a secret in your local fnox config holding an armored secret key
        #[arg(long, value_name = "SECRET", conflicts_with = "refresh")]
        fnox_secret: Option<String>,
        /// Merge an updated public certificate into the existing LABEL
        #[arg(long)]
        refresh: bool,
    },
    /// Remove an OpenPGP key from the vault (not fnox items or Git history)
    Rm {
        /// Label of the key
        label: Option<String>,
        #[command(flatten)]
        yes: Yes,
    },
    /// Print the armored public certificate
    Pub {
        /// Label of the key
        label: Option<String>,
    },
    /// Make a detached signature with the agent
    #[command(long_about = "Make a detached signature with the agent.

The agent must be unlocked; in a terminal sshp offers to start and unlock it. The first \
signature after unlock loads the key, which asks for its passphrase if it has one (in a \
terminal, or from --passphrase-fd). The signature is checked against the certificate the vault \
pins for the label before it is written. An existing file is never replaced.")]
    Sign {
        /// Label of the signing key
        #[arg(long, value_name = "LABEL")]
        key: Option<String>,
        /// Write an ASCII-armored signature (FILE.asc) instead of binary (FILE.sig)
        #[arg(long)]
        armor: bool,
        /// Signature file to create, or - for stdout [default: FILE.asc or FILE.sig]
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// File to sign, or - for stdin (the signature then goes to stdout)
        file: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Verify a detached signature against a stored key or a certificate file
    Verify {
        /// Label of the expected signer in the vault
        #[arg(long, value_name = "LABEL", conflicts_with = "cert")]
        signer: Option<String>,
        /// Expected signer's public certificate file (needs no vault)
        #[arg(long, value_name = "FILE")]
        cert: Option<PathBuf>,
        /// Detached signature file, or - for stdin
        signature: Option<PathBuf>,
        /// Signed file, or - for stdin [default: SIGNATURE without .asc or .sig]
        file: Option<PathBuf>,
    },
}

fn choose(
    p: &Paths,
    ui: &Ui,
    label: Option<String>,
    arg: &str,
    prompt: &str,
    signing: bool,
) -> Result<String> {
    ui.select(label, arg, prompt, false, || {
        let keys: Vec<_> = gpg::list(p)?
            .into_iter()
            .filter(|k| !signing || k.storage != "public")
            .collect();
        ensure!(
            !keys.is_empty(),
            Exit::not_found(if signing {
                "the vault has no OpenPGP signing keys"
            } else {
                "the vault has no OpenPGP keys"
            })
        );
        Ok(keys
            .iter()
            .map(|k| Choice::new(&k.label, format!("{}  {}", k.fingerprint, k.storage_text())))
            .collect())
    })
}

fn line(out: &mut dyn Write, key: &Info) -> std::io::Result<()> {
    writeln!(
        out,
        "{}\t{}\t{}\t{}\t{}",
        key.label,
        key.fingerprint,
        key.storage_text(),
        key.usage_text(),
        key.expiry_text()
    )
}

fn show(out: &mut dyn Write, key: &Info) -> std::io::Result<()> {
    writeln!(out, "Label:       {}", key.label)?;
    writeln!(out, "Fingerprint: {}", key.fingerprint)?;
    writeln!(out, "Storage:     {}", key.storage_text())?;
    writeln!(out, "Status:      {}", key.usage_text())?;
    writeln!(out, "Expiry:      {}", key.expiry_text())?;
    for uid in &key.user_ids {
        writeln!(out, "User ID:     {}", visible(uid))?;
    }
    for sub in key.subkeys.iter().flatten() {
        let mut notes = vec![if sub.signing { "signing" } else { "other use" }];
        if sub.revoked {
            notes.push("revoked");
        } else if !sub.valid {
            notes.push("not valid now");
        }
        let expiry = sub.expires.as_deref().unwrap_or("no expiry");
        writeln!(
            out,
            "Subkey:      {} ({}; expires {expiry})",
            sub.fingerprint,
            notes.join(", ")
        )?;
    }
    Ok(())
}

fn print_verified(ui: &Ui, verified: &gpg::Verified) -> Result<()> {
    ui.emit(verified, |out| {
        writeln!(
            out,
            "Good signature: {} (primary {})",
            verified.signer, verified.primary
        )
    })
}

/// The signature file and the signed file of `gpg verify`.
fn verify_inputs(
    ui: &Ui,
    signature: Option<PathBuf>,
    file: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf)> {
    let signature = ui.path(signature, "<SIGNATURE>", "Signature file", None)?;
    let stripped = signature
        .extension()
        .filter(|e| *e == "asc" || *e == "sig")
        .map(|_| signature.with_extension(""));
    let file = match file {
        Some(file) => file,
        None if !ui.interactive() && stripped.is_some() => stripped.unwrap(),
        None => ui.path(None, "<FILE>", "Signed file", stripped.as_deref())?,
    };
    Ok((signature, file))
}

/// `gpg verify --cert` runs before the vault paths are even looked up.
pub fn without_vault(command: &GpgCommand, ui: &Ui) -> Option<Result<()>> {
    let GpgCommand::Verify {
        cert: Some(cert),
        signature,
        file,
        ..
    } = command
    else {
        return None;
    };
    Some((|| {
        let (signature, file) = verify_inputs(ui, signature.clone(), file.clone())?;
        print_verified(ui, &gpg::verify_file(cert, &signature, &file)?)
    })())
}

pub fn run(p: &Paths, ui: &Ui, command: GpgCommand) -> Result<()> {
    match command {
        GpgCommand::List => {
            #[derive(Serialize)]
            struct List {
                keys: Vec<Info>,
            }
            let list = List {
                keys: gpg::list(p)?,
            };
            ui.emit(&list, |out| list.keys.iter().try_for_each(|k| line(out, k)))
        }
        GpgCommand::Show { label } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key to show", false)?;
            let key = gpg::show(p, &label)?;
            ui.emit(&key, |out| show(out, &key))
        }
        GpgCommand::Pub { label } => {
            ui.no_json("gpg pub prints an armored certificate; use `gpg show --json`")?;
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key", false)?;
            std::io::stdout()
                .lock()
                .write_all(gpg::public(p, &label)?.as_bytes())?;
            Ok(())
        }
        GpgCommand::Import {
            label,
            file,
            fnox_secret,
            refresh,
        } => {
            let label = ui.require(label, "<LABEL>")?;
            if file.is_none() && fnox_secret.is_none() {
                let arg = if refresh {
                    "<FILE>"
                } else {
                    "<FILE> or --fnox-secret <SECRET>"
                };
                ui.require(None::<()>, arg)?;
            }
            crate::vault::require(p)?;
            let label = match label {
                Some(label) => label,
                None if refresh => choose(p, ui, None, "<LABEL>", "Key to refresh", false)?,
                None => ui.prompt_text("Label for the key", None)?,
            };
            crate::vault::check_label(&label, "GPG")?;
            let info = match (file, fnox_secret) {
                (_, Some(secret)) => gpg::import_fnox(p, &label, &secret)?,
                (file, None) => {
                    let file = ui.path(file, "<FILE>", "Key or certificate file", None)?;
                    let bytes = gpg::read_small(&file)?;
                    if refresh {
                        gpg::refresh(p, &label, &bytes)?
                    } else {
                        gpg::import(p, &label, &bytes)?
                    }
                }
            };
            ui.emit(&info, |out| {
                let verb = if refresh { "Refreshed" } else { "Imported" };
                writeln!(
                    out,
                    "{verb} {} ({}, {})",
                    info.label,
                    info.fingerprint,
                    info.storage_text()
                )
            })
        }
        GpgCommand::Rm { label, yes } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key to remove", false)?;
            let removed = gpg::remove(p, &label, |key| {
                ui.confirm(
                    yes.yes,
                    &format!("remove OpenPGP key {} ({})", key.label, key.fingerprint),
                )
            })?;
            #[derive(Serialize)]
            struct Removed {
                removed: Info,
            }
            let label = removed.label.clone();
            ui.emit(&Removed { removed }, |out| {
                writeln!(out, "Removed OpenPGP key {label}")
            })
        }
        GpgCommand::Sign {
            key,
            armor,
            output,
            file,
            passphrase,
        } => {
            let key = ui.require(key, "--key <LABEL>")?;
            let file = ui.require(file, "<FILE>")?;
            crate::vault::require(p)?;
            let key = choose(p, ui, key, "--key <LABEL>", "Signing key", true)?;
            let file = ui.path(file, "<FILE>", "File to sign", None)?;
            sign(p, ui, &key, armor, output, &file, &passphrase)
        }
        GpgCommand::Verify {
            signer,
            signature,
            file,
            ..
        } => {
            let signer = ui.require(signer, "--signer <LABEL> or --cert <FILE>")?;
            let signer = choose(p, ui, signer, "--signer <LABEL>", "Expected signer", false)?;
            let (signature, file) = verify_inputs(ui, signature, file)?;
            print_verified(ui, &gpg::verify_signer(p, &signer, &signature, &file)?)
        }
    }
}

fn sign(
    p: &Paths,
    ui: &Ui,
    key: &str,
    armor: bool,
    output: Option<PathBuf>,
    file: &Path,
    passphrase: &PassphraseArgs,
) -> Result<()> {
    let to_stdout = output.as_deref().unwrap_or(file) == Path::new("-");
    if to_stdout {
        ui.no_json("the signature goes to stdout; pass -o PATH for a JSON result")?;
    }
    ensure!(
        !(passphrase.passphrase_stdin && file == Path::new("-")),
        Exit::input("the file and the passphrase cannot both come from stdin")
    );
    // A passphrase from stdin or a descriptor can be read once: no retries.
    let mut given = passphrase.given().then(|| passphrase.read());
    let mut ask = || -> Result<Zeroizing<String>> {
        match given.take() {
            Some(read) => read?.ok_or_else(|| anyhow::anyhow!("no passphrase was read")),
            None if passphrase.given() => bail!(Exit::input(
                "the passphrase from --passphrase-stdin or --passphrase-fd did not unlock the key"
            )),
            None => ui.hidden("OpenPGP signing key passphrase: ", PassphraseArgs::FLAGS),
        }
    };
    let mut locked = |err: &anyhow::Error| offer_unlock(p, ui, err);
    let signature = gpg::sign_file(p, key, armor, output, file, &mut ask, &mut locked)?;
    if let Some(path) = &signature.file {
        ui.emit(&signature, |out| {
            writeln!(
                out,
                "Wrote {} (signing key {})",
                path.display(),
                signature.signer
            )
        })?;
    }
    Ok(())
}

/// In a terminal, offers to start and unlock a locked or stopped agent.
pub(crate) fn offer_unlock(p: &Paths, ui: &Ui, err: &anyhow::Error) -> Result<bool> {
    if error::code(err) != Code::Locked || !ui.interactive() {
        return Ok(false);
    }
    let status = agent::status(p)?;
    let question = if status.running {
        "The agent is locked. Unlock it now?"
    } else {
        "The agent is not running. Start and unlock it now?"
    };
    if !ui.offer(question)? {
        return Ok(false);
    }
    if !status.running {
        agent::start(p, agent::CLI_PREFIX, None)?;
    }
    eprintln!("{}", agent::unlock(p)?);
    Ok(true)
}
