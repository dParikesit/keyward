//! `kw gpg`: OpenPGP keys, detached signatures and their verification.
use super::{Yes, visible};
use crate::{
    Paths, agent,
    error::{self, Code, Exit},
    gpg::{self, Algorithm, Expiry, Info, KeyType},
    ui::{Choice, PassphraseArgs, Ui},
};
use anyhow::{Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum GpgCommand {
    /// List OpenPGP keys: fingerprint, storage, signing capability and expiry
    List,
    /// Show one OpenPGP key: user IDs, subkeys (★ signs), storage and validity
    Show {
        /// Label of the key
        label: Option<String>,
    },
    /// Create a key in the vault: a certify-only primary key and a ★ signing subkey
    #[command(long_about = NEW_ABOUT)]
    New {
        /// Label for the key: letters, digits, '-', '_' or '.'
        label: Option<String>,
        /// Your name, for the user ID [asked in a terminal; default: git config user.name]
        #[arg(long)]
        name: Option<String>,
        /// Your email address, for the user ID; GitHub shows a commit as Verified only if it
        /// matches the commit's email [default in a terminal: git config user.email]
        #[arg(long)]
        email: Option<String>,
        /// How long the key is valid [default: 2y; asked in a terminal]
        #[arg(long, value_name = "WHEN")]
        expire: Option<Expiry>,
        /// Key type of the primary key and the signing subkey
        #[arg(long = "type", value_name = "TYPE", default_value = "ed25519")]
        kind: KeyType,
        /// RSA key size, 2048, 3072 or 4096 [default: 4096]
        #[arg(long, value_name = "N")]
        bits: Option<usize>,
        /// Protect the secret keys with an extra passphrase (asked at each kw agent unlock)
        #[arg(long, conflicts_with = "no_passphrase")]
        passphrase: bool,
        /// No extra passphrase: the encrypted vault and the agent protect the key (the
        /// default without a terminal)
        #[arg(long, conflicts_with_all = ["passphrase_stdin", "passphrase_fd"])]
        no_passphrase: bool,
        #[command(flatten)]
        input: PassphraseArgs,
    },
    /// Store an OpenPGP key or certificate, or refresh a stored public certificate
    #[command(
        long_about = "Store an OpenPGP key or certificate, or refresh a stored public \
certificate.

FILE holds one binary or armored secret key or public certificate (up to 1 MiB). A secret key \
keeps its passphrase protection inside the encrypted vault. To keep signing material out of Git, \
store an armored secret key in a fnox secret and pass --fnox-secret instead.

With --refresh, FILE is an updated public certificate of the key already stored as LABEL: new \
subkeys, expiry and revocations are merged; the primary fingerprint must match.

An unlocked agent gets the key right away (a key with a passphrase at the next kw agent unlock \
in a terminal)."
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
    /// Set this machine's default signing key, for programs that name no key
    #[command(
        long_about = "Set this machine's default signing key, for programs that name \
no key.

When a program asks kw to sign without naming a key (no -u, no --key), this key signs. The \
setting is kept in this machine's settings.toml, not in the vault."
    )]
    Use {
        /// Label of the key
        #[arg(conflicts_with = "clear")]
        label: Option<String>,
        /// Remove the default instead
        #[arg(long)]
        clear: bool,
    },
    /// Revoke the whole key with its stored revocation certificate; prints the updated certificate
    #[command(
        long_about = "Revoke the whole key with the revocation certificate kept in the \
vault, and print the updated public certificate.

Publish the printed certificate wherever the key is known (for GitHub, add it again). Without a \
stored revocation certificate, one is made from the vault's primary key, if the vault has it. \
This cannot be undone."
    )]
    Revoke {
        /// Label of the key
        label: Option<String>,
        #[command(flatten)]
        yes: Yes,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Signing subkeys of a key: list, add, mark ★, revoke
    Subkey {
        #[command(subcommand)]
        command: SubkeyCommand,
    },
    /// Make a detached signature with the agent
    #[command(long_about = "Make a detached signature with the agent.

The agent must be unlocked; in a terminal kw offers to start and unlock it. --key names the key \
by label, fingerprint (with a trailing ! for exactly that subkey), long key ID or email; without \
it, this machine's default key (kw gpg use) signs, or the only key there is. Inside the key, its \
★ subkey signs.

A key with a passphrase is loaded at kw agent unlock in a terminal; if it was skipped, kw asks \
for its passphrase here (in a terminal, or from --passphrase-fd). The signature is checked \
against the certificate cached at unlock before it is written. An existing file is never \
replaced.")]
    Sign {
        /// Signing key: label, fingerprint, long key ID or email [default: kw gpg use]
        #[arg(long, value_name = "KEY")]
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

const NEW_ABOUT: &str = "\
Create a key in the vault: a certify-only primary key and a signing subkey, marked ★.

The ★ subkey signs; the primary key only certifies (new subkeys, revocations). A revocation \
certificate is kept in the vault for kw gpg revoke. No secret key ever leaves the vault and the \
agent: programs such as git sign by calling kw (kw git setup).

In a terminal kw asks for the name and email (defaults from git config), the label, the expiry \
and whether to add an extra passphrase, then offers the next steps. Without a terminal, give \
LABEL, --name and --email; an extra passphrase (--passphrase) then comes from \
--passphrase-stdin or --passphrase-fd.";

#[derive(Subcommand)]
pub enum SubkeyCommand {
    /// List a key's subkeys; ★ marks the one that signs
    List {
        /// Label of the key
        label: Option<String>,
    },
    /// Add a signing subkey (needs the primary key in the vault); it becomes ★ unless --no-use
    New {
        /// Label of the key
        label: Option<String>,
        /// Key type of the new subkey
        #[arg(long = "type", value_name = "TYPE", default_value = "ed25519")]
        kind: KeyType,
        /// RSA key size, 2048, 3072 or 4096 [default: 4096]
        #[arg(long, value_name = "N")]
        bits: Option<usize>,
        /// How long the new subkey is valid (never beyond the primary key)
        #[arg(long, value_name = "WHEN", default_value = "2y")]
        expire: Expiry,
        /// Keep the current ★ subkey signing
        #[arg(long)]
        no_use: bool,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Mark a signing subkey ★: it signs for the key from now on
    Use {
        /// Label of the key
        label: Option<String>,
        /// The subkey: fingerprint or long key ID
        subkey: Option<String>,
    },
    /// Retire a subkey: it stops signing; git still accepts what it signed before
    Revoke {
        /// Label of the key
        label: Option<String>,
        /// The subkey: fingerprint or long key ID
        subkey: Option<String>,
        /// Its secret key leaked or may have: no signature it ever made is good any more
        #[arg(long)]
        compromised: bool,
        #[command(flatten)]
        yes: Yes,
        #[command(flatten)]
        passphrase: PassphraseArgs,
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
        "{}\t{}\t{}\t{}\t{}{}",
        key.label,
        key.fingerprint,
        key.storage_text(),
        key.usage_text(),
        key.expiry_text(),
        if key.default { "\tdefault" } else { "" }
    )
}

pub(crate) fn subkey_line(out: &mut dyn Write, sub: &gpg::Subkey) -> std::io::Result<()> {
    let mut notes = vec![if sub.signing { "signing" } else { "other use" }];
    if sub.revoked {
        notes.push("revoked");
    } else if !sub.valid {
        notes.push("not valid now");
    }
    let expiry = sub.expires.as_deref().unwrap_or("no expiry");
    writeln!(
        out,
        "{} {} ({}; created {}; expires {expiry})",
        if sub.star { "★" } else { " " },
        sub.fingerprint,
        notes.join(", "),
        sub.created
    )
}

fn show(out: &mut dyn Write, key: &Info) -> std::io::Result<()> {
    writeln!(out, "Label:       {}", key.label)?;
    writeln!(out, "Fingerprint: {}", key.fingerprint)?;
    writeln!(out, "Storage:     {}", key.storage_text())?;
    writeln!(out, "Status:      {}", key.usage_text())?;
    writeln!(out, "Expiry:      {}", key.expiry_text())?;
    if let Some(signer) = &key.signing_key {
        writeln!(out, "Signs with:  {signer}")?;
    }
    if key.default {
        writeln!(out, "Default:     yes (kw gpg use)")?;
    }
    for uid in &key.user_ids {
        writeln!(out, "User ID:     {}", visible(uid))?;
    }
    for sub in key.subkeys.iter().flatten() {
        write!(out, "Subkey:    ")?;
        subkey_line(out, sub)?;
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
        GpgCommand::New {
            label,
            name,
            email,
            expire,
            kind,
            bits,
            passphrase,
            no_passphrase,
            input,
        } => new(
            p,
            ui,
            New {
                label,
                name,
                email,
                expire,
                // Checked before anything is asked.
                algorithm: Algorithm::new(kind, bits)?,
                passphrase: passphrase || input.given(),
                no_passphrase,
                input,
            },
        ),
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
        GpgCommand::Use { label, clear } => {
            let label = if clear {
                None
            } else {
                Some(choose(
                    p,
                    ui,
                    label,
                    "<LABEL> or --clear",
                    "Default signing key",
                    true,
                )?)
            };
            let info = gpg::set_default(p, label.as_deref())?;
            #[derive(Serialize)]
            struct Default<'a> {
                default: Option<&'a str>,
                fingerprint: Option<&'a str>,
            }
            let shown = Default {
                default: info.as_ref().map(|k| k.label.as_str()),
                fingerprint: info.as_ref().map(|k| k.fingerprint.as_str()),
            };
            ui.emit(&shown, |out| match &info {
                Some(key) => writeln!(
                    out,
                    "{} ({}) now signs when a program names no key",
                    key.label, key.fingerprint
                ),
                None => writeln!(out, "No default signing key on this machine"),
            })
        }
        GpgCommand::Revoke {
            label,
            yes,
            passphrase,
        } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key to revoke", false)?;
            let mut ask = asker(ui, &passphrase, "OpenPGP primary key passphrase: ");
            let revoked = gpg::revoke(p, &label, &mut ask, |key| {
                ui.confirm(yes.yes, &revoke_action(key))
            })?;
            #[derive(Serialize)]
            struct Revoked<'a> {
                revoked: &'a Info,
                certificate: &'a str,
            }
            ui.emit(
                &Revoked {
                    revoked: &revoked.info,
                    certificate: &revoked.certificate,
                },
                |out| {
                    eprintln!(
                        "Revoked OpenPGP key {}. Publish this updated certificate where the key \
                         is known (on GitHub: delete the key, then add this one):",
                        revoked.info.label
                    );
                    out.write_all(revoked.certificate.as_bytes())
                },
            )
        }
        GpgCommand::Subkey { command } => subkey(p, ui, command),
        GpgCommand::Sign {
            key,
            armor,
            output,
            file,
            passphrase,
        } => {
            let file = ui.require(file, "<FILE>")?;
            crate::vault::require(p)?;
            let file = ui.path(file, "<FILE>", "File to sign", None)?;
            sign(p, ui, key, armor, output, &file, &passphrase)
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

/// A passphrase source: the descriptor or stdin named by `given` (one
/// attempt), else a hidden prompt in a terminal (a few attempts).
fn asker<'a>(
    ui: &'a Ui,
    given: &'a PassphraseArgs,
    prompt: &'a str,
) -> impl FnMut(usize) -> Result<Option<Zeroizing<String>>> + 'a {
    move |attempt| {
        if given.given() {
            if attempt > 1 {
                bail!(Exit::input(
                    "the passphrase from --passphrase-stdin or --passphrase-fd did not unlock the \
                     key"
                ));
            }
            return Ok(Some(
                given
                    .read()?
                    .ok_or_else(|| anyhow::anyhow!("no passphrase was read"))?,
            ));
        }
        Ok(Some(ui.hidden(prompt, PassphraseArgs::FLAGS)?))
    }
}

struct New {
    label: Option<String>,
    name: Option<String>,
    email: Option<String>,
    expire: Option<Expiry>,
    algorithm: Algorithm,
    passphrase: bool,
    no_passphrase: bool,
    input: PassphraseArgs,
}

pub(crate) fn git_config(key: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--get", key])
        .output()
        .ok()?;
    let value = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (out.status.success() && !value.is_empty()).then_some(value)
}

/// A label suggested by an email address: its local part.
pub(crate) fn label_from(email: &str, taken: &[String]) -> Option<String> {
    let local = email.split('@').next()?;
    let label: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_start_matches(['-', '_', '.']).to_owned();
    (crate::vault::valid_label(&label) && !taken.contains(&label)).then_some(label)
}

fn new(p: &Paths, ui: &Ui, args: New) -> Result<()> {
    let label = ui.require(args.label, "<LABEL>")?;
    let name = ui.require(args.name, "--name <NAME>")?;
    let email = ui.require(args.email, "--email <EMAIL>")?;
    if let Some(label) = &label {
        crate::vault::check_label(label, "GPG")?;
    }
    crate::vault::require(p)?;
    // Values from flags are used as given; a terminal asks for the rest.
    let interactive = ui.interactive();
    let name = match name {
        Some(name) => name,
        None => ui.prompt_text("Name", git_config("user.name").as_deref())?,
    };
    let email = match email {
        Some(email) => email,
        None => ui.prompt_text("Email", git_config("user.email").as_deref())?,
    };
    gpg::user_id(&name, &email)?;
    let label = match label {
        Some(label) => label,
        None => {
            let taken: Vec<_> = gpg::list(p)?.into_iter().map(|k| k.label).collect();
            let label = ui.prompt_text("Label", label_from(&email, &taken).as_deref())?;
            crate::vault::check_label(&label, "GPG")?;
            label
        }
    };
    let expire = match args.expire {
        Some(expire) => expire,
        None if interactive => loop {
            let answer = ui.prompt_text("Expires (1y, 2y, 5y or never)", Some("2y"))?;
            match <Expiry as clap::ValueEnum>::from_str(&answer, true) {
                Ok(expire) => break expire,
                Err(_) => eprintln!("Answer 1y, 2y, 5y or never."),
            }
        },
        None => Expiry::default(),
    };
    let set_passphrase = if args.passphrase || args.no_passphrase || !interactive {
        args.passphrase
    } else {
        ui.prompt_select(
            "Extra passphrase",
            false,
            &[
                Choice::new("none", "None (the vault and agent protect it)"),
                Choice::new("set", "Set one (asked at each kw agent unlock)"),
            ],
        )? == "set"
    };
    let passphrase = if set_passphrase {
        Some(if args.input.given() {
            let phrase = args.input.read()?.unwrap_or_default();
            ensure!(!phrase.is_empty(), Exit::input("the passphrase is empty"));
            phrase
        } else {
            new_passphrase(ui)?
        })
    } else {
        None
    };
    let info = gpg::generate(
        p,
        &gpg::NewKey {
            label: &label,
            name: &name,
            email: &email,
            expiry: expire,
            algorithm: args.algorithm,
            passphrase: passphrase.as_deref().map(String::as_str),
        },
    )?;
    drop(passphrase);
    ui.emit(&info, |out| write!(out, "{}", created(&info)))?;
    if interactive && !ui.json() {
        next_steps(p, ui, &info)?;
    }
    Ok(())
}

/// What `kw gpg new` reports.
pub(crate) fn created(info: &Info) -> String {
    let mut text = format!("Created OpenPGP key {}\n", info.label);
    text.push_str(&format!(
        "  Primary:   {} (certifies only)\n",
        info.fingerprint
    ));
    if let Some(signer) = &info.signing_key {
        text.push_str(&format!("  ★ Signing: {signer}\n"));
    }
    text.push_str(&format!(
        "  User ID:   {}\n",
        visible(&info.user_ids.join(", "))
    ));
    text.push_str(&format!("  Expiry:    {}\n", info.expiry_text()));
    text.push_str(&format!(
        "  A revocation certificate is kept in the vault (kw gpg revoke {}).\n",
        info.label
    ));
    text
}

/// What `kw gpg subkey …` asks before revoking a subkey.
pub(crate) fn subkey_revoke_action(label: &str, fingerprint: &str, compromised: bool) -> String {
    if compromised {
        format!(
            "revoke subkey {fingerprint} of {label} as compromised; git will reject every \
             signature it made"
        )
    } else {
        format!("revoke subkey {fingerprint} of {label}")
    }
}

/// What `kw gpg revoke` asks first.
pub(crate) fn revoke_action(key: &Info) -> String {
    format!(
        "revoke OpenPGP key {} ({}) for good; this cannot be undone",
        key.label, key.fingerprint
    )
}

fn new_passphrase(ui: &Ui) -> Result<Zeroizing<String>> {
    loop {
        let first = ui.hidden(
            "New passphrase for the OpenPGP key: ",
            PassphraseArgs::FLAGS,
        )?;
        if first.is_empty() {
            eprintln!("The passphrase is empty; enter one, or choose None.");
            continue;
        }
        let again = ui.hidden("Repeat the passphrase: ", PassphraseArgs::FLAGS)?;
        if *first == *again {
            return Ok(first);
        }
        eprintln!("The passphrases differ; try again.");
    }
}

/// After `kw gpg new` in a terminal: set up git signing, upload to GitHub.
fn next_steps(p: &Paths, ui: &Ui, info: &Info) -> Result<()> {
    let mut choices = vec![
        Choice::new("git", "Set up git signing (kw git setup)"),
        Choice::new("github", "Add the public key to GitHub (gh gpg-key add)"),
        Choice::new("done", "Done"),
    ];
    loop {
        match ui.prompt_select("Next step", false, &choices)?.as_str() {
            "git" => {
                super::git::setup(
                    p,
                    ui,
                    super::git::SetupArgs {
                        sign: Some(format!("gpg:{}", info.label)),
                        ..Default::default()
                    },
                )?;
                choices.retain(|c| c.value != "git");
            }
            "github" => {
                match super::git::upload_gpg(&info.label, &gpg::public(p, &info.label)?) {
                    Ok(message) => eprintln!("{message}"),
                    Err(e) => eprintln!("Could not add the key to GitHub: {e:#}"),
                }
                choices.retain(|c| c.value != "github");
            }
            _ => return Ok(()),
        }
    }
}

fn subkey(p: &Paths, ui: &Ui, command: SubkeyCommand) -> Result<()> {
    // What happened, then the key's subkeys (★ marks the one that signs).
    let summary = |out: &mut dyn Write, what: &str, key: &Info| -> std::io::Result<()> {
        writeln!(out, "{what}")?;
        writeln!(out, "Subkeys of {}:", key.label)?;
        for sub in key.subkeys.iter().flatten() {
            subkey_line(out, sub)?;
        }
        Ok(())
    };
    match command {
        SubkeyCommand::List { label } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key", false)?;
            let key = gpg::show(p, &label)?;
            #[derive(Serialize)]
            struct List<'a> {
                label: &'a str,
                fingerprint: &'a str,
                subkeys: &'a [gpg::Subkey],
            }
            let subkeys = key.subkeys.as_deref().unwrap_or_default();
            ui.emit(
                &List {
                    label: &key.label,
                    fingerprint: &key.fingerprint,
                    subkeys,
                },
                |out| subkeys.iter().try_for_each(|s| subkey_line(out, s)),
            )
        }
        SubkeyCommand::New {
            label,
            kind,
            bits,
            expire,
            no_use,
            passphrase,
        } => {
            let algorithm = Algorithm::new(kind, bits)?;
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key", true)?;
            let mut ask = asker(ui, &passphrase, "OpenPGP primary key passphrase: ");
            let added = gpg::subkey_new(p, &label, algorithm, expire, no_use, &mut ask)?;
            ui.emit(&added.info, |out| {
                let star = if no_use {
                    ""
                } else {
                    "; it is ★ and signs now"
                };
                summary(
                    out,
                    &format!(
                        "Added signing subkey {} to {label}{star}",
                        added.fingerprint
                    ),
                    &added.info,
                )
            })
        }
        SubkeyCommand::Use { label, subkey } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key", true)?;
            let subkey = pick_subkey(p, ui, &label, subkey, true)?;
            let key = gpg::subkey_use(p, &label, &subkey)?;
            ui.emit(&key, |out| {
                let star = key.signing_key.as_deref().unwrap_or_default();
                summary(out, &format!("★ is now {star}: it signs for {label}"), &key)
            })
        }
        SubkeyCommand::Revoke {
            label,
            subkey,
            compromised,
            yes,
            passphrase,
        } => {
            let label = choose(p, ui, label, "<LABEL>", "OpenPGP key", true)?;
            let subkey = pick_subkey(p, ui, &label, subkey, false)?;
            let mut ask = asker(ui, &passphrase, "OpenPGP primary key passphrase: ");
            let key = gpg::subkey_revoke(p, &label, &subkey, compromised, &mut ask, |fp| {
                ui.confirm(yes.yes, &subkey_revoke_action(&label, fp, compromised))
            })?;
            ui.emit(&key, |out| {
                summary(out, &format!("Revoked subkey {subkey} of {label}"), &key)
            })
        }
    }
}

/// A subkey argument, or a choice among the key's subkeys that can sign
/// (`signing`) or are not revoked yet.
fn pick_subkey(
    p: &Paths,
    ui: &Ui,
    label: &str,
    subkey: Option<String>,
    signing: bool,
) -> Result<String> {
    ui.select(subkey, "<SUBKEY>", "Subkey", false, || {
        let key = gpg::show(p, label)?;
        let choices: Vec<_> = key
            .subkeys
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                if signing {
                    s.valid && s.signing
                } else {
                    !s.revoked
                }
            })
            .map(|s| {
                let star = if s.star { "★ " } else { "" };
                let expiry = s.expires.unwrap_or_else(|| "no expiry".into());
                Choice::new(
                    s.fingerprint,
                    format!("{star}created {}, expires {expiry}", s.created),
                )
            })
            .collect();
        ensure!(
            !choices.is_empty(),
            Exit::not_found(format!("OpenPGP key {label} has no such subkeys"))
        );
        Ok(choices)
    })
}

fn sign(
    p: &Paths,
    ui: &Ui,
    key: Option<String>,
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
    let dst = gpg::signature_path(file, armor, output)?;
    // The agent first: its unlock caches the certificates keys are chosen from.
    if let Err(e) = agent_ready(p) {
        if !offer_unlock(p, ui, &e)? {
            return Err(e);
        }
        agent_ready(p)?;
    }
    let chosen = match gpg::choose(key.as_deref()) {
        Err(e) if key.is_none() && ui.interactive() && error::code(&e) == Code::Input => {
            let label = choose(p, ui, None, "--key <KEY>", "Signing key", true)?;
            gpg::choose(Some(&label))?
        }
        chosen => chosen?,
    };
    if let Some(reason) = gpg::agent_holds(p, &chosen)? {
        if !(ui.interactive() || passphrase.given()) {
            bail!(Exit::locked(format!(
                "{reason}; in a terminal kw gpg sign can load it, or run kw agent unlock"
            )));
        }
        let mut ask = asker(ui, passphrase, "OpenPGP signing key passphrase: ");
        gpg::load_into_agent(p, &chosen, &mut ask)?;
    }
    let signature = gpg::agent_signature(p, &chosen, gpg::Signed::open(file)?)
        .map_err(|e| e.context(format!("no signature written for {}", chosen.label)))?;
    let bytes = if armor {
        gpg::armored(&signature)?
    } else {
        signature
    };
    gpg::write_signature(&dst, &bytes)?;
    if dst != Path::new("-") {
        let made = gpg::Signature {
            file: Some(dst.clone()),
            signer: chosen.signer.to_hex(),
            armor,
            label: chosen.label.clone(),
            primary: chosen.cert.fingerprint().to_hex(),
        };
        ui.emit(&made, |out| {
            writeln!(out, "Wrote {} (signing key {})", dst.display(), made.signer)
        })?;
    }
    Ok(())
}

/// Fails with exit code 3 unless the agent runs and is unlocked.
pub(crate) fn agent_ready(p: &Paths) -> Result<()> {
    let status = agent::status(p)?;
    ensure!(
        status.running,
        Exit::locked("keyward agent is not running; run kw agent start, then kw agent unlock")
    );
    ensure!(
        !status.locked,
        Exit::locked("keyward agent is locked; run kw agent unlock")
    );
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
