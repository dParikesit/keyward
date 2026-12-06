# keyward

Keep OpenSSH configuration, SSH keys, and OpenPGP signing keys in an age-encrypted Git vault.
Use `kw` to manage it; use `ssh`, Git, scp and sftp as usual. Neither Git nor
fnox runs in the SSH connection path.

keyward was called sshp before version 0.2.0. To move an existing sshp setup,
see [Moving from sshp](#moving-from-sshp).

## Install

Install the CLI and agent from the [GitHub releases](https://github.com/dParikesit/keyward/releases)
with [mise](https://mise.jdx.dev/). Prebuilt archives are available for macOS
and Linux (glibc), on Intel/AMD x86-64 and ARM64. No Rust toolchain is needed.

```sh
mise use -g github:dParikesit/keyward@latest
kw --version
```

With mise activated in your shell, `kw` and `kw-agent` are now
on `PATH`. Run `mise upgrade github:dParikesit/keyward` to update. Each pushed
commit gets its own release; commits on other branches are prereleases.

mise's minimum release age can delay `@latest` (24 hours by default). To
install the newest default-branch release immediately, pin its exact version
from [Releases](https://github.com/dParikesit/keyward/releases/latest), omitting
the leading `v`. With the GitHub CLI:

```sh
tag=$(gh release view --repo dParikesit/keyward --json tagName --jq .tagName)
mise use -g "github:dParikesit/keyward@${tag#v}"
```

Runtime requirements: OpenSSH (client and agent), Git, and
[fnox](https://fnox.jdx.dev) (tested with 1.50). Install `age` for `age-keygen`.

| Executable | Role |
| --- | --- |
| `kw` | Vault, keys, Git, configuration management and Ratatui editor |
| `kw-agent` | Standalone user agent and lifecycle commands |

Use stock OpenSSH for SSH, Git, scp and sftp.

## First vault

Keep the age **identity** outside the repository; the public **recipient** may
be shared. Back up the identity separately. For a new identity:

```sh
mkdir -p -m 700 ~/.config/keyward
age-keygen -o ~/.config/keyward/age.txt
kw settings set age-key-file ~/.config/keyward/age.txt
kw vault init --recipient "$(age-keygen -y ~/.config/keyward/age.txt)" --remote <git-url>
```

`KEYWARD_REPO` selects a dedicated vault repository (default
`$XDG_DATA_HOME/keyward/vault`, usually `~/.local/share/keyward/vault`). Omit
`--remote` for local use. Git operations are explicit.

```sh
kw host import ./my-openssh-config
kw                                   # the configuration editor
kw key import work ~/.ssh/my_key
kw host link my-alias --key work
kw settings include                  # preview the required Include
kw settings include --apply          # opt in; prepends the Include to ~/.ssh/config
kw agent start
kw agent unlock
ssh -G my-alias                      # inspect what OpenSSH actually chose
ssh my-alias
kw agent lock
```

Import **copies** the configuration and key. Original plaintext files and
their backups remain yours to manage. Importing your entire existing
`~/.ssh/config` and also keeping it active can evaluate its accumulating
directives twice. Move the portion you intend to manage out of the active
file yourself after verifying the round trip. Don't reimport keyward's own
runtime Include into the managed configuration.

### Protect an existing vault with a passphrase

Protect **the existing age identity**, not `vault.toml`. The recipient stays
the same, so the vault, its Git history and all imported SSH keys stay as they
are. Set `identity` below to your current plaintext identity, then run this
in a terminal to create a protected copy (refuses to overwrite):

```sh
identity="$HOME/.config/keyward/age.txt"
(umask 077; set -C; age -p "$identity" > "$identity.age") &&
  kw settings set age-key-file "$identity.age"
```

Run `kw key list` and verify your existing fingerprints. To try the full
cycle, run `kw agent start`, `kw agent lock`, then `kw agent unlock`.
fnox prompts for the identity passphrase in the terminal. It decrypts the
identity in memory; keyward verifies the recipient and loads the agent without
creating a plaintext identity file. An unattended unlock with a protected
identity fails rather than waiting for a passphrase on stdin.

Once verified, back up the protected identity separately from the vault.
Any remaining plaintext copy of the old identity can still open the vault
without a passphrase. Regular SSH signing and agent lock never require the
passphrase; management commands that reopen the vault can prompt again.

## Commands

`kw` alone opens the configuration editor. Everything else is
`kw NOUN VERB`; `kw NOUN --help` and `kw NOUN VERB --help` describe
every argument and flag.

| Noun | Verbs |
| --- | --- |
| `host` | `list`, `show`, `link`, `unlink`, `import`, `export` |
| `key` | `list`, `show`, `pub`, `import`, `rm` |
| `gpg` | `list`, `show`, `new`, `import`, `rm`, `pub`, `use`, `revoke`, `subkey list\|new\|use\|revoke`, `sign`, `verify` |
| `git` | `setup`, `status`, `reset` |
| `vault` | `init`, `clone`, `status`, `push`, `pull`, `export`, `import` |
| `agent` | `start`, `stop`, `status`, `unlock`, `lock` (also `kw-agent VERB`) |
| `settings` | `show` (the default), `set`, `include` |

`kw migrate` moves an sshp setup to keyward once; see
[Moving from sshp](#moving-from-sshp). It is temporary.

New read-only views: `host show HOST` (its Host blocks and linked keys),
`key show KEY`, `key pub KEY` (only the public key line, for
`authorized_keys`) and `gpg show LABEL`.

Called with GnuPG's options or ssh-keygen's `-Y`, `kw` is git's signing
program instead; see [Git signing](#git-signing).

## Prompts, scripts and JSON

keyward asks for a missing argument, and asks before it replaces or deletes
data, only when stdin and stdout are both a terminal. `--no-input`,
`KEYWARD_NO_INPUT=1` or a `CI` variable (any value but empty, `0` or `false`)
turn prompts off even then. Without prompts:

* a missing required argument fails with exit code 2 and names it;
* replacing or deleting data needs `--yes`: `host import` over a different
  configuration, `vault import` over an existing vault,
  `key import --replace`, `key rm`, `gpg rm`, `gpg revoke`,
  `gpg subkey revoke`, `git setup` and `git reset`. Without it the command
  fails with exit code 2 and changes nothing;
* a key passphrase is the first line of piped stdin (`--passphrase-stdin`)
  or of a descriptor (`--passphrase-fd 3 3<passphrase-file`). A passphrase-protected
  age identity is fnox's prompt: it appears whenever stdin and stderr are a
  terminal, except with `--no-input`, `KEYWARD_NO_INPUT` or `CI`;
* a locked or stopped agent fails with exit code 3, where a terminal session
  offers to start and unlock it.

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Failed (including a declined confirmation) |
| 2 | Missing or invalid input, or a confirmation that needs `--yes` |
| 3 | The agent is locked or not running |
| 4 | Sync conflict: the vault and its remote diverged, the remote is newer, or the working vault has unpublished changes |
| 5 | Not found: no vault, or no such key, host, entry or file |

With `--json`, a command prints exactly one JSON object on stdout. On
failure stdout stays empty and stderr holds
`{"error": {"code": 5, "kind": "not_found", "message": "…"}}`, where `kind`
is `failed`, `input`, `agent_locked`, `conflict` or `not_found`. The schema
is stable: new fields may appear, existing ones keep their names and
meaning. Commands that print a file format (`host export` without
`--install`, `key pub`, `gpg pub`, `vault export -`, `gpg sign` to stdout)
and the editor refuse `--json` with exit code 2.

* **Key**: `label`; `algorithm` (`ssh-ed25519` or `ssh-rsa`); `bits`;
  `fingerprint` (`SHA256:…`); `hosts` (linked aliases); `storage` (`age`,
  `fnox` or `legacy`); `public_key` (the OpenSSH line, without comment).
  Never a secret or a fnox secret name.
* **GPG key**: `label`; `fingerprint` (primary, hex); `storage` (`vault`,
  `fnox` or `public`); `user_ids`; `signing_capable`; `problem` (why the
  certificate is unusable, or null); `expires` (RFC 3339 UTC, or null);
  `signing_key` (the subkey that signs when none is named: the ★ subkey,
  else the newest current signing subkey; null if none); `default` (this
  machine's default key, `gpg use`); `revocation_certificate` (the vault
  keeps one for `gpg revoke`). `gpg show` adds `subkeys`, each with
  `fingerprint`, `valid`, `signing`, `revoked`, `created`, `expires` and
  `star`.
* **Entry**: `entry` (the number `host export --entry` takes); `kind`
  (`global`, `host` or `match`); `label`; `patterns` (the Host arguments as
  written); `shared` (applies to more than one host); `keys` (labels of keys
  linked to one of the patterns). `host show` adds `text`, the entry's source.
* **Agent status**: `running`; `locked`; `identities` (null when locked);
  `auto_lock` (the running policy, e.g. `900s idle`); `socket`; `signers`
  (loaded OpenPGP signing keys: `label`, `signing_key`, `primary`, `stale`,
  true when the vault changed since the agent got its keys); `not_loaded`
  (OpenPGP keys without a loaded signing key: `label`, `primary`,
  `reason`).

| Command | JSON |
| --- | --- |
| `host list` | `{"entries": [Entry]}` |
| `host show` | `{"name", "entries": [Entry], "keys": [Key]}` |
| `host link`, `host unlink` | the Key after the change |
| `host import` | `{"entries"}` (the new number of entries) |
| `host export --install` | `{"file", "include"}` |
| `key list` | `{"keys": [Key]}` |
| `key show`, `key import` | Key |
| `key rm` | `{"removed": Key}` |
| `gpg list` | `{"keys": [GPG key]}` |
| `gpg show`, `gpg import`, `gpg new` | GPG key (`gpg new` with `subkeys`) |
| `gpg rm` | `{"removed": GPG key}` |
| `gpg use` | `{"default", "fingerprint"}` (both null after `--clear`) |
| `gpg revoke` | `{"revoked": GPG key, "certificate"}` (the armored public certificate) |
| `gpg subkey list` | `{"label", "fingerprint", "subkeys"}` |
| `gpg subkey new`, `use`, `revoke` | GPG key, with `subkeys` |
| `gpg sign` (to a file) | `{"file", "signer", "armor", "label", "primary"}` |
| `gpg verify` | `{"signer", "primary"}` |
| `git setup` | see [Git signing](#git-signing) |
| `git status` | `{"agent", "global", "repository", "github"}` |
| `git reset` | `{"scope", "removed", "restored", "kept"}` |
| `vault init` | `{"repository", "recipient", "remote"}` (`remote` only if given) |
| `vault clone` | `{"repository", "remote", "age_key_file"}` |
| `vault status` | `{"repository", "branch", "commit", "upstream", "ahead", "behind", "clean", "changes": [{"path", "status"}]}` |
| `vault push`, `vault pull` | `{"commit"}` |
| `vault export FILE`, `vault import` | `{"file"}`, `{"repository"}` |
| `agent start`, `stop`, `status`, `unlock`, `lock` | Agent status after the command |
| `settings`, `settings set` | `{"file", "age_key_file", "age_key_file_saved", "agent_lock"}` |
| `settings include` | `{"include", "file", "applied"}` |
| `migrate` | `{"applied", "backup", "actions", "kept", "warnings"}` (see [Moving from sshp](#moving-from-sshp)) |

`vault status` is local: `ahead` and `behind` compare with the last fetched
upstream, `commit` and `upstream` are null before the first push, and each
change's `status` is Git's two-letter short code (`??`, ` M`, …).

## How OpenSSH chooses settings

With the recommended Include at the **top** of `~/.ssh/config`, the order is:

1. OpenSSH command-line settings.
2. The included runtime file: identity associations for exact aliases and the
   managed raw OpenSSH text, in its original order.
3. The rest of `~/.ssh/config`.
4. The installed OpenSSH's system configuration and defaults.

Most directives take their first matching value; `IdentityFile`, forwarding
directives, etc. can accumulate. `-i` does **not** erase other identity files.
An intentional managed `Host *`, global setting or `Match` can affect any
matching connection. In the absence of such a setting or an explicit key
assignment, keyward does not set `IdentityAgent` for other hosts and never replaces
`SSH_AUTH_SOCK` in your shell. Place the Include manually at a different global
position if you want different precedence. Relative user-config Include paths
resolve under `~/.ssh` per OpenSSH, **not** beside the vault; include targets
are not automatically copied into Git.

There is no injected `-F`. An explicit `-F file` replaces the normal user config
**and suppresses the system config** as documented by [OpenSSH](https://man.openbsd.org/ssh).
It sees managed entries only if that file includes them. `-F none` bypasses
all configuration files. This also preserves option boundaries for remote
commands, binary streams, signals, exit status and pseudo-terminal handling.

## Local settings

`kw settings` prints the current machine's identity path and lock policy
(and the default OpenPGP key, once `kw gpg use` chose one).
Settings are kept in `$XDG_CONFIG_HOME/keyward/settings.toml` (normally
`~/.config/keyward/settings.toml`), outside the encrypted vault and its Git history.
Set them before or after cloning. `age-key-file` stores only the path; supply
the identity itself separately on every machine. Without a saved path keyward
looks for `$XDG_CONFIG_HOME/fnox/age.txt`. To migrate an existing environment
setting, run `kw settings set age-key-file "$FNOX_AGE_KEY_FILE"` once.

```sh
kw settings set agent-lock 1h
kw agent stop
kw agent start
kw agent status                  # shows the policy actually running
```

* `15m` (default), `1h`, `4h`, `24h`: idle time since unlock or the last
  successful signature. Listing identities does not reset the timer.
* `machine-lock`: revoke keys when the desktop locks. Unlocking the screen
  does not unlock the agent. On macOS this uses the GUI session; on Linux
  it requires a desktop session bus with a freedesktop, GNOME, Cinnamon or
  MATE ScreenSaver service. Screen saver activation can lock the agent early.
  If no supported monitor is available the agent refuses to start in this mode.
  If the Linux locker disconnects, restart the agent once the locker is back.
* `restart`: no idle timer. Keys last for this agent process only; stopping
  it, losing it or rebooting always requires an explicit unlock.

`kw agent lock` works in every mode. Policy changes take effect at the next
agent start; use `--idle-timeout SECONDS` on `agent start` for a one-run override.

## Runtime and trust

Run `kw settings include` to print the actual runtime path. Set an absolute
`KEYWARD_RUNTIME_DIR` to use a different private directory; keep this setting
consistent between management invocations. By default keyward uses `keyward/` under
the private `$XDG_RUNTIME_DIR`, or on macOS the private per-user `$TMPDIR`,
falling back to `~/.keyward/run`. Use a parent controlled by you and a short
path (Unix socket paths have a platform-specific size limit).

The unlocked agent publishes a **plaintext** `managed.conf` and public
identity files in the user-only runtime directory. It never writes decrypted
private keys there. `lock` and `stop` remove the runtime configuration;
the persistent Include then matches no file. A locked vault doesn't turn
its aliases into a denylist: normal user config and DNS still apply.
Choose an in-memory or login-scoped runtime directory if you don't want
runtime config included in backups. Deliberate plaintext exports are separate
and are **not** revoked by agent lock. Two derived public files stay after a
lock, in `$XDG_CONFIG_HOME/keyward`: `openpgp-certs.json` (the vault's
OpenPGP labels and public certificates, written at unlock and by key
changes, for signing and verification without the vault) and
`allowed_signers` (written by `kw git setup` for SSH signing).

Associations tell OpenSSH which public key to offer, using `IdentityAgent`,
`IdentityFile` and `IdentitiesOnly yes`. They are **not destination restrictions**:
a process with access to the unlocked socket can request signatures with any
listed identity. Set `SSH_AUTH_SOCK` to the agent socket only for clients that
should use it as their default. Do not forward that socket to an untrusted
machine. Lock/timeout protects against future signatures, not established
connections, ControlMaster sessions, or access by someone who possesses the
age identity. OpenSSH config can execute programs (e.g. `Match exec`,
`ProxyCommand`); trust the authors of vault contents and included files.

The socket is `agent.sock` beside `managed.conf`; `kw agent start` prints
its path. `kw-agent start --foreground` is suitable for a terminal or service
supervisor. The public agent interface does not accept key additions,
deletions or constraints. A separate same-user control socket handles explicit
management. A watchdog cleans up on daemon death; after a power loss or
simultaneous hard kills, `kw agent status`, `lock`, `stop` or the next `start`
cleans stale runtime files. For noninteractive SSH authentication in scripts
use OpenSSH's normal `-o BatchMode=yes`; signing never prompts.

## Edit and selectively export

`kw` (without a command) opens the editor, which works on the original source. Comments, line endings and even
non-UTF-8 bytes survive import/export; the text editor represents non-UTF-8
bytes with private-use characters. Use ↑/↓ to pick a block,
`e` for common fields, `r` for raw block text, `R` for the whole document,
`n`/`d` to add/remove and `J`/`K` to reorder. Ctrl-S (or F2) stages the form
or raw edit; use it again in the block list to save. Reordering changes
evaluation order. To export from the TUI, select blocks with Space and
press `p` to preview.

```sh
kw host export > backup.conf                 # complete plaintext source
kw host list                                 # numbered entries (source blocks)
kw host show my-alias                        # its Host blocks and linked keys
kw host export --entry 2,5                   # exact preview on stdout
kw host export --entry 2,5 --install         # ~/.ssh/keyward-selected.conf
kw host export --entry 2,5 --install --include
```

`kw host import FILE` replaces the whole configuration; it asks first (or
needs `--yes`) when that would change a non-empty configuration.

The last command also adds an Include to your user config. Inspect the
warnings printed on stderr for omitted global options, wildcard or Match
blocks and Includes. Exported blocks retain source order. The export is an
explicit plaintext copy, not a standalone replica of external dependencies
or the agent's identity associations. Remove its Include and app-owned file
yourself when you no longer want it active.

## Key storage and providers

`kw key list` shows key labels, SHA-256 fingerprints, storage type and
linked hosts; `key show KEY` adds the type and public key, and `key pub KEY`
prints only the public key line. `key import LABEL FILE` copies an Ed25519 or
RSA OpenSSH-format key; a protected file prompts for a passphrase in a
terminal. For automation `--passphrase-stdin` accepts it via a pipe, or
`--passphrase-fd N` from another descriptor. Keep the source until the
independent restore works. `host link HOST… --key KEY` and
`host unlink HOST… --key KEY` change the exact host aliases a key is offered
for; KEY is a label or a full `SHA256:…` fingerprint. `key rm KEY` removes the
record, not the source file or an existing external item.

* **Stored encrypted in Git** (default): the age record includes the SSH key.
  Restore with the ciphertext and its authorized native X25519 age identity.
* **External fnox secret**: the vault contains a logical secret name, public
  key, fingerprint and host associations. fnox owns the provider, item
  reference and authentication. Any provider (including an installed fnox
  plugin) that can return an OpenSSH private key through `fnox get` works.
  Write-only destinations and sign-only hardware keys cannot supply key bytes.

### Use a key from fnox

Configure a [fnox provider](https://fnox.jdx.dev/providers/overview) on your machine
and define a secret such as `WORK_SSH` in its config. The secret must resolve
to the **contents** of an Ed25519 or RSA OpenSSH private key without an SSH
passphrase (`as_file` must be off). Use `env = false` on the secret to keep
fnox shell activation from exporting it. Point keyward at that trusted config:

```sh
export KEYWARD_FNOX_CONFIG="$HOME/.config/keyward/fnox.toml"
kw key import work --fnox-secret WORK_SSH
kw host link work-box --key work
kw agent start
kw agent unlock
```

The default is `$XDG_CONFIG_HOME/keyward/fnox.toml` (usually the path above).
Set `KEYWARD_FNOX_CONFIG` to an absolute path to use an existing config instead.
Set `FNOX_PROFILE` if needed. The management client runs `fnox get` with your
normal provider credentials, imports and plugins. A terminal allows fnox's
authentication prompts; scripts run non-interactively and need credentials
provisioned first. Keep the config outside the synced
vault: a clone must not choose which fnox config your machine executes.

For a writable provider you can provision the secret with fnox itself, e.g.
`fnox --config "$KEYWARD_FNOX_CONFIG" set WORK_SSH --provider my_store --from-file ./id_ed25519`.
For read-only providers, configure a reference to an existing item instead.
Each machine may use a different backend for `WORK_SSH`; registration pins the
public key and unlock rejects a mismatch. The running agent never calls fnox
to sign. Deleting a key from keyward does not change the external item.

### Upgrade from the per-provider CLI

Existing age-stored keys and SSH configuration need no migration. Upgrade all
clients before editing: the first vault edit writes schema v2. To keep a
pre-upgrade snapshot, use `kw vault export backup.toml` before editing.
`kw key list` marks old external keys as
`legacy (needs key import --replace)`. Define each existing item as a secret
in your local fnox config, then run:

```sh
kw key import work --fnox-secret WORK_SSH --replace
```

`--replace` checks the existing fingerprint before changing anything, asks
for confirmation (or `--yes`), and keeps the label and hosts. Repeat for each legacy key before unlocking. This also
works to move an age-stored key to a provider after provisioning the same key
there; it does not remove the key from older encrypted backups or Git history.

`kw vault export backup.toml` creates an encrypted standalone snapshot;
`kw vault import backup.toml` validates it with your age identity before
replacing the working file (asking first, or with `--yes`). Neither command requires Git. Back up provider
items separately. The portable file uses one fixed fnox record name independent
of its contents. The public recipient, ciphertext size, Git author and history
are not secret; host names, labels, public fingerprints, references and keys
are inside the encrypted payload. The portable vault itself always uses age.

## OpenPGP keys and signatures

`kw gpg` makes and keeps OpenPGP keys and produces standard detached
signatures. It does not require a GnuPG keyring or `gpg-agent`. Secret keys
never leave the vault and the agent: there is no export of secret key
material. Programs such as git sign by calling `kw` (see
[Git signing](#git-signing)).

```sh
kw gpg new work --name "Ada Lovelace" --email ada@example.org   # or just kw gpg new, in a terminal
kw agent start
kw agent unlock
kw gpg sign --key work --armor artifact.tar        # creates artifact.tar.asc
kw gpg verify --signer work artifact.tar.asc       # FILE defaults to artifact.tar
kw gpg pub work > work-public.asc                  # for GitHub, keyservers, other machines
```

On another machine, verify with an independently authenticated public
certificate; no vault, age identity, fnox or running agent is needed:

```sh
kw gpg verify --cert work-public.asc artifact.tar.asc artifact.tar
# Or, with that public certificate already imported in GnuPG:
gpg --verify artifact.tar.asc artifact.tar
```

### New keys, subkeys and ★

`kw gpg new` creates a certify-only primary key and one signing subkey,
Ed25519 by default (`--algo rsa4096` for RSA), valid for 2 years by default
(`--expire 1y`, `2y`, `5y` or `never`). In a terminal it asks for the name
and email (defaults from `git config user.name` and `user.email`), the label,
the expiry and whether to add an extra passphrase, then offers the next
steps: set up git signing (`kw git setup`), add the public key to GitHub
(`gh gpg-key add`), or done. Without a terminal, give `LABEL`, `--name` and
`--email`.

The signing subkey is marked ★: it signs for the key. The primary key only
certifies (new subkeys, revocations) and never signs. A revocation
certificate is stored in the vault. Without an extra passphrase (the
default) the vault's age encryption and the agent protect the key; with one
(`--passphrase`, from `--passphrase-stdin` or `--passphrase-fd` without a
terminal) `kw agent unlock` asks for it.

```sh
kw gpg subkey list work            # ★ marks the subkey that signs
kw gpg subkey new work             # a new signing subkey, now ★ (--no-use keeps ★)
kw gpg subkey use work SUBKEY      # move ★ (fingerprint or long key ID)
kw gpg subkey revoke work SUBKEY   # retire a subkey; git still accepts what it signed before
kw gpg subkey revoke work SUBKEY --compromised   # leaked: none of its signatures count
kw gpg use work                    # this machine's default key, for programs that name none
kw gpg revoke work > revoked.asc   # revoke the whole key; publish the printed certificate
```

Subkeys can only be added or revoked for a key whose primary secret key is
in the vault (made by `kw gpg new`, or imported in full). `gpg subkey revoke`
retires a subkey (a soft revocation): it stops signing, and git still
accepts the signatures it made before. With `--compromised` (its secret
leaked or may have) it is a hard revocation instead, and git rejects every
signature it made. `gpg revoke` revokes the whole key
with the stored revocation certificate (or one made from the vault's primary
key), a hard revocation for a lost or compromised key: git then reports
every signature of the key as made by a revoked key. It cannot be undone.
`kw gpg verify` accepts only keys that are valid today. The default key (`gpg use`) is kept in this
machine's `settings.toml` as `default-gpg-key`.

### Which key signs

When a program asks `kw` to sign (`-u` for gpg, `--key` for `kw gpg sign`):

1. The key it names: a kw label, a primary or subkey fingerprint, a long key
   ID, or an email address or user ID (`Name <email>`, as git passes it when
   `user.signingkey` is not set). A fingerprint or key ID ending in `!`
   means exactly that subkey.
2. If it names none: this machine's default (`kw gpg use`), else the only
   signing key there is.
3. Inside the chosen key: the ★ subkey, else the newest valid signing
   subkey. The certify-only primary key of a key made by `kw gpg new` never
   signs.
4. More than one match: kw refuses (exit code 2) and lists the candidates;
   it never guesses.

### How signing works

* **Unlock loads the keys.** `kw agent unlock` loads the current signing
  subkeys of every vault key into the agent. A key with a passphrase asks for
  it when unlocking in a terminal (Enter skips it); without a terminal it is
  skipped with a notice, and `kw gpg sign` in a terminal (or with
  `--passphrase-fd`) can load it later. A fnox secret that cannot be resolved
  is skipped too: GPG problems never block SSH. `kw agent status` lists the
  loaded signing keys and, under `not_loaded`, why others are missing.
* **No prompts, no vault.** Signing needs only the unlocked agent: it never
  decrypts the vault and never prompts, so git can sign. A locked agent fails
  with `keyward agent is locked; run kw agent unlock` (exit code 3).
* **Certificates cached at unlock.** Unlock also writes the public
  certificates of all vault keys to
  `$XDG_CONFIG_HOME/keyward/openpgp-certs.json` (labels and public keys only,
  readable only by you). `kw` chooses the signing key from it, checks every
  signature the agent returns against it before writing anything, and
  verifies signatures with it (for `git log --show-signature`, also while the
  agent is locked).
* **Changes.** `gpg new`, `import`, `rm`, `revoke` and `subkey new|use|revoke`
  update the cache and an unlocked agent at once, without asking again. A
  vault changed elsewhere (`kw vault pull`, `kw vault import`) reaches the
  agent and the cache at the next `kw agent unlock`. A lock file beside the
  cache orders these updates (never while kw prompts); a command that finds
  it busy says it is waiting. If the cache cannot be written, unlock warns and
  SSH still unlocks.
* **Output:** to check the signature, a regular file is read twice; stdin or
  pipe input is buffered in memory, beyond 8 MiB in an unnamed temporary
  file. For binary output omit `--armor`; use `-o PATH` to choose a new
  destination. Input `-` reads stdin and defaults to signature output on
  stdout. A signature file is created atomically with your umask's
  permissions (usually 0644); an existing file is never overwritten. All
  agent lock policies apply, including to an in-progress file stream, and an
  interrupted signature reports the agent's reason.

### Importing keys

```sh
# Select the full fingerprint from gpg --list-secret-keys --with-subkey-fingerprint.
# In Bash or zsh, pass a signing-subkey export directly; stdin stays available
# for a passphrase-protected age identity, and no secret export file is needed.
kw gpg import release <(gpg --armor --export-secret-subkeys "$FINGERPRINT")
```

* **Storage:** `gpg import LABEL FILE` accepts one binary or armored secret
  key or public certificate (up to 1 MiB). A secret import retains its
  original passphrase protection inside the age vault. If your only signing
  key is the primary key, `--export-secret-subkeys` cannot provide it: use a
  signing subkey or explicitly choose to import the full secret key. To keep
  signing material outside Git, store an armored transferable secret key in a
  fnox provider and use `kw gpg import release --fnox-secret RELEASE_GPG_KEY`.
  Restore provider access separately on each machine. A public certificate
  (someone else's key) is used for verification only.
* **Verification and updates:** `kw gpg verify` requires exactly one valid
  signature from the specified certificate or its authorized signing subkey.
  Both must still be valid under current policy. Success reports both
  fingerprints; failure returns nonzero. There is no keyserver lookup.
  `kw gpg import LABEL updated-public.asc --refresh` merges current subkeys
  and revocations without changing the pinned primary fingerprint.
  `kw gpg rm LABEL` removes the record, not an external item or older
  encrypted Git history. `kw gpg list` shows each primary key's expiry in UTC.
* **Compatibility:** SSH-only vaults remain compatible. The first OpenPGP
  record uses schema v3; upgrade other clients before syncing that history.
  A record with a ★ subkey or a stored revocation certificate (keys made or
  changed by this version) cannot be read by older clients. `kw vault push`,
  `clone`, `pull`, `export` and `import` carry GPG records alongside SSH
  identities. After upgrading, restart a running agent (`kw agent stop`, then
  `start`).

## Git signing

Git signs commits and tags by running a signing program. `kw` is that
program: git runs it as `gpg.program` for OpenPGP keys and as
`gpg.ssh.program` for SSH keys, and the keys stay in the vault and the agent.

```sh
kw git setup                 # in a terminal: asks, shows every change, asks before applying
kw git setup --global --sign gpg:work --sign-tags --yes      # without a terminal
kw git setup --repo --sign ssh:laptop --auth laptop --upload --yes
kw git status                # how git signs here and globally, and whether it works
kw git reset --global --yes  # remove what setup set, restoring earlier values
```

In a terminal, `kw git setup` asks: Apply to (all repositories, or this
repository only); Sign commits with (a GPG key, an SSH key, or don't sign);
Sign tags too; Push/pull GitHub with (an SSH key linked to the host
`github.com`, a new Ed25519 key, or leave as is). It then shows exactly what
it will set, checks that `git user.email` is a user ID of the GPG key
(GitHub shows Verified only then), offers to add the public keys to GitHub
with `gh` (`gpg-key add`, `ssh-key add --type signing` or
`--type authentication`), and asks `Apply? [Y/n]`. Afterwards it makes a
test signature the way git does and, for a GitHub key, runs
`ssh -T git@github.com`. Without a terminal, pass `--global` or `--repo`,
`--sign gpg:LABEL|ssh:KEY|none` and `--yes`; `--sign-tags`, `--auth KEY`
and `--upload` are optional. With the agent locked, the settings apply and
the test signature is skipped.

| Setting | OpenPGP | SSH |
| --- | --- | --- |
| `gpg.format` | `openpgp` | `ssh` |
| program | `gpg.program` = `kw` as found on `PATH` (absolute) | `gpg.ssh.program` = the same |
| `user.signingkey` | the primary fingerprint: moving ★ needs no git change | `key::` and the public key |
| `gpg.ssh.allowedSignersFile` | | `$XDG_CONFIG_HOME/keyward/allowed_signers` |
| `commit.gpgsign`, `tag.gpgsign` | `true` (tags if chosen) | `true` (tags if chosen) |

`--sign none` sets `commit.gpgsign` and `tag.gpgsign` to `false`. `--auth`
links the SSH key to `github.com` in the vault and unlinks other keys from
it; `kw agent unlock` loads the change. Setup records what it set in the
same git config file under `[keyward]`, so `kw git reset` removes exactly
that, puts back the values it replaced, and leaves settings you changed
since. Vault links stay (`kw host unlink`).

* **As gpg:** `kw --status-fd=2 -bsau KEY` signs stdin to an armored detached
  signature on stdout with GnuPG's `SIG_CREATED` status line;
  `kw --status-fd=1 --keyid-format=long --verify SIG -` verifies with
  `GOODSIG`, `VALIDSIG` and `TRUST_ULTIMATE` (your keys) or `TRUST_FULLY`
  (public certificates in the vault), or `BADSIG`, `EXPKEYSIG`, `REVKEYSIG`,
  `ERRSIG` and `NO_PUBKEY`: a key that expired since gives `EXPKEYSIG`; a
  revoked one `REVKEYSIG`, unless it was only retired after the signature
  was made. A public certificate you imported is trusted for the user IDs it
  claims (`TRUST_FULLY`): import only certificates you checked, for example
  by fingerprint. `-u`/`--local-user`, `-b`/`--detach-sign`,
  `-s`, `-a`/`--armor` and `-o` are understood; encryption and other gpg
  operations are refused (exit code 2). Verification uses the certificates
  cached at unlock, so `git log --show-signature` works while the agent is
  locked. Errors are printed as `kw: …` with keyward's exit codes.
* **As ssh-keygen:** `kw -Y sign` checks that the agent is unlocked and holds
  the key, then runs ssh-keygen with `SSH_AUTH_SOCK` set to the keyward
  agent; `-Y verify`, `find-principals` and `check-novalidate` run
  ssh-keygen unchanged. Setup adds `EMAIL namespaces="git" KEY` to the
  allowed-signers file for your `git user.email`; reset removes it.
* **Status:** `kw git status` shows, globally and for the current repository,
  the method and key, whether git runs `kw`, whether the agent holds the key,
  whether `git user.email` matches, and, when `gh` is installed and logged
  in, whether GitHub has the public keys; and the SSH key linked to
  `github.com`. With `--json`: `{"agent": {"running", "locked"}, "global":
  Signing, "repository": {"path", "signing": Signing} or null, "github":
  {"key", "fingerprint", "loaded", "on_github"} or null}`, where Signing is
  `{"method" (gpg, ssh, x509 or none), "commits", "tags", "signing_key",
  "key", "fingerprint", "program", "keyward", "managed", "loaded", "email",
  "email_matches", "on_github"}` (`loaded` is null while the agent is locked,
  `on_github` without gh).
* **Setup's JSON:** `{"scope" (global or repository), "repository", "set"
  (each setting and value), "reset" (settings an earlier setup made that this
  one no longer needs), "sign" (gpg, ssh or none), "key", "fingerprint",
  "github_key", "allowed_signers", "email_matches", "uploaded" (gpg,
  ssh_signing, ssh_authentication), "test_signature" and "github_check"
  ({"ok", "skipped", "message"} or null)}`. The test signature is skipped,
  and setup still succeeds, when the agent is locked or not running or does
  not hold the key; a test signature that fails otherwise makes setup exit
  with code 1 (the settings stay applied).

## Synchronization and recovery

```sh
kw vault status
kw vault push
# On another machine: install keyward/fnox, provision the authorized age identity,
# then save its local path during the first clone:
kw vault clone <git-url> --age-key-file ~/.config/keyward/age.txt.age
kw settings include --apply
kw agent start
kw agent unlock
```

For the first clone, use HTTPS with your credential manager, a separate
bootstrap SSH key, or an already-unlocked external agent. The vault cannot
provide the key needed to fetch itself. Provision external provider access
separately on each machine. `kw vault pull` reuses the saved local identity
path; use `kw vault pull --age-key-file PATH` if you moved it. Treat a
divergence as two valuable versions: keep both, export an encrypted backup,
and reconcile deliberately; keyward never force-pushes. For example, leave the
diverged checkout intact, `KEYWARD_REPO=/absolute/new/vault kw vault clone <git-url>`
into a second checkout, then reapply the intended local edits there and push
that fast-forward. Keep the original checkout or backup until you've verified
the result. The sync format is a linear history of regular `vault.toml` files;
it doesn't merge encrypted blobs or accept merge commits. An unlocked agent
represents a snapshot: explicitly lock/unlock after changing or pulling keys
or configuration.

## Moving from sshp

keyward was called sshp before 0.2.0. The commands `sshp` and `sshp-agent`
are now `kw` and `kw-agent`, the `SSHP_*` environment variables are
`KEYWARD_*`, and keyward keeps its files under `keyward` where sshp used
`sshp`. There are no aliases or fallbacks for the old names.

Vaults need no conversion. keyward opens a vault saved by sshp as it is, and
validates a Git history with commits from both: reading never re-encrypts the
vault. The first change keyward saves stores the vault record as
`KEYWARD_VAULT` instead of `SSHP_VAULT`, which sshp cannot read: install
keyward on every machine that shares the vault before you push a change made
with keyward.

To move a machine:

```sh
sshp agent stop                                   # while sshp is still installed
mise use -g "github:dParikesit/keyward@VERSION"   # an exact version, see Install
kw migrate                                        # shows what it would change
kw migrate --yes                                  # or answer y when it asks in a terminal
kw agent start
kw agent unlock
mise unuse -g github:dParikesit/sshp              # remove sshp
```

Also change what starts or names sshp outside its files, before you remove
it: a launchd or systemd service that runs `sshp-agent start --foreground`
(stop it first, or it starts the agent again), lines in shell startup files
such as `sshp agent start` or an `SSH_AUTH_SOCK` that points into sshp's
runtime directory, and scripts that call `sshp`. `kw migrate` warns when
`SSH_AUTH_SOCK` names sshp's agent socket.

`kw migrate` is a one-time command, and temporary: a later release removes
it. It moves what sshp kept at its default locations to keyward's:

| sshp | keyward |
| --- | --- |
| `$XDG_DATA_HOME/sshp/vault` (usually `~/.local/share/sshp/vault`) with its Git repository | `$XDG_DATA_HOME/keyward/vault`, or `KEYWARD_REPO` |
| `settings.toml` and `fnox.toml` in `$XDG_CONFIG_HOME/sshp` (usually `~/.config/sshp`) | the same files in `$XDG_CONFIG_HOME/keyward` |
| `~/.ssh/sshp-selected.conf` | `~/.ssh/keyward-selected.conf`, with keyward's first line |
| Includes of sshp's runtime `managed.conf` and of `sshp-selected.conf` in `~/.ssh/config` | the same lines naming keyward's files; every other byte and the file's mode stay |

It removes sshp's lock files (`vault.sshp.lock`, `.settings.lock`,
`~/.ssh/.sshp-config.lock` and `~/.ssh/.sshp-selected.lock`), its agent
runtime directories (`$XDG_RUNTIME_DIR/sshp`, on macOS `$TMPDIR/sshp`,
`~/.sshp/run` and `$SSHP_RUNTIME_DIR`, wherever they exist; a stopped agent
leaves only `daemon.lock` there), and then the directories this leaves empty.
An Include of sshp's `managed.conf` in one of them then names keyward's in the
same place (`$TMPDIR/keyward`, `~/.keyward/run`, …), or keyward's runtime
directory for `SSHP_RUNTIME_DIR` and whenever `KEYWARD_RUNTIME_DIR` is set.
If keyward's Include already comes earlier, for every host, sshp's line goes
instead; if it comes later, sshp's line is rewritten and a warning names the
duplicate.

Settings keep their content, including the `age-key-file` path: your age
identity stays where it is, also in `~/.config/sshp`. Move it later if you
like, then run `kw settings set age-key-file NEW-PATH`.

Before changing anything, `kw migrate` copies everything it changes into a new
private directory `migration-backup-<UTC time>` in `$XDG_DATA_HOME/keyward`,
each file under its absolute path with its permissions, and compares every
copy byte for byte with its original. It never decrypts the vault and changes
no other file. To go back, put the copies where they were (for example
`cp -Rp "$backup$HOME/.ssh/config" ~/.ssh/config`) and remove keyward's
moved files. Once keyward works, delete the backup: it holds plaintext copies
of `~/.ssh/config`, the selected export and `fnox.toml`.

Without `--yes` it shows the plan; in a terminal it then asks, otherwise (and
with `--dry-run`) it changes nothing and exits 0. It refuses and changes
nothing (exit code 1) while an sshp agent or another sshp command runs (it
holds one of sshp's lock files), when keyward's vault, settings, fnox config
or selected export already exist, when a move would cross file systems, and
when sshp's vault is not a real directory (sshp required one too). If it
stops part way, run it again: it finishes what is left, and once nothing is
left it reports `Nothing to migrate`.

It warns about what it leaves to you: a set `SSHP_*` variable (with
`SSHP_REPO`, set `KEYWARD_REPO` to keep that vault where it is), an
`SSH_AUTH_SOCK` for sshp's agent, a `~/.ssh/config` that is a symlink or that
others can write, and a line that names an sshp file but is not a plain
Include. With `--json` it prints
`{"applied", "backup", "actions", "kept", "warnings"}`. Each action has
`action` (`move`, `edit` or `remove`) and `what`; a move has `from` and `to`,
an edit `file`, `line`, `from` and `to` (null when the line goes because
keyward's Include comes earlier), and a removal `path`.

Rename the variables wherever you set them:

| sshp | keyward |
| --- | --- |
| `SSHP_REPO` | `KEYWARD_REPO` |
| `SSHP_RUNTIME_DIR` | `KEYWARD_RUNTIME_DIR` |
| `SSHP_FNOX_CONFIG` | `KEYWARD_FNOX_CONFIG` |
| `SSHP_FNOX_BIN` | `KEYWARD_FNOX_BIN` |
| `SSHP_NO_INPUT` | `KEYWARD_NO_INPUT` |

sshp's flat command names, from before its noun commands, do not exist in
keyward either:

| sshp | keyward |
| --- | --- |
| `sshp tui` | `kw` |
| `sshp init`, `clone`, `status`, `push`, `pull` | `kw vault init`, `clone`, `status`, `push`, `pull` |
| `sshp install-config [--apply]` | `kw settings include [--apply]` |
| `sshp config import`, `list`, `export` | `kw host import`, `list`, `export` |
| `sshp key associate KEY HOST…` | `kw host link HOST… --key KEY` |
| `sshp key disassociate KEY HOST…` | `kw host unlink HOST… --key KEY` |
| `sshp key add LABEL --fnox-secret S` | `kw key import LABEL --fnox-secret S` |
| `sshp key relink LABEL --fnox-secret S` | `kw key import LABEL --fnox-secret S --replace` |
| `sshp key delete LABEL` | `kw key rm LABEL` |
| `sshp gpg add LABEL --fnox-secret S` | `kw gpg import LABEL --fnox-secret S` |
| `sshp gpg refresh LABEL FILE` | `kw gpg import LABEL FILE --refresh` |
| `sshp gpg delete LABEL` | `kw gpg rm LABEL` |
| `sshp gpg export-public LABEL` | `kw gpg pub LABEL` |

If you still use the `sshp-ssh` wrapper of early sshp, remove any `ssh`
alias/symlink, Git SSH override, or `-S` option that points to it. Keep your
managed Include; it works with stock OpenSSH.

## Verification

```sh
cargo test --locked          # includes tests/cli.rs: prompts in a PTY, --json, exit codes
cargo build --locked
python3 tests/acceptance.py
python3 tests/openpgp.py     # requires gpg and gpgconf; uses throwaway keyrings
```

`tests/migrate.rs` runs `kw migrate` on an sshp layout in a throwaway home.
`tests/gpg_git.rs` drives `kw gpg new`, subkeys, key choice, `kw git setup`,
`status` and `reset` in a pseudo-terminal and with flags, and signs and
verifies real git commits and tags with OpenPGP and SSH keys, in a throwaway
home with stub `gh` and `ssh` (it needs a real fnox binary: set
`KEYWARD_TEST_FNOX` for a shim). With `KEYWARD_TEST_TRANSCRIPTS=DIR` it saves
each terminal session there.

The acceptance runner uses throwaway keys, repositories, client homes and a
loopback-only `sshd` on a high port. It uses `-F` with the temporary users'
real config files: OpenSSH resolves `~/.ssh/config` using the login account,
not an overridden `HOME`. No changes to your own `.ssh` are necessary.
On Linux, the server needs its distribution's privilege-separation directory
(often `/run/sshd`) and an account permitted to log in. If `fnox` is installed
through a home-dependent version-manager shim, set `KEYWARD_TEST_FNOX` to the
real installed executable; similarly, `KEYWARD_TEST_AGE_KEYGEN` selects
`age-keygen`. `--agent-only` skips tests requiring a server.

`bash tests/secret-service.sh` additionally exercises `fnox set` and `get` with
a private Linux keyring and stock `ssh-add -T`. The main suite resolves one
secret name across two machines using different fnox providers, tests missing
and changed keys, and migrates a v1 external key without a personal account.
