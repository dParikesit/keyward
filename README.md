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

Run `kw vault init` in a terminal. It asks:

1. **Age key**: create a new one, or use an existing key file. A new key is
   an X25519 age identity encrypted with a passphrase you choose, like
   `age -p`, written with mode 0600 to `~/.config/keyward/age.txt.age`. Its
   path is saved in settings. The vault always needs the key file and its
   passphrase.
2. **Sync to GitHub**: create a public repository `<you>/keyward-vault` with
   the [GitHub CLI](https://cli.github.com) (`gh`), use an existing Git URL,
   or not now. If Git asks for a password when you push over HTTPS, run
   `gh auth setup-git` once.
3. Then it reminds you to keep a copy of the age key file and its
   passphrase outside the vault (without them nobody can open the vault, not
   even from GitHub), and offers to import `~/.ssh/config` and to add the
   Include for the agent's runtime config.

Keep the age **identity** outside the repository; the public **recipient** may
be shared. Without a terminal, every answer is a flag:

```sh
kw vault init --new-age-key --passphrase-fd 3 --github keyward-vault --yes 3<passphrase-file
kw vault init --age-key-file ~/.config/keyward/age.txt --remote <git-url>
kw vault init --recipient age1… --remote <git-url>   # key set up separately
```

`--new-age-key` takes the passphrase from `--passphrase-stdin` or
`--passphrase-fd`; `--age-key-file PATH` names where to create it, or
without `--new-age-key` an existing key file (a passphrase-protected one
needs its passphrase too, or `--recipient`). `--github NAME` creates a public
repository with `gh` and needs `--yes`. On an existing vault, `init` keeps
its age key: it only adds Git and the remote, and refuses a different key
(exit code 2; move the vault to another key with `kw vault rekey`).

`KEYWARD_REPO` selects a dedicated vault repository (default
`$XDG_DATA_HOME/keyward/vault`, usually `~/.local/share/keyward/vault`). Omit
the remote for local use. Git operations are explicit.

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
| `gpg` | `list`, `show`, `import`, `rm`, `pub`, `sign`, `verify` |
| `vault` | `init`, `clone`, `status`, `push`, `pull`, `export`, `import`, `rekey` |
| `agent` | `start`, `stop`, `status`, `unlock`, `lock` (also `kw-agent VERB`) |
| `settings` | `show` (the default), `set`, `include` |

`kw migrate` moves an sshp setup to keyward once; see
[Moving from sshp](#moving-from-sshp). It is temporary.

New read-only views: `host show HOST` (its Host blocks and linked keys),
`key show KEY`, `key pub KEY` (only the public key line, for
`authorized_keys`) and `gpg show LABEL`.

## Prompts, scripts and JSON

keyward asks for a missing argument, and asks before it replaces or deletes
data, only when stdin and stdout are both a terminal. `--no-input`,
`KEYWARD_NO_INPUT=1` or a `CI` variable (any value but empty, `0` or `false`)
turn prompts off even then. Without prompts:

* a missing required argument fails with exit code 2 and names it;
* replacing, publishing or deleting data needs `--yes`: `host import` over a
  different configuration, `vault import` over an existing vault,
  `vault push`, `vault rekey`, `vault export --plaintext`,
  `vault init --github`, `key import --replace`, `key rm` and `gpg rm`.
  Without it the command fails with exit code 2 and changes nothing;
* a conflict while merging a pull needs `--prefer mine` or
  `--prefer theirs`; without it `vault pull` fails with exit code 4 and
  changes nothing. A push over a remote version without this vault's sync
  key also needs `--replace-unverified`;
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
| 4 | Sync conflict: the remote holds a version this machine has not merged, a pull found conflicting changes, or the remote's revision is older than one this machine has seen (a rollback) |
| 5 | Not found: no vault, or no such key, host, entry or file |

With `--json`, a command prints exactly one JSON object on stdout. On
failure stdout stays empty and stderr holds
`{"error": {"code": 5, "kind": "not_found", "message": "…"}}`, where `kind`
is `failed`, `input`, `agent_locked`, `conflict` or `not_found`. The schema
is stable: new fields may appear, existing ones keep their names and
meaning. Commands that print a file format (`host export` without
`--install`, `key pub`, `gpg pub`, `vault export -`,
`vault export --plaintext` to stdout, `gpg sign` to stdout) and the editor
refuse `--json` with exit code 2.

* **Key**: `label`; `algorithm` (`ssh-ed25519` or `ssh-rsa`); `bits`;
  `fingerprint` (`SHA256:…`); `hosts` (linked aliases); `storage` (`age`,
  `fnox` or `legacy`); `public_key` (the OpenSSH line, without comment).
  Never a secret or a fnox secret name.
* **GPG key**: `label`; `fingerprint` (primary, hex); `storage` (`vault`,
  `fnox` or `public`); `user_ids`; `signing_capable`; `problem` (why the
  certificate is unusable, or null); `expires` (RFC 3339 UTC, or null).
  `gpg show` adds `subkeys`, each with `fingerprint`, `valid`, `signing`,
  `revoked`, `created` and `expires`.
* **Entry**: `entry` (the number `host export --entry` takes); `kind`
  (`global`, `host` or `match`); `label`; `patterns` (the Host arguments as
  written); `shared` (applies to more than one host); `keys` (labels of keys
  linked to one of the patterns). `host show` adds `text`, the entry's source.
* **Agent status**: `running`; `locked`; `identities` (null when locked);
  `auto_lock` (the running policy, e.g. `900s idle`); `socket`; `signers`
  (loaded OpenPGP keys: `label`, `signing_key`, `primary`, `stale`).
* **Change**: `change` (`+` added, `-` removed, `~` changed); `kind`
  (`global`, `host`, `match`, `key`, `gpg`, `provider`, `order` for the
  order of the SSH config entries, or `recipient` for another age key);
  `name` (the Host or Match arguments, the label, or the new recipient);
  `fields` (what changed inside a changed entry, e.g. `["Port"]` or
  `["hosts"]`).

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
| `gpg show`, `gpg import` | GPG key |
| `gpg rm` | `{"removed": GPG key}` |
| `gpg sign` (to a file) | `{"file", "signer", "armor"}` |
| `gpg verify` | `{"signer", "primary"}` |
| `vault init` | `{"repository", "recipient", "remote", "age_key_file", "created_age_key", "revision"}` (`remote` and `age_key_file` only if set) |
| `vault clone` | `{"repository", "remote", "age_key_file", "revision", "commit"}` |
| `vault status` | `{"repository", "branch", "commit", "upstream", "ahead", "behind", "clean", "changes": [{"path", "status"}], "revision", "synced_revision", "seen_revision", "unpushed": [Change], "remote", "agent"}` |
| `vault push` | `{"commit", "revision", "replaced", "pushed", "changes": [Change]}` |
| `vault pull` | `{"result", "commit", "revision", "remote_revision", "changes": [Change], "unpushed"}` |
| `vault export FILE` | `{"file"}`; with `--plaintext`: `{"file", "plaintext", "secrets_revealed"}` |
| `vault import` | `{"repository", "file", "revision", "replaced", "changes": [Change]}` |
| `vault rekey` | `{"recipient", "previous", "revision", "age_key_file", "created_age_key"}` |
| `agent start`, `stop`, `status`, `unlock`, `lock` | Agent status after the command |
| `settings`, `settings set` | `{"file", "age_key_file", "age_key_file_saved", "agent_lock"}` |
| `settings include` | `{"include", "file", "applied"}` |
| `migrate` | `{"applied", "backup", "actions", "kept", "warnings"}` (see [Moving from sshp](#moving-from-sshp)) |

In `vault status`, `revision` is the working vault's, `synced_revision` the
one this machine last pushed or pulled (null before), `seen_revision` the
highest one it has seen on the remote, and `unpushed` what the working vault
changes compared with the last synced version (every entry, before the first
sync). `remote` is null without a remote, else `{"url", "state", "revision",
"commit", "error"}` (`url` without credentials): `state` is `synced` (it
holds the version this machine last synced), `newer` (pull it), `older` (a
rollback, see below), `unverified` (a version without this vault's sync key,
see below), `empty` (no vault yet) or `unknown` (with `--offline`, which never
contacts it, or with `error` when it could not be read, e.g. after a rekey
elsewhere). `agent` is the agent status. The Git
fields stay Git's view: `ahead` and `behind` compare with the last fetched
upstream, `commit` and `upstream` are null before the first push, and each
change's `status` is Git's two-letter short code (`??`, ` M`, …). `vault pull`
reports `result` as `up-to-date`, `updated` or `merged`.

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

`kw settings` prints the current machine's identity path and lock policy.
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
and are **not** revoked by agent lock.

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
`kw vault import backup.toml` validates it with your age identity, shows
which entries it adds (`+`), removes (`-`) or changes (`~`) compared with
the working vault, and replaces the working file with it as it is (asking
first, or with `--yes`). Neither command requires Git. Back up provider
items separately.

`kw vault export --plaintext [FILE]` prints the vault decrypted, as TOML
for reading: its revision, the SSH configuration, every key with type,
fingerprint, hosts and public key, and every GPG key with fingerprints and
subkeys. Private keys appear as `(hidden; add --reveal-secrets)` unless you
add `--reveal-secrets`. It asks first in a terminal, otherwise needs
`--yes`. A FILE is created new with mode 0600 and never inside the vault's
repository. keyward cannot import a plaintext export.

The portable file uses one fixed fnox record name independent of its
contents. The public recipient is not secret, nor are the commit time and
the neutral author `keyward` of the remote's only commit. Host names,
labels, public fingerprints, references and keys are inside the encrypted
payload, which is padded to a multiple of 64 KiB: the ciphertext's size shows
only which 64 KiB step the vault fills, not how many hosts or keys it holds.
The portable vault itself always uses age.

## OpenPGP: import, sign and verify

`kw gpg` produces standard detached signatures. It does not require a GnuPG
keyring or `gpg-agent`; the `gpg` commands below show how to interchange keys
with an existing GnuPG installation.

```sh
# Select the full fingerprint from gpg --list-secret-keys --with-subkey-fingerprint.
# In Bash or zsh, pass a signing-subkey export directly; stdin stays available
# for a passphrase-protected age identity, and no secret export file is needed.
kw gpg import release <(gpg --armor --export-secret-subkeys "$FINGERPRINT")
kw gpg list
kw gpg show release
kw agent start
kw agent unlock
kw gpg sign --key release --armor artifact.tar       # creates artifact.tar.asc
kw gpg verify --signer release artifact.tar.asc      # FILE defaults to artifact.tar
kw gpg pub release > release-public.asc
```

On another machine, verify with an independently authenticated public
certificate; no vault, age identity, fnox or running agent is needed:

```sh
kw gpg verify --cert release-public.asc artifact.tar.asc artifact.tar
# Or, with that public certificate already imported in GnuPG:
gpg --verify artifact.tar.asc artifact.tar
```

* **Storage:** `gpg import LABEL FILE` accepts one binary or armored secret
  key or public certificate (up to 1 MiB). A secret import retains its
  original passphrase protection inside the age vault. If your only signing
  key is the primary key, `--export-secret-subkeys` cannot provide it: use a
  signing subkey or explicitly choose to import the full secret key. To keep
  signing material outside Git, store an armored transferable secret key in a
  fnox provider and use `kw gpg import release --fnox-secret RELEASE_GPG_KEY`.
  Restore provider access separately on each machine.
* **Signing:** `agent unlock` records the primary fingerprint the vault pins
  for each signing label, without resolving the key: SSH unlock doesn't
  require the GPG provider or GPG passphrase. On first use the CLI loads only
  the selected signing key into the agent; a protected key prompts in the
  management client's terminal (three attempts), or comes from
  `--passphrase-fd N` (one attempt). No prompt holds a connection
  to the agent open, so take as long as you need. The agent refuses a key whose
  primary fingerprint differs from the one pinned at unlock: after adding or
  replacing a GPG key, run `kw agent unlock` again. Subsequent signatures
  reuse the loaded key until lock, agent restart, or a vault change;
  `kw agent status` lists the loaded signers by fingerprint. All agent lock
  policies apply, including to an in-progress file stream, and an interrupted
  signature reports the agent's reason. A signature fails, rather than
  waiting, if a vault edit or sync holds the repository for over 10 seconds.
* **Output:** before writing anything, the CLI opens the vault and checks the
  agent's signature against the certificate the vault pins for the label (a
  passphrase-protected age identity therefore prompts for each signature). To
  check it, a regular file is read twice; stdin or pipe input is buffered in
  memory, beyond 8 MiB in an unnamed temporary file. For binary output omit
  `--armor`; use `-o PATH` to choose a new destination. Input `-` reads stdin
  and defaults to signature output on stdout. A signature file is created
  atomically with your umask's permissions (usually 0644); an existing file is
  never overwritten. `kw gpg list` shows each primary key's expiry in UTC.
* **Verification and updates:** verification requires exactly one valid
  signature from the specified certificate or its authorized signing subkey.
  Both must still be valid under current policy. Success reports both
  fingerprints; failure returns nonzero. There is no keyserver lookup.
  `kw gpg import LABEL updated-public.asc --refresh` merges current subkeys
  and revocations without changing the pinned primary fingerprint.
  `kw gpg rm LABEL` removes the record, not an external item or older
  encrypted Git history.
* **Compatibility:** SSH-only vaults remain compatible. The first OpenPGP
  record uses schema v3; upgrade other clients before syncing that history.
  `kw vault push`, `clone`, `pull`, `export` and `import` carry GPG
  records alongside SSH identities. After upgrading, restart a running agent
  (`kw agent stop`, then `start`) before unlocking a vault with GPG keys.

## Synchronization and recovery

```sh
kw vault status                  # revision, unpushed changes, the remote's revision, the agent
kw vault push                    # shows what it replaces, then asks (or --yes)
# On another machine: install keyward/fnox and copy the age key file, then:
kw vault clone https://github.com/<you>/keyward-vault    # asks for the key file
kw vault pull                    # merges unpushed changes into a newer version
```

**The remote keeps only the latest version.** Every push replaces the
remote branch with a single commit of `vault.toml`, by the author and
committer `keyward <keyward@users.noreply.invalid>`, dated in UTC, with the
message "Update encrypted vault". A push first fetches the remote's tip and
checks it: normally it must hold the version this machine last pushed or
pulled, else push refuses (exit code 4: run `kw vault pull` first). The push
is then forced only with a lease on that fetched tip, so a version that
arrives meanwhile is never replaced (exit code 4 again). In a terminal it
shows what it changes and asks:

```text
Replace GitHub v13 with v14:
  + host vps
  + key vps
  ~ host bastion (Port)
Push? [Y/n]
```

The first push to a remote with older history (from keyward before this
version, or a vault published with plain Git) warns that it replaces that
history with one commit. Older versions may stay reachable by their commit
hash on GitHub, and in existing clones and forks: rotate a key you no longer
want in an old version. A vault never pushed before needs nothing; its first
push publishes one commit, whatever its local history.

**Revisions, rollbacks and forgeries.** Every save increments a revision
counter inside the encrypted payload (`v14`). This machine remembers the
highest revision it has seen and the version it last pushed or pulled (its
ciphertext, so it can be decrypted later), in a state file beside the
repository that is never pushed (`vault.keyward-sync.toml` next to the
default vault). A pull or clone refuses a remote revision older than one
this machine has seen (exit code 4): someone rolled the remote back.
`kw vault push` then restores the newest version, as a new revision; changes
someone made on top of the rolled-back version are not merged, and show in
its list as removed or changed. If you restored an older version on
purpose, delete the state file first. A push always publishes a revision
above every one this machine has seen, also after `kw vault import` of an
older backup.

The age recipient is public, so anyone who can push to the repository can
encrypt a vault of their own to it, with any revision and contents (a
`ProxyCommand`, say). Every vault therefore also carries a random sync key
inside its encryption, the same in all its versions until a rekey; only
holders of the age key can read it. This machine keeps a digest of it in the
state file: a pull or clone refuses a remote version without that key (exit
code 4), and status reports it as `unverified`. `kw vault push` replaces such
a version only with `--replace-unverified` (or a `y` in a terminal), since it
may also be another vault encrypted to the same key. A machine without state
for the vault, such as a first clone, cannot tell and trusts the first key it
sees; a machine that only ever saw versions without a key takes the first one
with a key as the vault. Vaults saved before sync keys get one at their next
save.

**Merging.** When the remote holds a newer version and this machine has
unpushed changes, `kw vault pull` merges them entry by entry: the SSH
configuration's global settings and each Host or Match block by its header,
SSH keys and GPG keys by label. The base is the version this machine last
synced. Changes to different entries merge on their own, in the remote's
order with your new entries after the ones they followed. When both sides
changed the same entry, a terminal asks:

```text
conflict: host bastion  Port 2222 (yours) vs 2223 (theirs)
Keep:
   1) yours   keep this machine's version
   2) theirs  keep the remote's version
   3) edit    edit both versions in your editor
```

`edit` opens both versions of a configuration block in `$VISUAL` or
`$EDITOR` (keys and GPG records offer only yours or theirs). Without a
terminal, `--prefer mine` or `--prefer theirs` settles every conflict;
without it the pull fails with exit code 4, lists the conflicts and changes
nothing. A merge saves a new revision above both sides ("✓ Merged as v16.
Run `kw vault push` to publish it."). Without local changes a pull simply
installs the remote's version.

**Clone and keys.** A clone fetches and validates only the latest version,
so a public repository clones over HTTPS without a login (the SSH keys stay
locked in the vault). It needs this machine's copy of the age key file: one
shared key opens the vault on every machine. In a terminal, clone asks for
the key file, then offers the Include and to start and unlock the agent.
`kw vault pull` reuses the saved key path; use `--age-key-file PATH` if you
moved it. `clone` and `pull` save that path only once it opened the vault.
Sync accepts `https`, `ssh`, `git` and local remotes, not plain `http`.
Provision external provider access separately on each machine.

`kw vault rekey` re-encrypts the vault to another age key, as a new
revision: create one (`--new-age-key`, protected with a passphrase) or use
an existing key file (`--age-key-file PATH`). The current key must still open
the vault; the new key's path is saved in settings, and this machine's copy
of the last synced version moves to the new key too. A rekey also chooses a
new sync key; the new version keeps the old one as its previous key, which
only holders of the new age key can read, so machines that knew the old one
follow the rekey. After `kw vault push`, every other machine needs the new
key file: without local changes, `kw vault pull --age-key-file PATH` takes
the new version (with the old key, pull and push explain that the remote was
rekeyed, exit code 4). A machine with unpushed changes runs
`kw vault rekey --age-key-file PATH` first (its current key still opens
them), then `kw vault pull` merges as usual. A machine that missed two
rekeys must delete its state file and pull again. Rekey on one machine at a
time.

The old key still opens older copies: backups, clones, and old versions
GitHub may keep reachable by hash. If it leaked, rekey at once and pull on
every machine soon after: until a machine has followed the rekey, whoever
holds the old key can still make it accept a version of their own (they can
read the old sync key from old copies); once it has, they cannot.

The format is still a single regular `vault.toml` per commit; history is
never merged or published. An unlocked agent represents a snapshot:
explicitly lock/unlock after changing or pulling keys or configuration.

**Compatibility.** The first save by this version adds the revision counter
and the sync key to the encrypted record. Older keyward versions cannot open
such a vault: upgrade every machine before you push from an upgraded one.

## Moving from sshp

keyward was called sshp before 0.2.0. The commands `sshp` and `sshp-agent`
are now `kw` and `kw-agent`, the `SSHP_*` environment variables are
`KEYWARD_*`, and keyward keeps its files under `keyward` where sshp used
`sshp`. There are no aliases or fallbacks for the old names.

Vaults need no conversion. keyward opens a vault saved by sshp as it is, and
syncs with a remote that has commits from both: reading never re-encrypts the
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
cargo test --locked          # includes tests/cli.rs: prompts in a PTY, --json, exit codes,
                             # and tests/vault.rs: each vault flow in a PTY and without one
cargo build --locked
python3 tests/acceptance.py
python3 tests/openpgp.py     # requires gpg and gpgconf; uses throwaway keyrings
```

`tests/migrate.rs` runs `kw migrate` on an sshp layout in a throwaway home.
`tests/vault.rs` gives every machine a throwaway HOME, serves
`https://github.com/tester/…` from local bare repositories through a Git
`insteadOf` (any other remote URL leads nowhere) and replaces `gh` with a
stub; it needs a real fnox executable (`KEYWARD_TEST_FNOX` for a shim). Set
`KEYWARD_TRANSCRIPTS=DIR` to keep every terminal session it drives.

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
