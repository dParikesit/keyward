# sshp

Keep OpenSSH configuration, SSH keys, and OpenPGP signing keys in an age-encrypted Git vault.
Use `sshp` to manage it; use `ssh`, Git, scp and sftp as usual. Neither Git nor
fnox runs in the SSH connection path.

## Install

Install the CLI and agent from the [GitHub releases](https://github.com/dParikesit/sshp/releases)
with [mise](https://mise.jdx.dev/). Prebuilt archives are available for macOS
and Linux (glibc), on Intel/AMD x86-64 and ARM64. No Rust toolchain is needed.

```sh
mise use -g github:dParikesit/sshp@latest
sshp --version
```

With mise activated in your shell, `sshp` and `sshp-agent` are now
on `PATH`. Run `mise upgrade github:dParikesit/sshp` to update. Each pushed
commit gets its own release; commits on other branches are prereleases.

mise's minimum release age can delay `@latest` (24 hours by default). To
install the newest default-branch release immediately, pin its exact version
from [Releases](https://github.com/dParikesit/sshp/releases/latest), omitting
the leading `v`. With the GitHub CLI:

```sh
tag=$(gh release view --repo dParikesit/sshp --json tagName --jq .tagName)
mise use -g "github:dParikesit/sshp@${tag#v}"
```

Runtime requirements: OpenSSH (client and agent), Git, and
[fnox](https://fnox.jdx.dev) (tested with 1.50). Install `age` for `age-keygen`.

| Executable | Role |
| --- | --- |
| `sshp` | Vault, keys, Git, configuration management and Ratatui editor |
| `sshp-agent` | Standalone user agent and lifecycle commands |

Use stock OpenSSH for SSH, Git, scp and sftp. If upgrading from `sshp-ssh`,
remove any `ssh` alias/symlink, Git SSH override, or `-S` option that points
to the old wrapper. Keep your managed Include; it works with stock OpenSSH.

## First vault

Keep the age **identity** outside the repository; the public **recipient** may
be shared. Back up the identity separately. For a new identity:

```sh
mkdir -p -m 700 ~/.config/sshp
age-keygen -o ~/.config/sshp/age.txt
sshp settings set age-key-file ~/.config/sshp/age.txt
sshp vault init --recipient "$(age-keygen -y ~/.config/sshp/age.txt)" --remote <git-url>
```

`SSHP_REPO` selects a dedicated vault repository (default
`$XDG_DATA_HOME/sshp/vault`, usually `~/.local/share/sshp/vault`). Omit
`--remote` for local use. Git operations are explicit.

```sh
sshp host import ./my-openssh-config
sshp                                 # the configuration editor
sshp key import work ~/.ssh/my_key
sshp host link my-alias --key work
sshp settings include                # preview the required Include
sshp settings include --apply        # opt in; prepends the Include to ~/.ssh/config
sshp agent start
sshp agent unlock
ssh -G my-alias                      # inspect what OpenSSH actually chose
ssh my-alias
sshp agent lock
```

Import **copies** the configuration and key. Original plaintext files and
their backups remain yours to manage. Importing your entire existing
`~/.ssh/config` and also keeping it active can evaluate its accumulating
directives twice. Move the portion you intend to manage out of the active
file yourself after verifying the round trip. Don't reimport sshp's own
runtime Include into the managed configuration.

### Protect an existing vault with a passphrase

Protect **the existing age identity**, not `vault.toml`. The recipient stays
the same, so the vault, its Git history and all imported SSH keys stay as they
are. Set `identity` below to your current plaintext identity, then run this
in a terminal to create a protected copy (refuses to overwrite):

```sh
identity="$HOME/.config/sshp/age.txt"
(umask 077; set -C; age -p "$identity" > "$identity.age") &&
  sshp settings set age-key-file "$identity.age"
```

Run `sshp key list` and verify your existing fingerprints. To try the full
cycle, run `sshp agent start`, `sshp agent lock`, then `sshp agent unlock`.
fnox prompts for the identity passphrase in the terminal. It decrypts the
identity in memory; sshp verifies the recipient and loads the agent without
creating a plaintext identity file. An unattended unlock with a protected
identity fails rather than waiting for a passphrase on stdin.

Once verified, back up the protected identity separately from the vault.
Any remaining plaintext copy of the old identity can still open the vault
without a passphrase. Regular SSH signing and agent lock never require the
passphrase; management commands that reopen the vault can prompt again.

## Commands

`sshp` alone opens the configuration editor. Everything else is
`sshp NOUN VERB`; `sshp NOUN --help` and `sshp NOUN VERB --help` describe
every argument and flag.

| Noun | Verbs |
| --- | --- |
| `host` | `list`, `show`, `link`, `unlink`, `import`, `export` |
| `key` | `list`, `show`, `pub`, `import`, `rm` |
| `gpg` | `list`, `show`, `import`, `rm`, `pub`, `sign`, `verify` |
| `vault` | `init`, `clone`, `status`, `push`, `pull`, `export`, `import` |
| `agent` | `start`, `stop`, `status`, `unlock`, `lock` (also `sshp-agent VERB`) |
| `settings` | `show` (the default), `set`, `include` |

The earlier flat command names were removed, without aliases:

| Before | Now |
| --- | --- |
| `sshp tui` | `sshp` |
| `sshp init`, `clone`, `status`, `push`, `pull` | `sshp vault init`, `clone`, `status`, `push`, `pull` |
| `sshp install-config [--apply]` | `sshp settings include [--apply]` |
| `sshp config import`, `list`, `export` | `sshp host import`, `list`, `export` |
| `sshp key associate KEY HOST…` | `sshp host link HOST… --key KEY` |
| `sshp key disassociate KEY HOST…` | `sshp host unlink HOST… --key KEY` |
| `sshp key add LABEL --fnox-secret S` | `sshp key import LABEL --fnox-secret S` |
| `sshp key relink LABEL --fnox-secret S` | `sshp key import LABEL --fnox-secret S --replace` |
| `sshp key delete LABEL` | `sshp key rm LABEL` |
| `sshp gpg add LABEL --fnox-secret S` | `sshp gpg import LABEL --fnox-secret S` |
| `sshp gpg refresh LABEL FILE` | `sshp gpg import LABEL FILE --refresh` |
| `sshp gpg delete LABEL` | `sshp gpg rm LABEL` |
| `sshp gpg export-public LABEL` | `sshp gpg pub LABEL` |

New read-only views: `host show HOST` (its Host blocks and linked keys),
`key show KEY`, `key pub KEY` (only the public key line, for
`authorized_keys`) and `gpg show LABEL`.

## Prompts, scripts and JSON

sshp asks for a missing argument, and asks before it replaces or deletes
data, only when stdin and stdout are both a terminal. `--no-input`,
`SSHP_NO_INPUT=1` or a `CI` variable (any value but empty, `0` or `false`)
turn prompts off even then. Without prompts:

* a missing required argument fails with exit code 2 and names it;
* replacing or deleting data needs `--yes`: `host import` over a different
  configuration, `vault import` over an existing vault,
  `key import --replace`, `key rm` and `gpg rm`. Without it the command fails
  with exit code 2 and changes nothing;
* a key passphrase is the first line of piped stdin (`--passphrase-stdin`)
  or of a descriptor (`--passphrase-fd 3 3<passphrase-file`). A passphrase-protected
  age identity is fnox's prompt: it appears whenever stdin and stderr are a
  terminal, except with `--no-input`, `SSHP_NO_INPUT` or `CI`;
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
| `vault init` | `{"repository", "recipient", "remote"}` (`remote` only if given) |
| `vault clone` | `{"repository", "remote", "age_key_file"}` |
| `vault status` | `{"repository", "branch", "commit", "upstream", "ahead", "behind", "clean", "changes": [{"path", "status"}]}` |
| `vault push`, `vault pull` | `{"commit"}` |
| `vault export FILE`, `vault import` | `{"file"}`, `{"repository"}` |
| `agent start`, `stop`, `status`, `unlock`, `lock` | Agent status after the command |
| `settings`, `settings set` | `{"file", "age_key_file", "age_key_file_saved", "agent_lock"}` |
| `settings include` | `{"include", "file", "applied"}` |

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
assignment, sshp does not set `IdentityAgent` for other hosts and never replaces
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

`sshp settings` prints the current machine's identity path and lock policy.
Settings are kept in `$XDG_CONFIG_HOME/sshp/settings.toml` (normally
`~/.config/sshp/settings.toml`), outside the encrypted vault and its Git history.
Set them before or after cloning. `age-key-file` stores only the path; supply
the identity itself separately on every machine. Without a saved path sshp
looks for `$XDG_CONFIG_HOME/fnox/age.txt`. To migrate an existing environment
setting, run `sshp settings set age-key-file "$FNOX_AGE_KEY_FILE"` once.

```sh
sshp settings set agent-lock 1h
sshp agent stop
sshp agent start
sshp agent status                  # shows the policy actually running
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

`sshp agent lock` works in every mode. Policy changes take effect at the next
agent start; use `--idle-timeout SECONDS` on `agent start` for a one-run override.

## Runtime and trust

Run `sshp settings include` to print the actual runtime path. Set an absolute
`SSHP_RUNTIME_DIR` to use a different private directory; keep this setting
consistent between management invocations. By default sshp uses `sshp/` under
the private `$XDG_RUNTIME_DIR`, or on macOS the private per-user `$TMPDIR`,
falling back to `~/.sshp/run`. Use a parent controlled by you and a short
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

The socket is `agent.sock` beside `managed.conf`; `sshp agent start` prints
its path. `sshp-agent start --foreground` is suitable for a terminal or service
supervisor. The public agent interface does not accept key additions,
deletions or constraints. A separate same-user control socket handles explicit
management. A watchdog cleans up on daemon death; after a power loss or
simultaneous hard kills, `sshp agent status`, `lock`, `stop` or the next `start`
cleans stale runtime files. For noninteractive SSH authentication in scripts
use OpenSSH's normal `-o BatchMode=yes`; signing never prompts.

## Edit and selectively export

`sshp` (without a command) opens the editor, which works on the original source. Comments, line endings and even
non-UTF-8 bytes survive import/export; the text editor represents non-UTF-8
bytes with private-use characters. Use ↑/↓ to pick a block,
`e` for common fields, `r` for raw block text, `R` for the whole document,
`n`/`d` to add/remove and `J`/`K` to reorder. Ctrl-S (or F2) stages the form
or raw edit; use it again in the block list to save. Reordering changes
evaluation order. To export from the TUI, select blocks with Space and
press `p` to preview.

```sh
sshp host export > backup.conf                 # complete plaintext source
sshp host list                                 # numbered entries (source blocks)
sshp host show my-alias                        # its Host blocks and linked keys
sshp host export --entry 2,5                   # exact preview on stdout
sshp host export --entry 2,5 --install         # ~/.ssh/sshp-selected.conf
sshp host export --entry 2,5 --install --include
```

`sshp host import FILE` replaces the whole configuration; it asks first (or
needs `--yes`) when that would change a non-empty configuration.

The last command also adds an Include to your user config. Inspect the
warnings printed on stderr for omitted global options, wildcard or Match
blocks and Includes. Exported blocks retain source order. The export is an
explicit plaintext copy, not a standalone replica of external dependencies
or the agent's identity associations. Remove its Include and app-owned file
yourself when you no longer want it active.

## Key storage and providers

`sshp key list` shows key labels, SHA-256 fingerprints, storage type and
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
fnox shell activation from exporting it. Point sshp at that trusted config:

```sh
export SSHP_FNOX_CONFIG="$HOME/.config/sshp/fnox.toml"
sshp key import work --fnox-secret WORK_SSH
sshp host link work-box --key work
sshp agent start
sshp agent unlock
```

The default is `$XDG_CONFIG_HOME/sshp/fnox.toml` (usually the path above).
Set `SSHP_FNOX_CONFIG` to an absolute path to use an existing config instead.
Set `FNOX_PROFILE` if needed. The management client runs `fnox get` with your
normal provider credentials, imports and plugins. A terminal allows fnox's
authentication prompts; scripts run non-interactively and need credentials
provisioned first. Keep the config outside the synced
vault: a clone must not choose which fnox config your machine executes.

For a writable provider you can provision the secret with fnox itself, e.g.
`fnox --config "$SSHP_FNOX_CONFIG" set WORK_SSH --provider my_store --from-file ./id_ed25519`.
For read-only providers, configure a reference to an existing item instead.
Each machine may use a different backend for `WORK_SSH`; registration pins the
public key and unlock rejects a mismatch. The running agent never calls fnox
to sign. Deleting a key from sshp does not change the external item.

### Upgrade from the per-provider CLI

Existing age-stored keys and SSH configuration need no migration. Upgrade all
clients before editing: the first vault edit writes schema v2. To keep a
pre-upgrade snapshot, use `sshp vault export backup.toml` before editing.
`sshp key list` marks old external keys as
`legacy (needs key import --replace)`. Define each existing item as a secret
in your local fnox config, then run:

```sh
sshp key import work --fnox-secret WORK_SSH --replace
```

`--replace` checks the existing fingerprint before changing anything, asks
for confirmation (or `--yes`), and keeps the label and hosts. Repeat for each legacy key before unlocking. This also
works to move an age-stored key to a provider after provisioning the same key
there; it does not remove the key from older encrypted backups or Git history.

`sshp vault export backup.toml` creates an encrypted standalone snapshot;
`sshp vault import backup.toml` validates it with your age identity before
replacing the working file (asking first, or with `--yes`). Neither command requires Git. Back up provider
items separately. The portable file uses one fixed fnox record name independent
of its contents. The public recipient, ciphertext size, Git author and history
are not secret; host names, labels, public fingerprints, references and keys
are inside the encrypted payload. The portable vault itself always uses age.

## OpenPGP: import, sign and verify

`sshp gpg` produces standard detached signatures. It does not require a GnuPG
keyring or `gpg-agent`; the `gpg` commands below show how to interchange keys
with an existing GnuPG installation.

```sh
# Select the full fingerprint from gpg --list-secret-keys --with-subkey-fingerprint.
# In Bash or zsh, pass a signing-subkey export directly; stdin stays available
# for a passphrase-protected age identity, and no secret export file is needed.
sshp gpg import release <(gpg --armor --export-secret-subkeys "$FINGERPRINT")
sshp gpg list
sshp gpg show release
sshp agent start
sshp agent unlock
sshp gpg sign --key release --armor artifact.tar       # creates artifact.tar.asc
sshp gpg verify --signer release artifact.tar.asc      # FILE defaults to artifact.tar
sshp gpg pub release > release-public.asc
```

On another machine, verify with an independently authenticated public
certificate; no vault, age identity, fnox or running agent is needed:

```sh
sshp gpg verify --cert release-public.asc artifact.tar.asc artifact.tar
# Or, with that public certificate already imported in GnuPG:
gpg --verify artifact.tar.asc artifact.tar
```

* **Storage:** `gpg import LABEL FILE` accepts one binary or armored secret
  key or public certificate (up to 1 MiB). A secret import retains its
  original passphrase protection inside the age vault. If your only signing
  key is the primary key, `--export-secret-subkeys` cannot provide it: use a
  signing subkey or explicitly choose to import the full secret key. To keep
  signing material outside Git, store an armored transferable secret key in a
  fnox provider and use `sshp gpg import release --fnox-secret RELEASE_GPG_KEY`.
  Restore provider access separately on each machine.
* **Signing:** `agent unlock` records the primary fingerprint the vault pins
  for each signing label, without resolving the key: SSH unlock doesn't
  require the GPG provider or GPG passphrase. On first use the CLI loads only
  the selected signing key into the agent; a protected key prompts in the
  management client's terminal (three attempts), or comes from
  `--passphrase-fd N` (one attempt). No prompt holds a connection
  to the agent open, so take as long as you need. The agent refuses a key whose
  primary fingerprint differs from the one pinned at unlock: after adding or
  replacing a GPG key, run `sshp agent unlock` again. Subsequent signatures
  reuse the loaded key until lock, agent restart, or a vault change;
  `sshp agent status` lists the loaded signers by fingerprint. All agent lock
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
  never overwritten. `sshp gpg list` shows each primary key's expiry in UTC.
* **Verification and updates:** verification requires exactly one valid
  signature from the specified certificate or its authorized signing subkey.
  Both must still be valid under current policy. Success reports both
  fingerprints; failure returns nonzero. There is no keyserver lookup.
  `sshp gpg import LABEL updated-public.asc --refresh` merges current subkeys
  and revocations without changing the pinned primary fingerprint.
  `sshp gpg rm LABEL` removes the record, not an external item or older
  encrypted Git history.
* **Compatibility:** SSH-only vaults remain compatible. The first OpenPGP
  record uses schema v3; upgrade other clients before syncing that history.
  `sshp vault push`, `clone`, `pull`, `export` and `import` carry GPG
  records alongside SSH identities. After upgrading, restart a running agent
  (`sshp agent stop`, then `start`) before unlocking a vault with GPG keys.

## Synchronization and recovery

```sh
sshp vault status
sshp vault push
# On another machine: install sshp/fnox, provision the authorized age identity,
# then save its local path during the first clone:
sshp vault clone <git-url> --age-key-file ~/.config/sshp/age.txt.age
sshp settings include --apply
sshp agent start
sshp agent unlock
```

For the first clone, use HTTPS with your credential manager, a separate
bootstrap SSH key, or an already-unlocked external agent. The vault cannot
provide the key needed to fetch itself. Provision external provider access
separately on each machine. `sshp vault pull` reuses the saved local identity
path; use `sshp vault pull --age-key-file PATH` if you moved it. Treat a
divergence as two valuable versions: keep both, export an encrypted backup,
and reconcile deliberately; sshp never force-pushes. For example, leave the
diverged checkout intact, `SSHP_REPO=/absolute/new/vault sshp vault clone <git-url>`
into a second checkout, then reapply the intended local edits there and push
that fast-forward. Keep the original checkout or backup until you've verified
the result. The sync format is a linear history of regular `vault.toml` files;
it doesn't merge encrypted blobs or accept merge commits. An unlocked agent
represents a snapshot: explicitly lock/unlock after changing or pulling keys
or configuration.

## Verification

```sh
cargo test --locked          # includes tests/cli.rs: prompts in a PTY, --json, exit codes
cargo build --locked
python3 tests/acceptance.py
python3 tests/openpgp.py     # requires gpg and gpgconf; uses throwaway keyrings
```

The acceptance runner uses throwaway keys, repositories, client homes and a
loopback-only `sshd` on a high port. It uses `-F` with the temporary users'
real config files: OpenSSH resolves `~/.ssh/config` using the login account,
not an overridden `HOME`. No changes to your own `.ssh` are necessary.
On Linux, the server needs its distribution's privilege-separation directory
(often `/run/sshd`) and an account permitted to log in. If `fnox` is installed
through a home-dependent version-manager shim, set `SSHP_TEST_FNOX` to the
real installed executable; similarly, `SSHP_TEST_AGE_KEYGEN` selects
`age-keygen`. `--agent-only` skips tests requiring a server.

`bash tests/secret-service.sh` additionally exercises `fnox set` and `get` with
a private Linux keyring and stock `ssh-add -T`. The main suite resolves one
secret name across two machines using different fnox providers, tests missing
and changed keys, and migrates a v1 external key without a personal account.
