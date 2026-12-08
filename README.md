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
commit gets its own release; commits on other branches are prereleases. A
commit whose `.github/workflows` differ from the default branch's gets none:
GitHub does not let the workflow's token release it.

mise's minimum release age can delay `@latest` (24 hours by default). To
install the newest default-branch release immediately, pin its exact version
from [Releases](https://github.com/dParikesit/keyward/releases/latest), omitting
the leading `v`. With the GitHub CLI:

```sh
tag=$(gh release view --repo dParikesit/keyward --json tagName --jq .tagName)
mise use -g "github:dParikesit/keyward@${tag#v}"
```

Runtime requirements: OpenSSH (client and agent), Git, and
[fnox](https://fnox.jdx.dev) 1.52.0 or newer for a vault with a post-quantum
age key, which new keys are (tested with 1.52.0; a classic vault also works
with older fnox, tested with 1.50). Install `age` for `age-keygen`.

| Executable | Role |
| --- | --- |
| `kw` | Vault, keys, Git, configuration management and Ratatui editor |
| `kw-agent` | Standalone user agent and lifecycle commands |

Use stock OpenSSH for SSH, Git, scp and sftp.

## First vault

Run `kw vault init` in a terminal. It asks:

1. **Age key**: create a new one, or use an existing key file. A new key is
   a post-quantum age identity (hybrid ML-KEM-768 + X25519, recipient
   `age1pq1…`; see [Post-quantum age keys](#post-quantum-age-keys))
   encrypted with a passphrase you choose, like `age -p`, written with mode
   0600 to `~/.config/keyward/age.txt.age`. Its path is saved in settings.
   The vault always needs the key file and its passphrase.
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
kw vault init --recipient age1pq1… --remote <git-url>   # key set up separately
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
kw                                   # the editor: hosts, keys, GPG, Git, vault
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
directives twice: `kw host import` without a file imports `~/.ssh/config` and
then offers to take the imported entries out of it (see
[Hosts and keys](#hosts-and-keys)). keyward's own runtime Include never
enters the managed configuration.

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

`kw` alone opens [the editor](#the-editor). Everything else is
`kw NOUN VERB`; `kw NOUN --help` and `kw NOUN VERB --help` describe
every argument and flag.

| Noun | Verbs |
| --- | --- |
| `host` | `list`, `show`, `add`, `edit`, `rm`, `link`, `unlink`, `import`, `export` |
| `key` | `list`, `show`, `pub`, `new`, `import`, `rotate`, `rm` |
| `gpg` | `list`, `show`, `new`, `import`, `rm`, `pub`, `use`, `revoke`, `subkey list\|new\|use\|revoke`, `sign`, `verify` |
| `git` | `setup`, `status`, `reset` |
| `vault` | `init`, `clone`, `status`, `push`, `pull`, `export`, `import`, `rekey` |
| `agent` | `start`, `stop`, `status`, `unlock`, `lock` (also `kw-agent VERB`) |
| `settings` | `show` (the default), `set`, `include` |

`kw migrate` moves an sshp setup to keyward once; see
[Moving from sshp](#moving-from-sshp). It is temporary.

New read-only views: `host show HOST` (its Host blocks and linked keys),
`key show KEY`, `key pub KEY` (only the public key line, for
`authorized_keys`) and `gpg show LABEL`. [Hosts and keys](#hosts-and-keys)
describes adding, changing and removing hosts and keys.

Called with GnuPG's options or ssh-keygen's `-Y`, `kw` is git's signing
program instead; see [Git signing](#git-signing).

## Prompts, scripts and JSON

keyward asks for a missing argument, and asks before it replaces or deletes
data, only when stdin and stdout are both a terminal. `--no-input`,
`KEYWARD_NO_INPUT=1` or a `CI` variable (any value but empty, `0` or `false`)
turn prompts off even then. Without prompts:

* a missing required argument fails with exit code 2 and names it;
* replacing, publishing or deleting data needs `--yes`: `host import` when
  it updates changed entries (and `--replace` over a different configuration,
  `--remove-imported`, `--delete-key-files`), `host rm`, `vault import` over
  an existing vault, `vault push`, `vault rekey`, `vault export --plaintext`,
  `vault init --github`, `key import --replace`, `key rm` (a key linked to
  hosts also needs `--unlink`), `gpg rm`, `gpg revoke`, `gpg subkey revoke`,
  `git setup` and `git reset`. Without it the command fails with exit code 2
  and changes nothing;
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
  `fnox` or `legacy`); `public_key` (the OpenSSH line, without comment);
  `comment` (given to `key new`, or null); `replaces` (during `key rotate`,
  the label of the key this one replaces, or null). Never a secret or a fnox
  secret name.
* **Host**: `name` (the alias); `hostname`, `user`, `port`, `jump` (the
  ProxyJump value), each null when the block has none; `entry` (its number
  in `host list`); `keys` (labels of linked keys); `text` (the block's source).
* **Agent** (in results of commands that change the vault: hosts, keys,
  `vault pull`, `push`, `import` and `rekey`): what a running agent did with
  the change: `updated` (it was unlocked and has it now; a warning on stderr
  names keys kept in fnox it does not hold yet), `locked`, `not_running`,
  `failed` (a warning on stderr says why; `kw agent unlock` loads it) or
  `unchanged` (nothing was saved).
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
| `host add`, `host edit` | `{"host": Host, "key": Key or null, "key_created", "agent"}` (`key`: the key the command created or linked) |
| `host edit --raw` | `{"host": Host, "agent"}` |
| `host rm` | `{"removed": Host, "deleted_keys": [Key], "agent"}` |
| `host link`, `host unlink` | the Key after the change |
| `host import` | `{"entries", "new", "changed", "same", "keys": [Key], "skipped": [{"file", "reason"}], "removed_from", "backup", "deleted", "kept": [{"file", "reason"}], "warnings", "agent"}` (`entries`: the new number of entries; `new`, `changed`, `same`: entry labels; `deleted`: key files; `kept`: imported key files that stay) |
| `host import --replace` | `{"entries", "unlinked", "agent"}` |
| `host export --install` | `{"file", "include"}` |
| `key list` | `{"keys": [Key]}` |
| `key show`, `key new`, `key import` | Key |
| `key rotate` | `{"old": Key, "new": Key, "agent"}` |
| `key rotate --finish` | `{"removed": Key or null, "key": Key, "agent"}` |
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
| `vault init` | `{"repository", "recipient", "remote", "age_key_file", "created_age_key", "revision"}` (`remote` and `age_key_file` only if set) |
| `vault clone` | `{"repository", "remote", "age_key_file", "revision", "commit"}` |
| `vault status` | `{"repository", "branch", "commit", "upstream", "ahead", "behind", "clean", "changes": [{"path", "status"}], "revision", "synced_revision", "seen_revision", "unpushed": [Change], "remote", "agent"}` |
| `vault push` | `{"commit", "revision", "replaced", "pushed", "changes": [Change], "agent"}` |
| `vault pull` | `{"result", "commit", "revision", "remote_revision", "changes": [Change], "unpushed", "agent"}` |
| `vault export FILE` | `{"file"}`; with `--plaintext`: `{"file", "plaintext", "secrets_revealed"}` |
| `vault import` | `{"repository", "file", "revision", "replaced", "changes": [Change], "agent"}` |
| `vault rekey` | `{"recipient", "previous", "post_quantum", "revision", "age_key_file", "previous_age_key_file", "created_age_key", "classic_published", "agent"}` (`previous_age_key_file` only when it differs; `classic_published`: versions encrypted to the old classic key reached a remote) |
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

## The editor

`kw` without a command opens the editor in the terminal: five tabs (1-5 or
Tab), a list on the left and the selected item's details on the right (one
pane at a time below 80 columns; → and ← switch). The top bar shows the
agent (● unlocked, ● locked, ○ off), the vault's revision, how many changes
are not pushed yet (↑N) and the remote's version (✓ in step, ↓ newer), as
`kw vault status` reports them. Every action saves to the vault at once,
through the same code as the command its help line names, with the same
checks, questions and messages; an unlocked agent has the change right
away. `u` undoes the last change made in the editor, step by step: the
vault before it comes back as a new revision. Undoing a step that made a
key names the key it deletes and defaults to no; once a key went to
GitHub or a server (`g`, ssh-copy-id, git setup), undo stops before the
step that made it, and a vault changed in between (a pull, an import,
another kw) ends undo. `?` lists the tab's keys, `/` filters the list,
`m` shows every message in full and `w` the warnings (what a command
prints on stderr; those not cleared with `W` are printed again on exit).

* **Hosts:** the configuration's entries with their target and key; `+`
  and `~` mark entries added or changed since the last push or pull. `n`
  adds a host as `kw host add` does: a form with a live preview of the
  block, the jump host and the key (a new Ed25519 key named after the host,
  recommended; a new RSA 4096 key; an existing key; a key file; or none).
  Ctrl-S saves; a new key's public key then shows with `c` copy, `i`
  ssh-copy-id and, for github.com, `g` add to GitHub. ⏎ edits the host as
  `kw host edit` does (clearing a field removes that setting; a new alias
  renames the host, and its key links and ProxyJump lines follow), `r` the
  entry's text, `R` the whole configuration, `k` chooses the host's key,
  `d` removes the host (asking about a key no other host uses), `J`/`K`
  reorder (⏎ saves the order).
* **Keys:** SSH keys, their hosts and whether the agent holds them. `n`
  new, `c` copy the public key, `g` add it to GitHub (`gh ssh-key add`),
  `r` rotate (then `t` test login, `f` retire the old key), `d` remove (a
  linked key names its hosts first), `i` import a private key file.
* **GPG:** OpenPGP keys, their subkeys and ★ (the subkey that signs). `n`
  new (the questions of `kw gpg new`), `a` add a signing subkey, `*` make
  a subkey ★ (→ chooses one), `s` this machine's default key, `r` revoke,
  `d` remove, `g` add to GitHub.
* **Git:** `kw git status`; `s` sets up signing as `kw git setup` does (a
  form, then the changes to apply), `r` resets it.
* **Vault:** `kw vault status`, checked against the remote on the first
  visit and with `f` or F5; `P` push and `p` pull with the summaries
  and confirmations of `kw vault push` and `pull` (a conflict offers
  Yours, Theirs or Edit), `e` an encrypted export, `x` a plaintext one,
  `i` import.

Passphrases (of a protected age identity or an OpenPGP key) are asked
inside the editor, once per action. `U` starts and unlocks the agent and
`L` locks it; at start the editor offers to unlock an agent that is not
unlocked. Programs that need the terminal (ssh-copy-id, a test login) run
in it with the editor set aside; Enter returns to it.

## Edit and selectively export

The editor works on the original source. Comments, line endings and even
non-UTF-8 bytes survive import/export; the text editor represents non-UTF-8
bytes with private-use characters. Reordering changes evaluation order. To
export from the editor, select entries with Space in the Hosts tab and
press `p` to preview and install. Saving keeps key links valid, as
`kw host edit` does: an edit that replaces one alias on its Host line with
a new one moves that alias's key links to the new alias, and links to
aliases the saved configuration no longer names go.

```sh
kw host export > backup.conf                 # complete plaintext source
kw host list                                 # numbered entries (source blocks)
kw host show my-alias                        # its Host blocks and linked keys
kw host export --entry 2,5                   # exact preview on stdout
kw host export --entry 2,5 --install         # ~/.ssh/keyward-selected.conf
kw host export --entry 2,5 --install --include
```

`kw host import FILE` merges the file's entries into the configuration (see
[Hosts and keys](#hosts-and-keys)); `kw host import FILE --replace` replaces
the whole configuration instead, asking first (or needing `--yes`) when that
would change a non-empty configuration, and unlinks keys from aliases the new
configuration lacks.

The `--include` export above also adds an Include to your user config. Inspect the
warnings printed on stderr for omitted global options, wildcard or Match
blocks and Includes. Exported blocks retain source order. The export is an
explicit plaintext copy, not a standalone replica of external dependencies
or the agent's identity associations. Remove its Include and app-owned file
yourself when you no longer want it active.

## Hosts and keys

```sh
kw host add                                   # guided: each setting, the jump host, the key
kw host add vps --hostname vps.example.com --user root --port 2201 \
    --jump bastion --new-key ed25519          # the same with flags
kw host edit vps --port 2202 --set ServerAliveInterval=30
kw host edit vps --rename box                 # linked keys and ProxyJump lines follow
kw host edit box --raw                        # the Host block in $VISUAL or $EDITOR
kw host rm box --delete-unused-key
kw key new laptop --for bastion               # made in memory, stored encrypted
kw key rotate laptop                          # laptop.new, offered next to laptop
kw key rotate laptop --finish                 # laptop goes; laptop.new becomes laptop
```

* **Adding:** `host add ALIAS --hostname HOST` writes a Host block after the
  global preamble and above any Match block and any Host line with a
  wildcard or negation (and the comment lines just above it), so `Host *`
  defaults never override it. `--user`, `--port`, `--jump ALIAS` (a host in
  the configuration; `none` means no jump) and `--set KEY=VALUE` (any OpenSSH
  client option, repeatable) add settings. `--new-key ed25519` or
  `--new-key rsa [--bits N]` (4096 by default) creates a key named after the
  host and links it; `--key KEY` links an existing one. In a terminal, a
  missing alias or HostName starts a guided setup: Host alias, HostName,
  User (default `$USER`), Port (22), Jump through (none or a host), Key (a
  new Ed25519 key, recommended; a new RSA 4096 key for old servers; an
  existing key; a key file; or none), the resulting block, and
  `Save? [Y/n]`. kw then prints the public key line and offers to copy it
  (pbcopy, wl-copy or xclip), install it with `ssh-copy-id` (on servers, not
  on Git forges or `git` accounts; ssh may log in with any of your keys for
  that) or, for github.com, add it to your account with `gh ssh-key add`.
* **Changing:** `host edit ALIAS` rewrites only the lines that change in the
  host's own Host block. `--set KEY=VALUE` replaces the first KEY line (or
  adds one), `--unset KEY` removes every KEY line, after `--set`. KEY must be
  an OpenSSH client option: ssh stops at an unknown option anywhere in its
  configuration. `--jump none` removes ProxyJump. `--key` or `--new-key`
  makes that key the host's only linked key. `--rename NEW` moves the links
  and the ProxyJump lines that go through the host. In a terminal, without
  flags, kw asks the questions of `host add` with the current values as
  defaults (Enter keeps a value, also an absent one) and shows the changes
  before saving. `--raw` opens the block in `$VISUAL` or `$EDITOR` (`vi` in
  a terminal; without one, set one of them); the result must be one Host (or
  Match) entry, and a block that names one new alias renames the host.
  Aliases the edit takes out lose their links. An alias named only together
  with others (`Host a b`) needs `--raw` or the editor.
* **Removing:** `host rm ALIAS` removes the host's own Host blocks and its
  links, after asking (or with `--yes`); comment lines right above the next
  entry stay. A key that no other host uses stays
  in the vault, unless you pass `--delete-unused-key`; a terminal asks
  (`Keep it in the vault` or `Delete it too`), unless you passed `--yes`.
* **Links stay valid:** `host link` (and `--for`, `--key`) only links to
  aliases named on a Host line (exit code 5 otherwise). Renaming a host moves
  its links, removing it (also with `host edit --raw` or `host import
  --replace`) drops them. Links an older vault left dangling still show;
  `host unlink` removes them.
* **Importing:** `host import [FILE]` (default `~/.ssh/config`) merges: each
  entry is new, changed or the same as the vault's entry with the same Host
  patterns (or Match condition). A changed entry replaces the vault's (that
  needs `--yes` without a terminal). A changed preamble adds the option
  lines the vault's lacks, after the vault's own (a warning names an option
  the vault already sets: OpenSSH uses its first value). New entries keep
  the order of the file and their place next to the entries around them
  there: after the vault's own hosts in that place and before its wildcard
  and Match entries; the comment lines just above a new entry (not a
  comment at the top of the file) and at its end go with it. A
  warning names an entry the vault has in another order. When nothing
  differs, the vault is not rewritten. Include lines of the preamble stay in
  `~/.ssh/config` and out of the vault (they name files on this machine),
  and keyward's own Include is never imported (an Include line that names
  other files too keeps those). In a terminal, or with
  `--with-keys`, each Ed25519 or RSA key that an IdentityFile line of a Host
  entry names becomes a vault key named after its file (or is matched to the
  vault key it already is), linked to that entry's aliases, and its
  IdentityFile line goes; wildcard entries keep theirs. A passphrase-protected
  key file asks for its passphrase in a terminal and is skipped otherwise;
  files kw cannot store are listed and keep their lines. Importing
  `~/.ssh/config` then offers (`--remove-imported`) to take the imported
  entries out of it, once kw checked it may rewrite it (a regular file and
  directory, yours, not writable by others): a copy goes to
  `~/.ssh/config.before-keyward` (or `.2`, `.3`, …), comments that describe
  a remaining entry stay, and keyward's Include becomes the first line.
  Those hosts are then defined only while the agent is unlocked. Last, it
  offers (`--delete-key-files`, default no) to delete the imported private
  key files in `~/.ssh`, with matching `.pub` files, that nothing names any
  more: no IdentityFile line in `~/.ssh/config` as it now is, in the files it
  includes or in the vault (a line with tokens such as `%r`, a relative
  path or `~user` names every file it could). A file ssh uses by default
  (`id_ed25519`, `id_rsa`, …) always
  stays, and so does one that changed since. kw cannot know about other
  programs that use a key file (such as Git signing): answer no if one does.
* **New keys:** `key new LABEL [--type ed25519|rsa] [--bits N] [--for HOST…]
  [--comment TEXT]` generates the key pair in memory and seals it straight
  into the vault; the private key is never written to disk. A comment ends
  the line `key pub` prints and names the key in `ssh-add -l`; keys have
  none unless you give one. In a terminal, `key new` and `key show` offer to
  copy the public key or add it to GitHub with `gh`.
* **Rotating:** `key rotate KEY` creates `KEY.new` (the old key's type
  unless `--type`; RSA at least 3072 bits) for the same hosts. Both keys are
  offered while you install the new public key, which kw prints with the
  hosts to install it on. In a terminal, kw then offers a test login to the
  first host with only the new key: a private, temporary ssh-agent holds it
  (5 minutes at most), passwords are off, and the login counts only if the
  server accepted the new key (another key your configuration names may log
  in too). Then it offers to retire the old key, by default only after a
  successful test. `key rotate KEY --finish` retires the old key: it is
  removed, the new key takes its label and links the old key gained
  meanwhile. It refuses when another key took the old label. To cancel,
  remove the new key (`kw key rm KEY.new --unlink`).
* **Removing keys:** `key rm KEY` of a key linked to hosts needs `--unlink`
  (a terminal asks, naming the hosts); the links go with it.
* **The agent follows:** after any of these commands, an unlocked agent has
  the change at once, with no new unlock (see
  [The agent follows the vault](#the-agent-follows-the-vault)). Keys kept in
  fnox are not resolved again; the agent keeps the ones it holds
  (`key import --fnox-secret` hands over the key it just resolved).

Key comments and rotations in progress are part of vault schema v4; see
[Vault format and compatibility](#vault-format-and-compatibility).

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
  Restore with the ciphertext and its authorized native age identity
  (post-quantum, or classic X25519 for a vault that has not moved yet).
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
clients before editing: the first vault edit writes the current schema (see
[Vault format and compatibility](#vault-format-and-compatibility)). To keep a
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
Ed25519 by default, valid for 2 years by default (`--expire 1y`, `2y`, `5y`
or `never`). Like `kw key new`, `--type rsa` makes RSA keys instead, 4096 bits
unless `--bits 2048` or `--bits 3072` (the sizes kw makes OpenPGP keys in;
2048 is the least OpenPGP's standard policy accepts); `--bits` applies only
to RSA. In a terminal it asks for the name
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
in the vault (made by `kw gpg new`, or imported in full). `gpg subkey new`
takes `--type` and `--bits` like `gpg new` (Ed25519 by default). `gpg subkey revoke`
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
* **Changes.** Every vault change kw makes (`gpg new`, `import`, `rm`,
  `revoke`, `subkey new|use|revoke`, and also `kw vault pull`, `import` and
  `rekey`) updates the cache and an unlocked agent at once, without asking
  again: new signing keys the command has (a new key or subkey, or one
  without a passphrase in the vault) are loaded, loaded ones that can still
  sign stay, and revoked or removed ones go (see
  [The agent follows the vault](#the-agent-follows-the-vault)). A key with
  a passphrase that the agent does not hold yet waits for `kw agent unlock`
  or `kw gpg sign` in a terminal. If the cache cannot be written, kw warns
  and SSH still unlocks.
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
* **Compatibility:** `kw vault push`, `clone`, `pull`, `export` and
  `import` carry GPG records alongside SSH identities. The ★ subkey and the
  stored revocation certificate are part of vault schema v4 (see
  [Vault format and compatibility](#vault-format-and-compatibility)).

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
(or a new key) links the SSH key to `github.com` in the vault, adding a
`Host github.com` entry (`HostName github.com`, `User git`) if the vault has
none, and unlinks other keys from it; an unlocked agent has it at once. Setup records what it set in the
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
`$EDITOR` (keys and GPG records offer only yours or theirs; a GPG record is
kept whole, so the version not kept loses its subkeys). Without a
terminal, `--prefer mine` or `--prefer theirs` settles every conflict;
without it the pull fails with exit code 4, lists the conflicts and changes
nothing. Blank lines between entries are layout, not changes (`kw host add`
puts one before the entry it adds). A merge that would hold one SSH or GPG
key under two labels (imported on both machines), or two rotations of one
key, fails with exit code 4 naming the labels: remove one, then pull again.
Change lists name what changed in keys: a comment, a rotation in progress
(`+ key web.new (rotation of web)`), the ★ subkey, the certificate. A merge
saves a new revision above both sides ("✓ Merged as v16. Run `kw vault push`
to publish it."). Without local changes a pull simply installs the remote's
version.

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
never merged or published.

**Compatibility.** The first save by keyward 0.3.0 adds the revision counter
and the sync key to the encrypted record (vault schema v4, see
[Vault format and compatibility](#vault-format-and-compatibility)). Older
keyward versions cannot open such a vault: upgrade every machine before you
push from an upgraded one.

### Post-quantum age keys

A vault on a public repository can be copied today and kept until a quantum
computer breaks X25519 ("harvest now, decrypt later"). New age keys are
therefore post-quantum: `kw vault init` and `kw vault rekey` with a new key
create a hybrid ML-KEM-768 + X25519 identity (`AGE-SECRET-KEY-PQ-1…`,
recipient `age1pq1…`, about 2000 characters; messages shorten it, JSON keeps
it whole), protected with a passphrase like before. The vault stays a
standard age file: `age` 1.3 or newer reads it with the identity.

**fnox 1.52.0 or newer** is needed on every machine that opens a vault with a
post-quantum key: older fnox does not read `age1pq1…` keys. Before it opens,
changes, pushes, pulls or clones such a vault, or creates such a key, kw
checks the fnox it runs and stops with "fnox 1.52.0 or newer is required for
post-quantum vaults (age1pq1… keys); found fnox 1.50.0. Upgrade fnox on this
machine, then try again". A vault with a classic key (`age1…`) works as
before, with any supported fnox.

Vaults made with a classic X25519 key keep working unchanged: kw opens,
changes, syncs and unlocks them. To move one to a post-quantum key, rekey it:

```sh
# 1. On every machine that shares the vault: fnox 1.52.0 or newer.
fnox --version
# 2. On one machine: re-encrypt to a new post-quantum key (asks twice for
#    the new key's passphrase, then for the current key's, then y), publish.
kw vault rekey --new-age-key
kw vault push
# 3. On every other machine: copy the new key file there, then
kw vault pull --age-key-file ~/.config/keyward/age.txt.age
```

The new key file goes to the first free name of
`~/.config/keyward/age.txt.age`, `age-2.txt.age`, … (`--age-key-file PATH`
chooses another), and its path is saved in settings. An unlocked agent takes
the re-encrypted vault and stays unlocked: the agent never reads the key
file, and the next `kw agent unlock` asks for the new key's passphrase.
Keep a copy of the new key file and its passphrase outside the vault. Once
every machine has pulled, the old key file opens only copies from before the
rekey (backups, old commits): delete it then, unless you keep those copies
or something else uses it (`$XDG_CONFIG_HOME/fnox/age.txt`, fnox's default
identity, may also open your other fnox secrets).

Commits already pushed with a classic key stay encrypted to it, and GitHub
may keep them reachable by hash even after the branch moves on: whoever
copied them and later breaks X25519, or holds the old key, can read those
versions, including the SSH and OpenPGP private keys they held. Only versions
pushed after the rekey are post-quantum. If that matters to you, rotate those
keys after the rekey (`kw key rotate`, `kw gpg subkey`); `kw vault rekey`
reminds you when the vault had reached a remote with the classic key. A
vault that was never pushed with a classic key has no such copies.

### The agent follows the vault

An unlocked agent holds a snapshot of the vault: its SSH keys, the
configuration it publishes as `managed.conf`, and the signing keys of its
OpenPGP keys. Every change kw saves reaches it at once, with no new unlock:
`kw host` and `kw key` changes, the editor, `kw gpg` key changes,
`kw git setup` with a new GitHub key, and `kw vault pull` (an update or a
merge), `import`, `rekey` and a push that re-encrypts. kw hands the agent
the vault it has just decrypted and written, so nothing is decrypted or
asked again, over the agent's same-user control socket; a locked or stopped
agent is only asked its state, and gets no key. The agent adds SSH keys it
does not hold yet and drops keys the vault no longer has, republishes
`managed.conf`, and takes the vault's OpenPGP keys: it keeps the signing
keys it holds that can still sign and whose secret the vault still holds,
and loads new ones the command has (a new key or subkey, or one without a
passphrase). Keys kept in fnox are not resolved again: the agent keeps the
ones it holds, and one it lacks (added on another machine and pulled) stays
out of it and of `managed.conf` until `kw agent unlock`, with a warning; the
rest of the change applies. The idle timer and machine-lock state carry
over (a change never extends an unlock), and a locked or stopped agent stays
so; commands say what happened (`✓ Agent is unlocked and up to date`, JSON
`agent`).

One lock orders all of this: the vault lock beside the repository
(`vault.keyward.lock`). Every write of the working vault, the agent update
and the OpenPGP certificate cache update that follow it happen while it is
held, so two commands at once reach the agent in the order they saved. A
command that finds the lock busy says it is waiting; some commands hold it
while they ask you something (`vault push`, `pull` with a conflict,
`import`, `rekey`) or use the network. `kw agent unlock` never takes it, so
it never waits for them: it reads the vault and asks its questions, then
hands its snapshot over and checks that the vault did not change
meanwhile. If it did (a change saved meanwhile finds the agent still
locked), it locks the agent again, so that no older snapshot stays loaded,
and reads the vault again: a protected age identity asks for its
passphrase again, OpenPGP keys that did not change do not. (Two unlocks at
once with a change in between can therefore leave the agent locked until
the later one finishes.) The OpenPGP certificate cache is rewritten with
every vault kw writes, and removed when an unlock gives up, so it never
stays older than the vault. `kw gpg sign` loading a key
that unlock skipped waits for the lock 10 seconds at most. Changes made
outside kw (plain Git, another tool) reach the agent at the next
`kw agent unlock`; until then `kw agent status` marks its OpenPGP keys
`stale`.

An agent older than this kw cannot take these updates: kw says so ("the
running agent is older than this kw; restart it") and the change applies
after `kw agent stop`, `kw agent start` and `kw agent unlock`.

## Vault format and compatibility

The encrypted record inside `vault.toml` has a schema version:

| Version | Written by | Adds |
| --- | --- | --- |
| 1 | early sshp | keys that reference per-provider settings (read only; `key import --replace` moves them) |
| 2 | sshp, keyward | SSH configuration and keys, stored with age or as fnox secret names |
| 3 | sshp, keyward 0.2.0 | OpenPGP keys |
| 4 | keyward 0.3.0 | the revision counter and sync keys; SSH key comments and rotations in progress; the ★ subkey and the revocation certificate of OpenPGP keys |

The age header of the record holds exactly one recipient stanza, of the kind
the vault declares: `X25519` for a classic key, `mlkem768x25519` for a
post-quantum one (plus the random grease stanzas age adds). Anything else (a
second recipient, a mix of both, a passphrase, SSH or plugin recipients) is
refused. The record is padded to a multiple of 64 KiB before encryption, so
the size of `vault.toml` reveals neither how many hosts and keys it holds nor
much beyond the key's kind.

keyward 0.3.0 opens vaults of versions 1 to 4 as they are, also vaults that
sshp saved (record `SSHP_VAULT`): reading never re-encrypts anything. Every
change it saves writes version 4. keyward 0.2.0 and older cannot read a
version 4 vault and refuse it before changing anything (0.2.0 reports
`invalid encrypted vault schema`): upgrade kw on every machine that shares
the vault before you push from an upgraded one. A vault saved by a newer
keyward than this one is refused the same way, with "the vault was saved by
a newer keyward (vault schema v5; this kw reads up to v4): upgrade kw on this
machine".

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
`tests/gpg_git.rs` drives `kw gpg new`, subkeys, key choice, `kw git setup`,
`status` and `reset` in a pseudo-terminal and with flags, and signs and
verifies real git commits and tags with OpenPGP and SSH keys, in a throwaway
home with stub `gh` and `ssh` (it needs a real fnox binary: set
`KEYWARD_TEST_FNOX` for a shim). With `KEYWARD_TRANSCRIPTS=DIR` it saves
each terminal session there.

`tests/vault.rs` gives every machine a throwaway HOME, serves
`https://github.com/tester/…` from local bare repositories through a Git
`insteadOf` (any other remote URL leads nowhere) and replaces `gh` with a
stub; it needs a real fnox executable (`KEYWARD_TEST_FNOX` for a shim). Set
`KEYWARD_TRANSCRIPTS=DIR` to keep every terminal session it drives.
`tests/hosts_keys.rs` covers `kw host` and `kw key` in a pseudo-terminal and
with flags, with stub `gh`, `ssh`, `ssh-copy-id` and `pbcopy`.

`tests/e2e.rs` runs the features together on two throwaway machines that
share one vault: a new passphrase-protected age key, hosts and keys, an
OpenPGP key and signed git commits on both machines, concurrent changes that
`kw vault pull` merges while both agents follow without a new unlock, a
refused push of an older version and a refused rollback. Every command that
opens the vault runs in a pseudo-terminal; `cargo test --test e2e --
--nocapture` shows each session (`KEYWARD_TRANSCRIPTS=DIR` saves them).

The acceptance runner uses throwaway keys, repositories, client homes and a
loopback-only `sshd` on a high port. It uses `-F` with the temporary users'
real config files: OpenSSH resolves `~/.ssh/config` using the login account,
not an overridden `HOME`. No changes to your own `.ssh` are necessary.
On Linux, the server needs its distribution's privilege-separation directory
(often `/run/sshd`) and an account permitted to log in. If `fnox` is installed
through a home-dependent version-manager shim, set `KEYWARD_TEST_FNOX` to the
real installed executable; similarly, `KEYWARD_TEST_AGE_KEYGEN` selects
`age-keygen`. `--agent-only` skips tests requiring a server.

`bash tests/release-publish.sh` runs the release workflow's publishing
script (`.github/scripts/publish-releases.sh`) against a stub `gh` in a
throwaway Git repository; nothing reaches GitHub.

`bash tests/secret-service.sh` additionally exercises `fnox set` and `get` with
a private Linux keyring and stock `ssh-add -T`. The main suite resolves one
secret name across two machines using different fnox providers, tests missing
and changed keys, and migrates a v1 external key without a personal account.
