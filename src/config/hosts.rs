//! Host entries as `kw host add`, `edit`, `rm` and `import` change them. An
//! edit touches only the lines it must: comments, unknown options and line
//! endings everywhere else stay byte for byte.
//!
//! Comment lines directly above a Host or Match line (no blank line between)
//! describe that block, even though the parser keeps them at the end of the
//! block before. New hosts go above them, and removing a block leaves them.
use super::*;

/// One change to a Host block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Replace the value of the first KEY line, or add a KEY line.
    Set(String, String),
    /// Remove every KEY line.
    Unset(String),
}

/// Options `--set` and `--unset` accept: upstream OpenSSH's ssh_config
/// keywords, including deprecated names it still reads. OpenSSH stops at an
/// unknown keyword anywhere in its configuration, so a typo would break every
/// ssh command; `host edit --raw` can still write anything.
const OPTIONS: &[&str] = &[
    "AddKeysToAgent",
    "AddressFamily",
    "BatchMode",
    "BindAddress",
    "BindInterface",
    "CanonicalDomains",
    "CanonicalizeFallbackLocal",
    "CanonicalizeHostname",
    "CanonicalizeMaxDots",
    "CanonicalizePermittedCNAMEs",
    "CASignatureAlgorithms",
    "CertificateFile",
    "ChallengeResponseAuthentication",
    "ChannelTimeout",
    "CheckHostIP",
    "Ciphers",
    "ClearAllForwardings",
    "Compression",
    "ConnectionAttempts",
    "ConnectTimeout",
    "ControlMaster",
    "ControlPath",
    "ControlPersist",
    "DynamicForward",
    "EnableEscapeCommandline",
    "EnableSSHKeysign",
    "EscapeChar",
    "ExitOnForwardFailure",
    "FingerprintHash",
    "ForkAfterAuthentication",
    "ForwardAgent",
    "ForwardX11",
    "ForwardX11Timeout",
    "ForwardX11Trusted",
    "GatewayPorts",
    "GlobalKnownHostsFile",
    "GSSAPIAuthentication",
    "GSSAPIDelegateCredentials",
    "HashKnownHosts",
    "HostbasedAcceptedAlgorithms",
    "HostbasedAuthentication",
    "HostbasedKeyTypes",
    "HostKeyAlgorithms",
    "HostKeyAlias",
    "HostName",
    "IdentitiesOnly",
    "IdentityAgent",
    "IdentityFile",
    "IgnoreUnknown",
    "Include",
    "IPQoS",
    "KbdInteractiveAuthentication",
    "KbdInteractiveDevices",
    "KexAlgorithms",
    "KnownHostsCommand",
    "LocalCommand",
    "LocalForward",
    "LogLevel",
    "LogVerbose",
    "MACs",
    "NoHostAuthenticationForLocalhost",
    "NumberOfPasswordPrompts",
    "ObscureKeystrokeTiming",
    "PasswordAuthentication",
    "PermitLocalCommand",
    "PermitRemoteOpen",
    "PKCS11Provider",
    "Port",
    "PreferredAuthentications",
    "ProxyCommand",
    "ProxyJump",
    "ProxyUseFdpass",
    "PubkeyAcceptedAlgorithms",
    "PubkeyAcceptedKeyTypes",
    "PubkeyAuthentication",
    "RekeyLimit",
    "RemoteCommand",
    "RemoteForward",
    "RequestTTY",
    "RequiredRSASize",
    "RevokedHostKeys",
    "SecurityKeyProvider",
    "SendEnv",
    "ServerAliveCountMax",
    "ServerAliveInterval",
    "SessionType",
    "SetEnv",
    "StdinNull",
    "StreamLocalBindMask",
    "StreamLocalBindUnlink",
    "StrictHostKeyChecking",
    "SyslogFacility",
    "Tag",
    "TCPKeepAlive",
    "Tunnel",
    "TunnelDevice",
    "UpdateHostKeys",
    "User",
    "UserKnownHostsFile",
    "VerifyHostKeyDNS",
    "VisualHostKey",
    "XAuthLocation",
];

/// The canonical spelling of an ssh_config keyword `--set` and `--unset`
/// accept, or exit code 2 naming the problem.
pub fn option_name(key: &str) -> Result<&'static str> {
    if ["host", "match"].contains(&key.to_ascii_lowercase().as_str()) {
        bail!(Exit::input(format!(
            "{key} starts a new block and cannot be set inside one; use --rename to change \
             the alias"
        )));
    }
    OPTIONS
        .iter()
        .find(|name| name.eq_ignore_ascii_case(key))
        .copied()
        .ok_or_else(|| {
            Exit::input(format!(
                "{key} is not an OpenSSH client option (see `man ssh_config`); an unknown \
                 option stops every ssh command. Use `kw host edit ALIAS --raw` to write \
                 it anyway"
            ))
            .into()
        })
}

/// Keywords in a configuration that are neither Host, Match nor an option
/// `option_name` knows (once each), for a warning after a raw edit.
pub fn unknown_options(config: &str) -> Vec<String> {
    let mut unknown: Vec<String> = Vec::new();
    for line in config.split_inclusive('\n') {
        let Some(d) = directive(line) else { continue };
        let name = d.name.as_ref();
        if !["host", "match"].contains(&name.to_ascii_lowercase().as_str())
            && option_name(name).is_err()
            && !unknown.iter().any(|u| u.eq_ignore_ascii_case(name))
        {
            unknown.push(name.to_owned());
        }
    }
    unknown
}

/// Checks that `value` reads back unchanged as the value of `key`: no
/// control characters, comment or leading '='. With `single`, also no
/// whitespace or quotes (HostName, User, Port, ProxyJump).
pub fn check_value(key: &str, value: &str, single: bool) -> Result<()> {
    let line = format!("{key} {value}\n");
    let parsed = directive(&line).map(|d| &line[d.value]);
    ensure!(
        !value.is_empty()
            && !value.starts_with('=')
            && !value.chars().any(char::is_control)
            && parsed == Some(value)
            && (!single
                || !value
                    .chars()
                    .any(|c| c.is_whitespace() || "'\"#\\".contains(c))),
        Exit::input(format!(
            "{key} {value:?} would not read back as written; {}",
            if single {
                "use a single value without spaces, quotes or '#'"
            } else {
                "use `kw host edit ALIAS --raw` for comments or special characters"
            }
        ))
    );
    if key.eq_ignore_ascii_case("Port") {
        ensure!(
            value.parse::<u16>().is_ok_and(|n| n > 0) && value.bytes().all(|b| b.is_ascii_digit()),
            Exit::input("Port must be between 1 and 65535")
        );
    }
    Ok(())
}

/// One alias, as `host add`, `edit`, `rm` and `show` report it.
#[derive(Clone, Debug, Serialize)]
pub struct Host {
    /// The alias.
    pub name: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    /// The ProxyJump value.
    pub jump: Option<String>,
    /// The number `host list` shows for its Host block.
    pub entry: usize,
    /// Labels of the keys linked to it.
    pub keys: Vec<String>,
    /// The Host block's source.
    pub text: String,
}

impl Host {
    /// "root@vps.example.com:2201", as ssh would connect.
    pub fn destination(&self) -> String {
        let mut out = String::new();
        if let Some(user) = &self.user {
            out.push_str(user);
            out.push('@');
        }
        out.push_str(self.hostname.as_deref().unwrap_or(&self.name));
        if let Some(port) = self.port {
            out.push_str(&format!(":{port}"));
        }
        out
    }
}

fn literal(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '!', '"', '\''])
}

/// The patterns on a Host block's header.
fn patterns<'a>(config: &'a str, block: &Block) -> Vec<&'a str> {
    if block.kind != Kind::Host {
        return Vec::new();
    }
    block.header_arg(config).split_ascii_whitespace().collect()
}

/// Blocks whose Host line names only `alias` (case-insensitively).
fn own_blocks(config: &str, alias: &str) -> Vec<(usize, Block)> {
    blocks(config)
        .into_iter()
        .enumerate()
        .filter(|(_, block)| {
            let patterns = patterns(config, block);
            patterns.len() == 1 && patterns[0].eq_ignore_ascii_case(alias)
        })
        .collect()
}

/// Labels of Host lines that name `alias` together with other patterns.
pub fn shared_entries(config: &str, alias: &str) -> Vec<String> {
    blocks(config)
        .iter()
        .filter(|block| {
            let patterns = patterns(config, block);
            patterns.len() > 1 && patterns.iter().any(|p| p.eq_ignore_ascii_case(alias))
        })
        .map(|block| visible(&block.label(config)))
        .collect()
}

/// The value of the first `key` line in a block (after its header).
fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.split_inclusive('\n').skip(1).find_map(|line| {
        directive(line)
            .filter(|d| d.name.eq_ignore_ascii_case(key))
            .map(|d| &line[d.value])
    })
}

/// The alias's own Host block (the first, if several), with its settings.
pub fn host(config: &str, alias: &str, keys: &[KeyInfo]) -> Option<Host> {
    let (index, block) = own_blocks(config, alias).into_iter().next()?;
    let text = block.text(config);
    let own = &text[..attached_comments(text)];
    let blank_end: usize = own
        .split_inclusive('\n')
        .rev()
        .take_while(|line| blank_line(line))
        .map(str::len)
        .sum();
    let own = &own[..own.len() - blank_end];
    let name = patterns(config, &block)[0].to_owned();
    Some(Host {
        hostname: value(own, "HostName").map(str::to_owned),
        user: value(own, "User").map(str::to_owned),
        port: value(own, "Port").and_then(|p| p.parse().ok()),
        jump: value(own, "ProxyJump").map(str::to_owned),
        entry: index + 1,
        keys: keys
            .iter()
            .filter(|k| k.hosts.iter().any(|h| h.eq_ignore_ascii_case(&name)))
            .map(|k| k.label.clone())
            .collect(),
        text: String::from_utf8_lossy(&crate::source::to_bytes(own)).into_owned(),
        name,
    })
}

/// Where the comment lines that end a block, directly above the next one,
/// start: they describe the next block.
fn attached_comments(text: &str) -> usize {
    let mut start = text.len();
    for line in text.split_inclusive('\n').rev() {
        if !line.trim_start_matches(separator).starts_with('#') {
            break;
        }
        start -= line.len();
    }
    start
}

/// The end of a block's last line that is neither blank nor a comment.
fn core_end(text: &str) -> usize {
    let mut end = 0;
    let mut pos = 0;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        pos += line.len();
        let content = line.trim_matches(|c| separator(c) || c == '\x0c');
        if i == 0 || (!content.is_empty() && !content.starts_with('#')) {
            end = pos;
        }
    }
    end
}

fn blank_line(line: &str) -> bool {
    line.trim_matches(|c| separator(c) || c == '\x0c')
        .is_empty()
}

fn eol_of(config: &str) -> &'static str {
    if config.is_empty() {
        "\n"
    } else {
        line_ending(config)
    }
}

/// The indentation of a block's options, or four spaces.
fn indent(text: &str) -> &str {
    text.split_inclusive('\n')
        .skip(1)
        .find(|line| directive(line).is_some())
        .map(|line| &line[..line.len() - line.trim_start_matches([' ', '\t']).len()])
        .filter(|indent| !indent.is_empty())
        .unwrap_or("    ")
}

/// Adds `line` (without ending) after the last option of a block.
fn add_line(text: &str, line: &str, eol: &str) -> String {
    let at = core_end(text);
    let (head, tail) = text.split_at(at);
    let mut out = String::with_capacity(text.len() + line.len() + 2);
    out.push_str(head);
    if head.ends_with('\n') {
        out.push_str(line);
        out.push_str(eol);
    } else {
        // The block is the document's unterminated last line.
        out.push_str(eol);
        out.push_str(line);
    }
    out.push_str(tail);
    out
}

/// Sets the first `key` line of a block to `value`, or adds one.
fn set_line(text: &str, key: &str, value: &str, eol: &str) -> String {
    let mut out = String::with_capacity(text.len() + value.len());
    let mut done = false;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        match directive(line).filter(|d| i > 0 && !done && d.name.eq_ignore_ascii_case(key)) {
            Some(d) => {
                // As in the editor's form: keep indentation, separator,
                // inline comment and line ending.
                out.push_str(&line[..d.value.start]);
                if d.value.start == d.key.end && d.value.is_empty() {
                    out.push(' ');
                }
                out.push_str(value);
                if d.value.is_empty() && line[d.value.end..].starts_with('#') {
                    out.push(' ');
                }
                out.push_str(&line[d.value.end..]);
                done = true;
            }
            None => out.push_str(line),
        }
    }
    if done {
        out
    } else {
        let line = format!("{}{key} {value}", indent(text));
        add_line(&out, &line, eol)
    }
}

/// Removes every `key` line of a block (after its header).
fn unset_lines(text: &str, key: &str) -> String {
    text.split_inclusive('\n')
        .enumerate()
        .filter(|(i, line)| {
            *i == 0 || directive(line).is_none_or(|d| !d.name.eq_ignore_ascii_case(key))
        })
        .map(|(_, line)| line)
        .collect()
}

fn apply(text: &str, ops: &[Op], eol: &str) -> String {
    ops.iter().fold(text.to_owned(), |text, op| match op {
        Op::Set(key, value) => set_line(&text, key, value, eol),
        Op::Unset(key) => unset_lines(&text, key),
    })
}

/// Where a new Host block goes: after the global preamble, above the first
/// Match block or Host line with a wildcard or negation, and above the
/// comment lines attached to it. Without such a block, at the end.
fn insertion_point(config: &str) -> usize {
    let blocks = blocks(config);
    let Some(i) = blocks.iter().position(|block| {
        block.kind == Kind::Match
            || (block.kind == Kind::Host && !patterns(config, block).into_iter().all(literal))
    }) else {
        return config.len();
    };
    match i.checked_sub(1) {
        Some(previous) => {
            let text = blocks[previous].text(config);
            blocks[previous].range.start + attached_comments(text)
        }
        None => blocks[i].range.start,
    }
}

/// Inserts a block at `at`, separated by blank lines from its neighbours.
fn insert_block(config: &mut String, at: usize, block: &str) {
    let eol = eol_of(config);
    let (head, tail) = config.split_at(at);
    let mut text = String::new();
    if !head.ends_with('\n') && !head.is_empty() {
        // Terminate the last line, then a blank line.
        text.push_str(eol);
        text.push_str(eol);
    } else if !head.is_empty()
        && !head
            .split_inclusive('\n')
            .next_back()
            .is_some_and(blank_line)
    {
        text.push_str(eol);
    }
    text.push_str(block);
    if !block.ends_with('\n') && !tail.is_empty() {
        text.push_str(eol);
    }
    if !tail.is_empty() && !tail.split_inclusive('\n').next().is_some_and(blank_line) {
        text.push_str(eol);
    }
    config.insert_str(at, &text);
}

fn exists(alias: &str) -> Exit {
    Exit::input(format!(
        "Host {alias} already exists; change it with `kw host edit {alias}`"
    ))
}

/// The text of a new Host block for `alias` with `ops` applied.
pub fn new_block(config: &str, alias: &str, ops: &[Op]) -> String {
    let eol = eol_of(config);
    apply(&format!("Host {alias}{eol}"), ops, eol)
}

/// Adds a Host block for a new alias (see `insertion_point`).
pub fn add_host(config: &mut String, alias: &str, ops: &[Op]) -> Result<()> {
    if aliases(config)
        .iter()
        .any(|a| a.eq_ignore_ascii_case(alias))
    {
        bail!(exists(alias));
    }
    let block = new_block(config, alias, ops);
    insert_block(config, insertion_point(config), &block);
    Ok(())
}

fn not_found(config: &str, alias: &str) -> anyhow::Error {
    let shared = shared_entries(config, alias);
    if shared.is_empty() {
        Exit::not_found(format!("no Host line names {alias}; see `kw host list`")).into()
    } else {
        Exit::input(format!(
            "{alias} is named only on shared entries ({}); change those with \
             `kw host edit {alias} --raw` or in the editor (kw)",
            shared.join("; ")
        ))
        .into()
    }
}

/// Changes the alias's own Host block: `ops` apply to the first one, and
/// `rename` renames every one. Other entries that name the alias stay.
pub fn edit_host(config: &mut String, alias: &str, ops: &[Op], rename: Option<&str>) -> Result<()> {
    let own = own_blocks(config, alias);
    if own.is_empty() {
        return Err(not_found(config, alias));
    }
    if let Some(new) = rename
        && !new.eq_ignore_ascii_case(alias)
        && aliases(config).iter().any(|a| a.eq_ignore_ascii_case(new))
    {
        bail!(exists(new));
    }
    let eol = eol_of(config);
    // From the last block back, so earlier ranges stay valid.
    for (n, (_, block)) in own.iter().enumerate().rev() {
        let text = block.text(config);
        let own_end = attached_comments(text);
        let mut edited = if n == 0 {
            apply(&text[..own_end], ops, eol)
        } else {
            text[..own_end].to_owned()
        };
        if let Some(new) = rename {
            let value = directive(first_line(&edited))
                .context("Host line without a value")?
                .value;
            edited.replace_range(value, new);
        }
        let start = block.range.start;
        config.replace_range(start..start + own_end, &edited);
    }
    Ok(())
}

/// Removes the alias's own Host blocks (every one). Returns how many.
pub fn remove_host(config: &mut String, alias: &str) -> Result<usize> {
    let own = own_blocks(config, alias);
    if own.is_empty() {
        return Err(not_found(config, alias));
    }
    for (_, block) in own.iter().rev() {
        let text = block.text(config);
        let end = block.range.start + attached_comments(text);
        config.replace_range(block.range.start..end, "");
    }
    // Removing the last block can leave blank lines at the end.
    let eol = eol_of(config);
    while config.ends_with(&format!("{eol}{eol}")) {
        config.truncate(config.len() - eol.len());
    }
    if config.trim_matches(separator).is_empty() {
        config.clear();
    }
    Ok(own.len())
}

/// The block for `alias` that `host edit --raw` opens: its own Host block,
/// else the first entry that names it. Returns the entry index and text.
pub fn raw_block(config: &str, alias: &str) -> Option<(usize, String)> {
    let blocks = blocks(config);
    let index = own_blocks(config, alias)
        .first()
        .map(|(i, _)| *i)
        .or_else(|| {
            blocks.iter().position(|block| {
                patterns(config, block)
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(alias))
            })
        })?;
    let text = blocks[index].text(config);
    Some((index, text[..attached_comments(text)].to_owned()))
}

/// Replaces entry `index` (from `raw_block`) with edited text: exactly one
/// Host or Match block. Comments attached to the next entry stay.
pub fn replace_raw(config: &mut String, index: usize, raw: &str) -> Result<()> {
    let block = blocks(config)
        .get(index)
        .cloned()
        .context("the entry is no longer present")?;
    let parsed = blocks(raw);
    ensure!(
        parsed.len() == 1 && parsed[0].kind != Kind::Global,
        Exit::input(
            "the edited text must be exactly one entry, starting with its Host (or Match) line"
        )
    );
    let text = block.text(config);
    let own_end = attached_comments(text);
    let mut raw = raw.to_owned();
    if (own_end < text.len() || block.range.end < config.len()) && !raw.ends_with('\n') {
        raw.push_str(line_ending(text));
    }
    let start = block.range.start;
    config.replace_range(start..start + own_end, &raw);
    Ok(())
}

/// The host part of each hop of a ProxyJump value, as byte ranges.
fn jump_hosts(value: &str) -> Vec<Range<usize>> {
    let mut hosts = Vec::new();
    let mut offset = 0;
    for hop in value.split(',') {
        let mut start = offset;
        let mut rest = hop;
        if let Some(stripped) = rest.strip_prefix("ssh://") {
            start += 6;
            rest = stripped;
        }
        if let Some(at) = rest.rfind('@') {
            start += at + 1;
            rest = &rest[at + 1..];
        }
        let end = start + rest.find(':').unwrap_or(rest.len());
        hosts.push(start..end);
        offset += hop.len() + 1;
    }
    hosts
}

/// Labels of the entries whose ProxyJump goes through `alias`.
pub fn jumps_through(config: &str, alias: &str) -> Vec<String> {
    blocks(config)
        .iter()
        .filter(|block| {
            block.text(config).split_inclusive('\n').any(|line| {
                directive(line)
                    .filter(|d| d.name.eq_ignore_ascii_case("ProxyJump"))
                    .is_some_and(|d| {
                        let value = &line[d.value];
                        jump_hosts(value)
                            .into_iter()
                            .any(|r| value[r].eq_ignore_ascii_case(alias))
                    })
            })
        })
        .map(|block| visible(&block.label(config)))
        .collect()
}

/// Follows a rename in every ProxyJump that goes through `old`. Returns the
/// labels of the entries it changed.
pub fn rename_jumps(config: &mut String, old: &str, new: &str) -> Vec<String> {
    let changed = jumps_through(config, old);
    if changed.is_empty() {
        return changed;
    }
    let mut out = String::with_capacity(config.len());
    for line in config.split_inclusive('\n') {
        match directive(line).filter(|d| d.name.eq_ignore_ascii_case("ProxyJump")) {
            Some(d) => {
                let value = &line[d.value.clone()];
                let mut updated = value.to_owned();
                for r in jump_hosts(value).into_iter().rev() {
                    if value[r.clone()].eq_ignore_ascii_case(old) {
                        updated.replace_range(r, new);
                    }
                }
                out.push_str(&line[..d.value.start]);
                out.push_str(&updated);
                out.push_str(&line[d.value.end..]);
            }
            None => out.push_str(line),
        }
    }
    *config = out;
    changed
}

/// Whether an entry of `host import` is new to the vault, differs from the
/// vault's entry, or is the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    New,
    Changed,
    Same,
}

/// One entry of a file `host import` reads.
#[derive(Clone, Debug)]
pub struct Incoming {
    /// "Host vps", "Match …" or "Global (preamble)".
    pub label: String,
    pub kind: &'static str,
    /// The Host patterns, as written.
    pub patterns: Vec<String>,
    /// The entry's own text (without the comments that describe the next).
    pub text: String,
    /// Where the entry starts and ends in the file (its own text).
    pub range: Range<usize>,
    pub status: Status,
    /// The matching vault block.
    target: Option<usize>,
    key: (String, usize),
}

impl Incoming {
    /// The aliases a key in this entry can be linked to: every pattern, when
    /// all are literal. Empty for wildcards, negations and Match.
    pub fn aliases(&self) -> Vec<String> {
        if self.kind == "host" && self.patterns.iter().all(|p| literal(p)) {
            self.patterns.clone()
        } else {
            Vec::new()
        }
    }

    /// Whether the entry holds any option (a preamble may be only comments).
    pub fn has_options(&self) -> bool {
        self.kind != "global" || directive_lines(&self.text)
    }

    /// The IdentityFile values of the entry, with their line ranges in `text`.
    pub fn identity_files(&self) -> Vec<(String, Range<usize>)> {
        let mut files = Vec::new();
        let mut pos = 0;
        for line in self.text.split_inclusive('\n') {
            if let Some(d) = directive(line).filter(|d| d.name.eq_ignore_ascii_case("IdentityFile"))
            {
                files.push((line[d.value].to_owned(), pos..pos + line.len()));
            }
            pos += line.len();
        }
        files
    }

    /// Removes the lines whose content (without surrounding whitespace)
    /// `drop` accepts.
    pub fn remove_lines_where(&mut self, drop: impl Fn(&str) -> bool) {
        self.text = self
            .text
            .split_inclusive('\n')
            .filter(|line| !drop(line.trim_matches(|c| separator(c) || c == '\x0c')))
            .collect();
    }

    /// Removes lines (ranges from `identity_files`) from the entry's text.
    pub fn remove_lines(&mut self, ranges: &[Range<usize>]) {
        let mut ranges = ranges.to_vec();
        ranges.sort_by_key(|r| std::cmp::Reverse(r.start));
        for range in ranges {
            self.text.replace_range(range, "");
        }
    }
}

fn entry_key(config: &str, block: &Block) -> String {
    match block.kind {
        Kind::Global => "global".into(),
        Kind::Host => format!(
            "host {}",
            patterns(config, block)
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Kind::Match => format!(
            "match {}",
            block
                .header_arg(config)
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        ),
    }
}

/// Each entry of a block list keyed by kind and patterns, with its
/// occurrence number for repeated keys.
fn keyed(config: &str) -> Vec<(Block, (String, usize))> {
    let mut seen: std::collections::HashMap<String, usize> = Default::default();
    blocks(config)
        .into_iter()
        .map(|block| {
            let key = entry_key(config, &block);
            let n = seen.entry(key.clone()).or_default();
            *n += 1;
            (block, (key, *n))
        })
        .collect()
}

/// The entries of a file to import, in file order, not yet classified.
pub fn incoming(file: &str) -> Vec<Incoming> {
    keyed(file)
        .into_iter()
        .map(|(block, key)| {
            let text = block.text(file);
            let own = attached_comments(text);
            Incoming {
                label: visible(&block.label(file)),
                kind: match block.kind {
                    Kind::Global => "global",
                    Kind::Host => "host",
                    Kind::Match => "match",
                },
                patterns: patterns(file, &block)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                text: text[..own].to_owned(),
                range: block.range.start..block.range.start + own,
                status: Status::New,
                target: None,
                key,
            }
        })
        .collect()
}

/// Text compared to tell same from changed: line endings and trailing blank
/// lines do not count.
fn comparable(text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    text.trim_end_matches(|c| separator(c) || c == '\x0c')
        .to_owned()
}

/// Sets each entry's status against the vault's configuration.
pub fn classify(config: &str, entries: &mut [Incoming]) {
    let vault = keyed(config);
    for entry in entries {
        let found = vault.iter().position(|(_, key)| *key == entry.key);
        entry.target = found;
        entry.status = match found {
            None if entry.kind == "global" && !entry.has_options() => Status::Same,
            None => Status::New,
            Some(i) => {
                let text = vault[i].0.text(config);
                let own = &text[..attached_comments(text)];
                let nothing =
                    entry.kind == "global" && !directive_lines(own) && !entry.has_options();
                if nothing || comparable(own) == comparable(&entry.text) {
                    Status::Same
                } else {
                    Status::Changed
                }
            }
        };
    }
}

/// Merges classified entries into the configuration: a changed entry
/// replaces the vault's, a new Host entry for literal aliases goes where
/// `host add` puts one, a new preamble at the end of the vault's, and a new
/// wildcard or Match entry at the end. An empty configuration takes the
/// file as it is.
pub fn merge(config: &mut String, file: &str, entries: &[Incoming]) {
    if config.trim_matches(separator).is_empty() {
        let mut text = String::with_capacity(file.len());
        let mut pos = 0;
        for entry in entries {
            // Entries keep the bytes between them (the attached comments).
            text.push_str(&file[pos..entry.range.start]);
            text.push_str(&entry.text);
            pos = entry.range.end;
        }
        text.push_str(&file[pos..]);
        *config = text;
        return;
    }
    let current = blocks(config);
    // Replace changed entries first, from the end, so ranges stay valid.
    let mut changed: Vec<_> = entries
        .iter()
        .filter(|e| e.status == Status::Changed)
        .filter_map(|e| e.target.map(|t| (t, e)))
        .collect();
    changed.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    let eol = eol_of(config);
    for (target, entry) in changed {
        let block = &current[target];
        let text = block.text(config);
        let own = &text[..attached_comments(text)];
        let core = core_end(own);
        let mut replacement = entry.text[..core_end(&entry.text)].to_owned();
        if !replacement.ends_with('\n') && core < text.len() {
            replacement.push_str(eol);
        }
        config.replace_range(block.range.start..block.range.start + core, &replacement);
    }
    for entry in entries.iter().filter(|e| e.status == Status::New) {
        let mut block = entry.text[..core_end(&entry.text)].to_owned();
        if !block.ends_with('\n') {
            block.push_str(eol);
        }
        match entry.kind {
            "global" => {
                // At the end of the vault's preamble, before the first entry.
                let at = match blocks(config).first() {
                    Some(b) if b.kind == Kind::Global => {
                        b.range.start + attached_comments(b.text(config))
                    }
                    _ => 0,
                };
                insert_block(config, at, &block);
            }
            "host" if entry.patterns.iter().all(|p| literal(p)) => {
                insert_block(config, insertion_point(config), &block);
            }
            _ => insert_block(config, config.len(), &block),
        }
    }
}

/// The user's SSH configuration after the imported entries leave it: every
/// imported Host and Match entry goes (with comments inside it; comments
/// describing the next entry stay), the imported preamble keeps only its
/// comments and Includes of keyward's own files, and `include` comes first.
pub fn without_imported(
    file: &str,
    entries: &[Incoming],
    keep: &[String],
    include: &str,
) -> String {
    let mut text = String::with_capacity(file.len() + include.len());
    let mut pos = 0;
    for entry in entries {
        text.push_str(&file[pos..entry.range.start]);
        if entry.kind == "global" {
            for line in file[entry.range.clone()].split_inclusive('\n') {
                let content = line.trim_matches(|c| separator(c) || c == '\x0c');
                if content.is_empty()
                    || content.starts_with('#')
                    || keep.iter().any(|k| k.trim_end() == content)
                {
                    text.push_str(line);
                }
            }
        }
        pos = entry.range.end;
    }
    text.push_str(&file[pos..]);
    // keyward's Include goes first, once.
    let line = include.trim_end();
    let mut rest: String = text
        .split_inclusive('\n')
        .filter(|l| l.trim_matches(|c| separator(c) || c == '\x0c') != line)
        .collect();
    // Drop the blank lines the removed entries leave at the start and end.
    while rest.starts_with('\n') || rest.starts_with("\r\n") {
        rest.drain(..if rest.starts_with('\n') { 1 } else { 2 });
    }
    let eol = eol_of(file);
    while rest.ends_with(&format!("{eol}{eol}")) {
        rest.truncate(rest.len() - eol.len());
    }
    let mut out = format!("{line}{eol}");
    if !rest.trim_matches(separator).is_empty() {
        out.push_str(&rest);
    }
    out
}

/// The IdentityFile values left in a configuration, as written.
pub fn identity_files(config: &str) -> Vec<String> {
    config
        .split_inclusive('\n')
        .filter_map(|line| {
            directive(line)
                .filter(|d| d.name.eq_ignore_ascii_case("IdentityFile"))
                .map(|d| line[d.value].to_owned())
        })
        .collect()
}

/// A local path for an IdentityFile value: quotes removed, a leading ~ or
/// %d expanded. None for other tokens, which only ssh can expand.
pub fn identity_path(value: &str, home: &Path) -> Option<PathBuf> {
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value);
    let path = if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else if let Some(rest) = value.strip_prefix("%d/") {
        home.join(rest)
    } else {
        PathBuf::from(value)
    };
    let text = path.to_str()?;
    (path.is_absolute() && !text.contains(['%', '$', '~'])).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(key: &str, value: &str) -> Op {
        Op::Set(key.into(), value.into())
    }

    #[test]
    fn new_hosts_go_above_wildcards_and_match_with_their_comments() {
        let mut config = "User me\n\nHost a\n    HostName a.example\n\n# Defaults\nHost *\n    \
                          Port 2\nMatch all\n"
            .to_owned();
        add_host(
            &mut config,
            "vps",
            &[set("HostName", "v.example"), set("Port", "2201")],
        )
        .unwrap();
        assert_eq!(
            config,
            "User me\n\nHost a\n    HostName a.example\n\nHost vps\n    HostName v.example\n    \
             Port 2201\n\n# Defaults\nHost *\n    Port 2\nMatch all\n"
        );
        assert!(add_host(&mut config, "VPS", &[]).is_err());
        // No wildcard: at the end; CRLF and a missing final newline stay.
        let mut config = "Host a\r\n\tUser x".to_owned();
        add_host(&mut config, "b", &[set("User", "y")]).unwrap();
        assert_eq!(config, "Host a\r\n\tUser x\r\n\r\nHost b\r\n    User y\r\n");
        // Only a wildcard: first.
        let mut config = "Host *\n  User z\n".to_owned();
        add_host(&mut config, "b", &[]).unwrap();
        assert_eq!(config, "Host b\n\nHost *\n  User z\n");
        let mut config = String::new();
        add_host(&mut config, "b", &[set("HostName", "h")]).unwrap();
        assert_eq!(config, "Host b\n    HostName h\n");
    }

    #[test]
    fn edits_change_only_their_lines() {
        let original = "Host vps # mine\r\n\tHostName old.example # inline\r\n\tUser me\r\n\
                        \tUser second\r\n\r\n# next\r\nHost other\r\n\tProxyJump me@vps:22,vps2\r\n";
        let mut config = original.to_owned();
        edit_host(
            &mut config,
            "vps",
            &[
                set("HostName", "new.example"),
                Op::Unset("User".into()),
                set("Port", "2201"),
            ],
            Some("box"),
        )
        .unwrap();
        assert_eq!(
            config,
            "Host box # mine\r\n\tHostName new.example # inline\r\n\tPort 2201\r\n\r\n# next\r\n\
             Host other\r\n\tProxyJump me@vps:22,vps2\r\n"
        );
        assert_eq!(rename_jumps(&mut config, "vps", "box"), ["Host other"]);
        assert!(config.ends_with("\tProxyJump me@box:22,vps2\r\n"));
        assert_eq!(jumps_through(&config, "BOX"), ["Host other"]);
        let mut shared = "Host a b\n  User x\n".to_owned();
        let err = edit_host(&mut shared, "a", &[set("User", "y")], None).unwrap_err();
        assert!(format!("{err}").contains("shared"), "{err}");
        assert!(edit_host(&mut shared, "nope", &[], None).is_err());
        assert!(edit_host(&mut config, "box", &[], Some("other")).is_err());
    }

    #[test]
    fn removal_keeps_the_comments_of_the_next_entry() {
        let mut config =
            "Host a\n  X y\n\nHost vps\n  HostName z\n\n# work servers\nHost work\n".to_owned();
        assert_eq!(remove_host(&mut config, "vps").unwrap(), 1);
        assert_eq!(config, "Host a\n  X y\n\n# work servers\nHost work\n");
        let mut config = "Host a\n\nHost vps\n  HostName z\n".to_owned();
        remove_host(&mut config, "vps").unwrap();
        assert_eq!(config, "Host a\n");
        let mut config = "Host vps\n  HostName z\n".to_owned();
        remove_host(&mut config, "vps").unwrap();
        assert_eq!(config, "");
    }

    #[test]
    fn values_must_read_back_and_options_must_exist() {
        assert_eq!(
            option_name("serveraliveinterval").unwrap(),
            "ServerAliveInterval"
        );
        assert!(option_name("Frobnicate").is_err());
        assert!(option_name("Host").is_err());
        check_value("LocalForward", "8080 localhost:80", false).unwrap();
        for bad in ["a # b", "=x", "x\nHost evil", ""] {
            assert!(check_value("SendEnv", bad, false).is_err(), "{bad}");
        }
        assert!(check_value("HostName", "a b", true).is_err());
        assert!(check_value("Port", "70000", true).is_err());
        check_value("Port", "2201", true).unwrap();
    }

    #[test]
    fn import_classifies_and_merges_entries() {
        let vault =
            "User me\n\nHost a\n  HostName a1\n\nHost b\n  HostName b1\n\nHost *\n  Port 2\n";
        let file = "Host a\n  HostName a1\n\nHost b\n  HostName b2\n\nHost c\n  HostName c1\n\
                    Match all\n  User m\n";
        let mut entries = incoming(file);
        classify(vault, &mut entries);
        let statuses: Vec<_> = entries
            .iter()
            .map(|e| (e.label.as_str(), e.status))
            .collect();
        assert_eq!(
            statuses,
            [
                ("Host a", Status::Same),
                ("Host b", Status::Changed),
                ("Host c", Status::New),
                ("Match all  [shared]", Status::New),
            ]
        );
        let mut config = vault.to_owned();
        merge(&mut config, file, &entries);
        assert_eq!(
            config,
            "User me\n\nHost a\n  HostName a1\n\nHost b\n  HostName b2\n\nHost c\n  HostName c1\n\n\
             Host *\n  Port 2\n\nMatch all\n  User m\n"
        );
        // Into an empty vault, the file as it is.
        let mut empty = String::new();
        let mut entries = incoming(file);
        classify("", &mut entries);
        merge(&mut empty, file, &entries);
        assert_eq!(empty, file);
    }

    #[test]
    fn imported_entries_leave_the_user_config_with_the_include_first() {
        let include = "Include \"/run/keyward/managed.conf\"\n";
        let file = format!(
            "# mine\nServerAliveInterval 5\n{include}\nHost a\n  HostName a1\n# about b\nHost b\n  \
             HostName b1\n"
        );
        let entries = incoming(&file);
        let imported: Vec<_> = entries
            .iter()
            .filter(|e| e.label != "Host b")
            .cloned()
            .collect();
        let out = without_imported(&file, &imported, &[include.to_owned()], include);
        assert_eq!(
            out,
            format!("{include}# mine\n\n# about b\nHost b\n  HostName b1\n")
        );
        let home = Path::new("/home/me");
        assert_eq!(
            identity_path("\"~/.ssh/my key\"", home).unwrap(),
            Path::new("/home/me/.ssh/my key")
        );
        assert_eq!(
            identity_path("%d/.ssh/id", home).unwrap(),
            Path::new("/home/me/.ssh/id")
        );
        assert!(identity_path("~/.ssh/id_%h", home).is_none());
        assert!(identity_path("relative", home).is_none());
    }
}
