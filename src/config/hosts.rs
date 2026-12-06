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
    Some(host_of(config, index, &block, keys))
}

/// A block's own text: without the comment lines at its end that describe
/// the next block, and without blank lines at its end.
fn own_text<'a>(config: &'a str, block: &Block) -> &'a str {
    let text = block.text(config);
    let own = &text[..attached_comments(text)];
    let blank_end: usize = own
        .split_inclusive('\n')
        .rev()
        .take_while(|line| blank_line(line))
        .map(str::len)
        .sum();
    &own[..own.len() - blank_end]
}

/// The host a Host block with one pattern defines (entry `index`).
fn host_of(config: &str, index: usize, block: &Block, keys: &[KeyInfo]) -> Host {
    let own = own_text(config, block);
    let name = patterns(config, block)[0].to_owned();
    Host {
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
    }
}

/// One entry of the configuration as the editor lists it.
pub(crate) struct View {
    /// Its index among the entries (`host list` numbers from 1).
    pub(crate) index: usize,
    /// global, host or match.
    pub(crate) kind: &'static str,
    /// The arguments of its Host or Match line, as written (visible).
    pub(crate) header: String,
    /// The Host patterns; empty for the others.
    pub(crate) patterns: Vec<String>,
    /// Its own text: without the comment lines at its end that describe the
    /// next entry, and the blank lines before them.
    pub(crate) text: String,
    /// What a raw edit replaces: its text up to the comment lines that
    /// describe the next entry (as `host edit --raw` opens it).
    pub(crate) raw: String,
    /// The comment lines directly above it, which describe it.
    pub(crate) comment: Vec<String>,
    /// Its settings after the header, as (keyword, value), visible.
    pub(crate) options: Vec<(String, String)>,
    /// For a Host line with one literal alias: that host.
    pub(crate) host: Option<Host>,
}

/// Every entry of the configuration, in source order.
pub(crate) fn views(config: &str, keys: &[KeyInfo]) -> Vec<View> {
    let blocks = blocks(config);
    let mut views = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let own = own_text(config, block);
        let comment = match index.checked_sub(1) {
            Some(previous) => {
                let text = blocks[previous].text(config);
                text[attached_comments(text)..]
                    .lines()
                    .map(|line| visible(line.trim_end_matches('\r')))
                    .collect()
            }
            None => Vec::new(),
        };
        let skip = usize::from(block.kind != Kind::Global);
        let options = own
            .split_inclusive('\n')
            .skip(skip)
            .filter_map(|line| {
                let d = directive(line)?;
                Some((visible(&d.name), visible(&line[d.value])))
            })
            .collect();
        let patterns: Vec<String> = patterns(config, block)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let host = (block.kind == Kind::Host && patterns.len() == 1 && literal(&patterns[0]))
            .then(|| host_of(config, index, block, keys));
        views.push(View {
            index,
            kind: match block.kind {
                Kind::Global => "global",
                Kind::Host => "host",
                Kind::Match => "match",
            },
            header: visible(block.header_arg(config)),
            patterns,
            text: own.to_owned(),
            raw: {
                let text = block.text(config);
                text[..attached_comments(text)].to_owned()
            },
            comment,
            options,
            host,
        });
    }
    views
}

/// Removes entry `index` of any kind (the editor's delete of an entry that
/// is not a host of its own); comment lines at its end, which describe the
/// next entry, stay.
pub(crate) fn remove_entry(config: &mut String, index: usize) -> Result<()> {
    let block = blocks(config)
        .get(index)
        .cloned()
        .context("the entry is no longer present")?;
    let text = block.text(config);
    let mut end = block.range.end;
    for line in text.split_inclusive('\n').rev() {
        if !line.trim_start_matches(separator).starts_with('#') {
            break;
        }
        end -= line.len();
    }
    config.replace_range(block.range.start..end, "");
    let eol = eol_of(config);
    while config.ends_with(&format!("{eol}{eol}")) {
        config.truncate(config.len() - eol.len());
    }
    if config.trim_matches(separator).is_empty() {
        config.clear();
    }
    Ok(())
}

/// Where the comment lines that end a block, directly above the next one,
/// start: they describe the next block. Indented comments stay with theirs.
fn attached_comments(text: &str) -> usize {
    let mut start = text.len();
    for line in text.split_inclusive('\n').rev() {
        if !line.starts_with('#') {
            break;
        }
        start -= line.len();
    }
    start
}

/// The end of a text without its trailing blank lines.
fn content_end(text: &str) -> usize {
    text.len()
        - text
            .split_inclusive('\n')
            .rev()
            .take_while(|line| blank_line(line))
            .map(str::len)
            .sum::<usize>()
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
        // Comment lines directly above the next block may describe it,
        // indented or not: they stay.
        let text = block.text(config);
        let mut end = block.range.end;
        for line in text.split_inclusive('\n').rev() {
            if !line.trim_start_matches(separator).starts_with('#') {
                break;
            }
            end -= line.len();
        }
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
    put_entry(config, &block, raw);
    Ok(())
}

/// Replaces entry `index` of any kind with edited text (the editor's raw
/// edit): the global preamble with settings only, any other entry as
/// `replace_raw` does. Comments attached to the next entry stay.
pub(crate) fn replace_entry(config: &mut String, index: usize, raw: &str) -> Result<()> {
    let block = blocks(config)
        .get(index)
        .cloned()
        .context("the entry is no longer present")?;
    if block.kind != Kind::Global {
        return replace_raw(config, index, raw);
    }
    ensure!(
        blocks(raw).iter().all(|b| b.kind == Kind::Global),
        Exit::input(
            "the global settings cannot contain Host or Match lines; add a host with n, or \
             edit the whole configuration with R"
        )
    );
    put_entry(config, &block, raw);
    Ok(())
}

/// Puts `raw` in place of `block`'s own text.
fn put_entry(config: &mut String, block: &Block, raw: &str) {
    let text = block.text(config);
    let own_end = attached_comments(text);
    let mut raw = raw.to_owned();
    if (own_end < text.len() || block.range.end < config.len()) && !raw.ends_with('\n') {
        raw.push_str(line_ending(text));
    }
    let start = block.range.start;
    config.replace_range(start..start + own_end, &raw);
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
    /// Where the entry's own text is in the file.
    pub range: Range<usize>,
    /// The comment lines just above the entry in the file, which describe
    /// it; they go into the vault with a new entry.
    pub lead: Range<usize>,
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

    /// Rewrites the entry's lines: `f` returns a line's new text, or None
    /// to drop it.
    pub fn rewrite_lines(&mut self, f: impl Fn(&str) -> Option<String>) {
        self.text = self.text.split_inclusive('\n').filter_map(f).collect();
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
    let keyed = keyed(file);
    keyed
        .iter()
        .enumerate()
        .map(|(i, (block, key))| {
            let text = block.text(file);
            let own = attached_comments(text);
            // Comments at the end of the preamble may be the file's own
            // header: only comments after an entry describe the next one.
            let lead = match i.checked_sub(1).map(|previous| &keyed[previous].0) {
                Some(previous) if previous.kind != Kind::Global => {
                    previous.range.start + attached_comments(previous.text(file))
                }
                _ => block.range.start,
            };
            Incoming {
                label: visible(&block.label(file)),
                kind: match block.kind {
                    Kind::Global => "global",
                    Kind::Host => "host",
                    Kind::Match => "match",
                },
                patterns: patterns(file, block)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                text: text[..own].to_owned(),
                range: block.range.start..block.range.start + own,
                lead: lead..block.range.start,
                status: Status::New,
                target: None,
                key: key.clone(),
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

fn content(line: &str) -> &str {
    line.trim_matches(|c| separator(c) || c == '\x0c')
}

/// The vault preamble's own text, if the configuration has one.
fn preamble(config: &str) -> Option<&str> {
    blocks(config)
        .first()
        .filter(|b| b.kind == Kind::Global)
        .map(|b| &config[b.range.start..b.range.start + attached_comments(b.text(config))])
}

/// The option lines of a preamble that `vault` does not have yet, as
/// written (without line endings).
fn missing_lines<'a>(vault: &str, file: &'a str) -> Vec<&'a str> {
    let have: Vec<&str> = vault.split_inclusive('\n').map(content).collect();
    file.split_inclusive('\n')
        .map(content)
        .filter(|line| directive(line).is_some() && !have.contains(line))
        .collect()
}

/// Sets each entry's status against the vault's configuration. A preamble
/// is the same when the vault's has each of its option lines.
pub fn classify(config: &str, entries: &mut [Incoming]) {
    let vault = keyed(config);
    let global = preamble(config);
    for entry in entries {
        if !entry.has_options() {
            // A preamble of only comments brings nothing.
            entry.status = Status::Same;
            entry.target = None;
            continue;
        }
        if entry.kind == "global" {
            entry.target = global.map(|_| 0);
            entry.status = match global {
                Some(text) if directive_lines(text) => {
                    if missing_lines(text, &entry.text).is_empty() {
                        Status::Same
                    } else {
                        Status::Changed
                    }
                }
                _ => Status::New,
            };
            continue;
        }
        let found = vault.iter().position(|(_, key)| *key == entry.key);
        entry.target = found;
        entry.status = match found {
            None => Status::New,
            Some(i) => {
                let text = vault[i].0.text(config);
                let own = &text[..attached_comments(text)];
                if comparable(own) == comparable(&entry.text) {
                    Status::Same
                } else {
                    Status::Changed
                }
            }
        };
    }
}

/// `text` with the line endings of a configuration that uses `eol`.
fn with_eol(text: &str, eol: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    if eol == "\n" {
        lf
    } else {
        lf.replace('\n', eol)
    }
}

enum Edit {
    /// Replace a range of the configuration.
    Replace(Range<usize>, String),
    /// A block, separated by blank lines from its neighbours.
    Block(usize, String),
    /// Lines, right after an option line.
    Lines(usize, String),
}

/// Merges classified entries into the configuration; returns warnings.
///
/// An empty configuration takes the file as it is. Otherwise a changed
/// entry replaces the vault's; a changed preamble adds its missing option
/// lines to the vault's. New entries keep their order from the file and
/// their place next to the entries around them there: they go between the
/// vault's entries that match the file's entries before and after them,
/// after the vault's own literal hosts there and before its wildcard and
/// Match entries (with nothing around them, where `host add` puts a host).
/// The comment lines just above a new entry go with it.
pub fn merge(config: &mut String, file: &str, entries: &[Incoming]) -> Vec<String> {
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
        return Vec::new();
    }
    let eol = eol_of(config);
    let original = config.clone();
    let blocks = blocks(&original);
    let mut warnings = Vec::new();
    // (offset, order at that offset, edit); applied from the end.
    let mut edits: Vec<(usize, usize, Edit)> = Vec::new();
    if let Some(entry) = entries
        .iter()
        .find(|e| e.kind == "global" && e.status != Status::Same)
    {
        let global = preamble(&original);
        let lines = missing_lines(global.unwrap_or(""), &entry.text);
        for line in &lines {
            let key = keyword(line);
            if let Some(existing) = global.and_then(|g| {
                g.split_inclusive('\n')
                    .map(content)
                    .find(|l| directive(l).is_some() && keyword(l).eq_ignore_ascii_case(&key))
            }) {
                warnings.push(format!(
                    "Global (preamble): `{line}` comes after the vault's `{existing}`; OpenSSH \
                     uses the first value of most options"
                ));
            }
        }
        let mut text: String = lines.iter().map(|l| format!("{l}{eol}")).collect();
        match global.filter(|g| directive_lines(g)) {
            Some(global) => {
                // After the preamble's last option line.
                let mut end = 0;
                let mut pos = 0;
                for line in global.split_inclusive('\n') {
                    pos += line.len();
                    if directive(line).is_some() {
                        end = pos;
                    }
                }
                if !global[..end].ends_with('\n') {
                    text.insert_str(0, eol);
                    text.truncate(text.len() - eol.len());
                }
                edits.push((end, 0, Edit::Lines(end, text)));
            }
            None => {
                let at = global.map_or(0, str::len);
                edits.push((at, 0, Edit::Block(at, text)));
            }
        }
    }
    let first = usize::from(blocks.first().is_some_and(|b| b.kind == Kind::Global));
    let mut cursor = first;
    let mut run: Vec<&Incoming> = Vec::new();
    let mut order = 1;
    let mut flush = |run: &mut Vec<&Incoming>, gap: Range<usize>, edits: &mut Vec<_>| {
        if run.is_empty() {
            return;
        }
        let g = gap
            .clone()
            .find(|&i| {
                blocks[i].kind == Kind::Match
                    || (blocks[i].kind == Kind::Host
                        && !patterns(&original, &blocks[i]).into_iter().all(literal))
            })
            .unwrap_or(gap.end);
        let at = match g {
            g if g >= blocks.len() => original.len(),
            0 => blocks[0].range.start,
            g => blocks[g - 1].range.start + attached_comments(blocks[g - 1].text(&original)),
        };
        for entry in run.drain(..) {
            let mut text = file[entry.lead.clone()].to_owned();
            text.push_str(&entry.text[..content_end(&entry.text)]);
            let mut text = with_eol(&text, eol);
            if !text.ends_with('\n') {
                text.push_str(eol);
            }
            edits.push((at, order, Edit::Block(at, text)));
            order += 1;
        }
    };
    for entry in entries.iter().filter(|e| e.kind != "global") {
        match (entry.status, entry.target) {
            (Status::New, _) => run.push(entry),
            (_, Some(t)) if t >= cursor => {
                flush(&mut run, cursor..t, &mut edits);
                cursor = t + 1;
            }
            (_, Some(_)) => warnings.push(format!(
                "{} is in a different order in the vault than in the file; it keeps its place \
                 in the vault",
                entry.label
            )),
            (_, None) => {}
        }
    }
    flush(&mut run, cursor..blocks.len(), &mut edits);
    for entry in entries
        .iter()
        .filter(|e| e.kind != "global" && e.status == Status::Changed)
    {
        let Some(target) = entry.target else { continue };
        let block = &blocks[target];
        let text = block.text(&original);
        let own = &text[..attached_comments(text)];
        let core = content_end(own);
        let mut replacement = with_eol(&entry.text[..content_end(&entry.text)], eol);
        if !replacement.ends_with('\n') && core < text.len() {
            replacement.push_str(eol);
        }
        let start = block.range.start;
        edits.push((
            start,
            usize::MAX,
            Edit::Replace(start..start + core, replacement),
        ));
    }
    // From the end; at one offset, later text first, so earlier text ends
    // up before it.
    edits.sort_by_key(|(at, order, _)| std::cmp::Reverse((*at, *order)));
    for (_, _, edit) in edits {
        match edit {
            Edit::Replace(range, text) => config.replace_range(range, &text),
            Edit::Block(at, text) => insert_block(config, at, &text),
            Edit::Lines(at, text) => config.insert_str(at, &text),
        }
    }
    warnings
}

/// The user's SSH configuration once the imported `entries` (every entry
/// of `file`, classified) have left it: Host and Match entries go, with
/// the comments above a new one (they went into the vault with it); the
/// preamble keeps its comments and Include lines; `own` lines (keyward's
/// own Include, wherever it is) go and `include` comes first.
pub fn without_imported(
    file: &str,
    entries: &[Incoming],
    own: impl Fn(&str) -> Option<String>,
    include: &str,
) -> String {
    let mut text = String::with_capacity(file.len() + include.len());
    let mut pos = 0;
    for entry in entries {
        let start = if entry.status == Status::New && entry.lead.end == entry.range.start {
            entry.lead.start.max(pos)
        } else {
            entry.range.start
        };
        text.push_str(&file[pos..start]);
        if entry.kind == "global" {
            for line in file[entry.range.clone()].split_inclusive('\n') {
                let line_content = content(line);
                if line_content.is_empty()
                    || line_content.starts_with('#')
                    || keyword(line).eq_ignore_ascii_case("Include")
                {
                    text.push_str(line);
                }
            }
        }
        pos = entry.range.end;
    }
    text.push_str(&file[pos..]);
    let mut rest: String = text.split_inclusive('\n').filter_map(own).collect();
    // Drop the blank lines the removed entries leave at the start and end.
    while rest.starts_with('\n') || rest.starts_with("\r\n") {
        rest.drain(..if rest.starts_with('\n') { 1 } else { 2 });
    }
    let eol = eol_of(file);
    while rest.ends_with(&format!("{eol}{eol}")) {
        rest.truncate(rest.len() - eol.len());
    }
    let mut out = format!("{}{eol}", include.trim_end());
    if !rest.trim_matches(separator).is_empty() {
        out.push_str(&rest);
    }
    out
}

/// The values of every `key` line in a configuration, as written.
pub fn values(config: &str, key: &str) -> Vec<String> {
    config
        .split_inclusive('\n')
        .filter_map(|line| {
            directive(line)
                .filter(|d| d.name.eq_ignore_ascii_case(key))
                .map(|d| line[d.value].to_owned())
        })
        .collect()
}

/// The words of an option value with their spans in it: whitespace
/// separates them, except inside double or single quotes, which go.
fn word_spans(value: &str) -> Vec<(Range<usize>, String)> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut start = None;
    for (i, c) in value.char_indices() {
        match (quote, c) {
            (None, ' ' | '\t') => {
                if let Some(start) = start.take() {
                    words.push((start..i, std::mem::take(&mut word)));
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                start.get_or_insert(i);
            }
            (Some(q), c) if c == q => quote = None,
            (_, c) => {
                word.push(c);
                start.get_or_insert(i);
            }
        }
    }
    if let Some(start) = start {
        words.push((start..value.len(), word));
    }
    words
}

/// The words of an option value (see `word_spans`).
fn words(value: &str) -> Vec<String> {
    word_spans(value)
        .into_iter()
        .map(|(_, word)| word)
        .collect()
}

/// A path OpenSSH reads from the user configuration: ~ is the home
/// directory and a relative path is in ~/.ssh. Tokens (%h, ${VAR}) and
/// globs stay as they are.
fn user_path(value: &str, home: &Path) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else if value == "~" {
        home.to_owned()
    } else if let Some(rest) = value.strip_prefix("%d/") {
        home.join(rest)
    } else if Path::new(value).is_absolute() {
        PathBuf::from(value)
    } else {
        home.join(".ssh").join(value)
    }
}

/// The files an Include line names (patterns, as ssh resolves them), or
/// None for another line.
pub fn include_paths(line: &str, home: &Path) -> Option<Vec<PathBuf>> {
    let d = directive(line).filter(|d| d.name.eq_ignore_ascii_case("Include"))?;
    Some(
        words(&line[d.value])
            .iter()
            .map(|w| user_path(w, home))
            .collect(),
    )
}

/// Whether two paths name the same file: the same after resolving `.`
/// and `..`, or (when they exist) the same real path.
pub fn same_path(a: &Path, b: &Path) -> bool {
    fn lexical(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                part => out.push(part),
            }
        }
        out
    }
    lexical(a) == lexical(b)
        || matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// A line without the Include paths `drop` accepts: unchanged when it
/// names none of them (or is no Include), None when it names only them.
pub fn without_include_paths(
    line: &str,
    home: &Path,
    drop: impl Fn(&Path) -> bool,
) -> Option<String> {
    let Some(d) = directive(line).filter(|d| d.name.eq_ignore_ascii_case("Include")) else {
        return Some(line.to_owned());
    };
    let value = &line[d.value.clone()];
    let spans = word_spans(value);
    let kept: Vec<&str> = spans
        .iter()
        .filter(|(_, word)| !drop(&user_path(word, home)))
        .map(|(span, _)| &value[span.clone()])
        .collect();
    if kept.len() == spans.len() {
        Some(line.to_owned())
    } else if kept.is_empty() {
        None
    } else {
        Some(format!(
            "{}{}{}",
            &line[..d.value.start],
            kept.join(" "),
            &line[d.value.end..]
        ))
    }
}

/// A local path for an IdentityFile value: quotes removed, a leading ~ or
/// %d expanded. None for other tokens, which only ssh can expand.
pub fn identity_path(value: &str, home: &Path) -> Option<PathBuf> {
    let value = words(value).into_iter().next()?;
    let path = if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else if let Some(rest) = value.strip_prefix("%d/") {
        home.join(rest)
    } else {
        PathBuf::from(&value)
    };
    let text = path.to_str()?;
    (path.is_absolute() && !text.contains(['%', '$', '~'])).then_some(path)
}

/// Whether `name` matches a glob of `*` and `?` (a `[` set counts as any
/// text, which errs on the side of a match).
fn glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some(('*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some(('?', rest)) => !n.is_empty() && go(rest, &n[1..]),
            Some(('[', _)) => true,
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

/// The IdentityFile values (as path patterns: tokens such as %r become `*`)
/// that a configuration and the files it includes name, following Include
/// as ssh does. None when an Include cannot be followed (a glob in a
/// directory name, a file that cannot be read): anything may be named.
pub fn named_identity_files(config: &str, home: &Path) -> Option<Vec<String>> {
    fn walk(
        config: &str,
        home: &Path,
        depth: usize,
        seen: &mut Vec<PathBuf>,
        out: &mut Vec<String>,
    ) -> Option<()> {
        if depth > 16 {
            return None;
        }
        for line in config.split_inclusive('\n') {
            let Some(d) = directive(line) else { continue };
            if d.name.eq_ignore_ascii_case("IdentityFile") {
                let value = words(&line[d.value]).into_iter().next().unwrap_or_default();
                // ssh reads a relative path from its working directory, and
                // ~user from another home: either may be any directory.
                let mut pattern = if value.starts_with("~/")
                    || value == "~"
                    || value.starts_with("%d/")
                    || Path::new(&value).is_absolute()
                {
                    user_path(&value, home).to_string_lossy().into_owned()
                } else if let Some(other) = value.strip_prefix('~') {
                    format!("*/{}", other.split_once('/').map_or("", |(_, rest)| rest))
                } else {
                    format!("*/{value}")
                };
                for token in [
                    "%%", "%C", "%d", "%h", "%i", "%j", "%k", "%L", "%l", "%n", "%p", "%r", "%u",
                ] {
                    pattern = pattern.replace(token, "*");
                }
                while let Some(start) = pattern.find("${") {
                    let end = pattern[start..]
                        .find('}')
                        .map_or(pattern.len(), |e| start + e + 1);
                    pattern.replace_range(start..end, "*");
                }
                out.push(pattern);
            } else if d.name.eq_ignore_ascii_case("Include") {
                for path in include_paths(line, home).unwrap_or_default() {
                    let dir = path.parent()?;
                    let name = path.file_name()?.to_str()?;
                    if dir.to_string_lossy().contains(['*', '?', '[', '%', '$']) {
                        return None;
                    }
                    let files: Vec<PathBuf> = if name.contains(['*', '?', '[']) {
                        match fs::read_dir(dir) {
                            Ok(entries) => entries
                                .flatten()
                                .map(|e| e.path())
                                .filter(|p| {
                                    p.file_name()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| glob(name, n))
                                })
                                .collect(),
                            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
                            Err(_) => return None,
                        }
                    } else {
                        vec![path.clone()]
                    };
                    for file in files {
                        if seen.iter().any(|s| same_path(s, &file)) {
                            continue;
                        }
                        seen.push(file.clone());
                        let bytes = match fs::read(&file) {
                            Ok(bytes) => bytes,
                            Err(e) if e.kind() == ErrorKind::NotFound => continue,
                            Err(_) => return None,
                        };
                        walk(
                            &crate::source::from_bytes(&bytes),
                            home,
                            depth + 1,
                            seen,
                            out,
                        )?;
                    }
                }
            }
        }
        Some(())
    }
    let mut out = Vec::new();
    walk(config, home, 0, &mut Vec::new(), &mut out)?;
    Some(out)
}

/// Whether a path pattern from `named_identity_files` names `path`.
pub fn names(pattern: &str, path: &Path) -> bool {
    let target = path.to_string_lossy();
    glob(pattern, &target) || same_path(Path::new(pattern), path)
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

    fn merged(vault: &str, file: &str) -> (String, Vec<String>) {
        let mut entries = incoming(file);
        classify(vault, &mut entries);
        let mut config = vault.to_owned();
        let warnings = merge(&mut config, file, &entries);
        (config, warnings)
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
        // New entries keep their order after b, before the vault's Host *.
        assert_eq!(
            merged(vault, file).0,
            "User me\n\nHost a\n  HostName a1\n\nHost b\n  HostName b2\n\nHost c\n  HostName c1\n\n\
             Match all\n  User m\n\nHost *\n  Port 2\n"
        );
        // Into an empty vault, the file as it is.
        assert_eq!(merged("", file).0, file);
        // A preamble of comments only never replaces the vault's options.
        let file = "# just a note\n\nHost a\n  HostName a1\n";
        let mut entries = incoming(file);
        classify(vault, &mut entries);
        assert_eq!(entries[0].status, Status::Same);
        assert_eq!(merged(vault, file).0, vault);
    }

    #[test]
    fn new_entries_keep_their_place_and_order_from_the_file() {
        // A new wildcard goes before the vault's catch-all (*.corp hosts
        // keep User corp), after the vault's own hosts (vps.corp keeps root).
        let vault = "Host vps.corp\n  User root\n\nHost *\n  User me\n";
        assert_eq!(
            merged(vault, "Host *.corp\n  User corp\n").0,
            "Host vps.corp\n  User root\n\nHost *.corp\n  User corp\n\nHost *\n  User me\n"
        );
        // File order stays: db.corp still gets User corp from *.corp first.
        assert_eq!(
            merged(
                "Host *\n  User me\n",
                "Host *.corp\n  User corp\n\nHost db.corp\n  User admin\n"
            )
            .0,
            "Host *.corp\n  User corp\n\nHost db.corp\n  User admin\n\nHost *\n  User me\n"
        );
        // Next to the entries around them in the file.
        assert_eq!(
            merged(
                "Host a\n\nHost b\n\nHost z\n",
                "Host a\nHost new1\nHost b\nHost new2\n"
            )
            .0,
            "Host a\n\nHost new1\n\nHost b\n\nHost z\n\nHost new2\n"
        );
        // Entries in another order: the vault's stays, with a warning.
        let (config, warnings) = merged("Host a\n\nHost b\n", "Host b\nHost a\n");
        assert_eq!(config, "Host a\n\nHost b\n");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("Host a"), "{warnings:?}");
        // The comments above a new entry go with it, in the vault's line endings.
        assert_eq!(
            merged(
                "Host a\n  X y\n",
                "Host a\r\n  X y\r\n# about new\r\nHost new\r\n  HostName n\r\n"
            )
            .0,
            "Host a\n  X y\n\n# about new\nHost new\n  HostName n\n"
        );
    }

    #[test]
    fn a_changed_preamble_adds_its_missing_lines() {
        let vault = "ServerAliveInterval 30\n\nHost a\n  HostName a1\n";
        let file = "AddKeysToAgent yes\nServerAliveInterval 60\n\nHost a\n  HostName a1\n";
        let mut entries = incoming(file);
        classify(vault, &mut entries);
        assert_eq!(entries[0].status, Status::Changed);
        let (config, warnings) = merged(vault, file);
        assert_eq!(
            config,
            "ServerAliveInterval 30\nAddKeysToAgent yes\nServerAliveInterval 60\n\nHost a\n  \
             HostName a1\n"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("ServerAliveInterval 30"),
            "{warnings:?}"
        );
        // Every line there already: the same.
        let mut entries = incoming("ServerAliveInterval 30\nHost a\n  HostName a1\n");
        classify(vault, &mut entries);
        assert_eq!(entries[0].status, Status::Same);
        // No preamble in the vault: the file's options go first.
        assert_eq!(
            merged("Host a\n  HostName a1\n", "User me\n\nHost b\n").0,
            "User me\n\nHost a\n  HostName a1\n\nHost b\n"
        );
    }

    #[test]
    fn imported_entries_leave_the_user_config_with_the_include_first() {
        let include = "Include \"/run/keyward/managed.conf\"\n";
        let file = format!(
            "# mine\nServerAliveInterval 5\nInclude ~/.orbstack/ssh/config\n\nHost a\n  HostName \
             a1\n# about b\nHost b\n  HostName b1\n# about c\nHost c\n  HostName c1\n{include}"
        );
        let home = Path::new("/home/me");
        let managed = Path::new("/run/keyward/managed.conf");
        let mut entries = incoming(&file);
        // b was in the vault already (its comment stays); a and c are new.
        for entry in &mut entries {
            entry.status = if entry.label == "Host b" {
                Status::Same
            } else {
                Status::New
            };
        }
        let own = |line: &str| without_include_paths(line, home, |p| same_path(p, managed));
        let out = without_imported(&file, &entries, own, include);
        assert_eq!(
            out,
            format!("{include}# mine\nInclude ~/.orbstack/ssh/config\n\n# about b\n")
        );
        // keyward's path goes from an Include line; the others stay.
        assert_eq!(own("Include /run/keyward/./managed.conf\n"), None);
        assert_eq!(
            own("Include x.conf \"/run/keyward/managed.conf\" 'y z.conf' # mine\n").as_deref(),
            Some("Include x.conf 'y z.conf' # mine\n")
        );
        assert_eq!(
            own("Include other.conf\n").as_deref(),
            Some("Include other.conf\n")
        );
        let in_ssh = |line: &str| {
            without_include_paths(line, home, |p| {
                same_path(p, Path::new("/home/me/.ssh/keyward.conf"))
            })
        };
        assert_eq!(in_ssh("Include keyward.conf\n"), None);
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

    #[test]
    fn identity_files_are_found_through_includes_and_tokens() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir_all(ssh.join("config.d")).unwrap();
        fs::write(
            ssh.join("config.d/a.conf"),
            "Host a\n  IdentityFile ~/.ssh/id_a\n",
        )
        .unwrap();
        fs::write(
            ssh.join("config.d/skip.txt"),
            "IdentityFile ~/.ssh/not_this\n",
        )
        .unwrap();
        let config = "Include config.d/*.conf\nHost b\n  IdentityFile ~/.ssh/%r_key\n";
        let named = named_identity_files(config, home.path()).unwrap();
        let named = |file: &str| named.iter().any(|p| names(p, &ssh.join(file)));
        assert!(named("id_a") && named("deploy_key"));
        assert!(!named("not_this") && !named("id_other"));
        // An Include that cannot be followed: anything may be named.
        assert!(named_identity_files("Include ~/dir*/x\n", home.path()).is_none());
        // ssh reads a relative path from where it runs, ~user from another
        // home: such a line may name the file wherever it is.
        let named = named_identity_files(
            "Host c\n  IdentityFile .ssh/vps\n  IdentityFile ~other/.ssh/work\n",
            home.path(),
        )
        .unwrap();
        assert!(named.iter().any(|p| names(p, &ssh.join("vps"))));
        assert!(named.iter().any(|p| names(p, &ssh.join("work"))));
        assert!(!named.iter().any(|p| names(p, &ssh.join("other"))));
    }

    #[test]
    fn comments_stay_with_the_entries_they_describe() {
        // A trailing comment of an imported entry goes with it into the vault.
        let (config, _) = merged(
            "Host a\n  X y\n",
            "Host n\n  HostName n1\n  # Port 2222\n\nHost a\n  X y\n",
        );
        assert!(
            config.contains("Host n\n  HostName n1\n  # Port 2222\n"),
            "{config}"
        );
        // A file's header comment stays in the file, not with its first host.
        let file = "# my laptop's config\nHost n\n  HostName n1\n";
        let (config, _) = merged("Host a\n  X y\n", file);
        assert!(!config.contains("laptop"), "{config}");
        let mut entries = incoming(file);
        for entry in &mut entries {
            entry.status = Status::New;
        }
        assert_eq!(
            without_imported(file, &entries, |l| Some(l.to_owned()), "Include \"/k\"\n"),
            "Include \"/k\"\n# my laptop's config\n"
        );
        // Removing a host keeps a comment right above the next one.
        let mut config = "Host a\n  HostName x\n  # my NAS\nHost nas\n".to_owned();
        remove_host(&mut config, "a").unwrap();
        assert_eq!(config, "  # my NAS\nHost nas\n");
    }

    #[test]
    fn the_editor_sees_each_entry_with_the_comment_above_it() {
        let config = "# top\nUser me\n\n# Work jump host\nHost bastion\n    HostName b.example\n    \
                      Port 2222\n\n# Defaults\nHost *\n    ServerAliveInterval 30\n";
        let views = views(config, &[]);
        assert_eq!(views.len(), 3);
        let global = &views[0];
        assert_eq!(global.kind, "global");
        assert_eq!(global.options, [("User".to_owned(), "me".to_owned())]);
        // "# Work jump host" describes bastion, not the preamble.
        assert!(!global.text.contains("Work"));
        let bastion = &views[1];
        assert_eq!(bastion.comment, ["# Work jump host"]);
        assert_eq!(bastion.host.as_ref().unwrap().port, Some(2222));
        assert_eq!(
            bastion.options,
            [
                ("HostName".to_owned(), "b.example".to_owned()),
                ("Port".to_owned(), "2222".to_owned())
            ]
        );
        // What a raw edit replaces keeps the blank line, not "# Defaults".
        assert!(bastion.raw.ends_with("Port 2222\n\n"));
        let wildcard = &views[2];
        assert_eq!(wildcard.comment, ["# Defaults"]);
        assert!(wildcard.host.is_none());
        assert_eq!(wildcard.patterns, ["*"]);
    }

    #[test]
    fn removing_or_replacing_an_entry_keeps_the_comment_of_the_next() {
        let config = "User me\nHost a\n    Port 1\n# about b\nHost b\n    Port 2\n";
        let mut removed = config.to_owned();
        remove_entry(&mut removed, 1).unwrap();
        assert_eq!(removed, "User me\n# about b\nHost b\n    Port 2\n");
        let mut replaced = config.to_owned();
        replace_entry(&mut replaced, 1, "Host a\n    Port 3\n").unwrap();
        assert_eq!(
            replaced,
            "User me\nHost a\n    Port 3\n# about b\nHost b\n    Port 2\n"
        );
        // The preamble takes settings only.
        let mut global = config.to_owned();
        assert!(replace_entry(&mut global, 0, "User you\nHost x\n").is_err());
        replace_entry(&mut global, 0, "User you\n").unwrap();
        assert!(global.starts_with("User you\nHost a\n"));
        // Any other entry stays one Host or Match block.
        assert!(replace_entry(&mut global, 1, "Host a\nHost c\n").is_err());
        assert!(replace_entry(&mut global, 1, "Port 4\n").is_err());
    }
}
