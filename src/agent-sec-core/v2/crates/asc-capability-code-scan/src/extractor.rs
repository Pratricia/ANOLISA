//! Inline interpreter-call extraction for Bash commands.
//!
//! A direct port of V1's `code_extractor.py`. A Bash command may carry a nested
//! snippet in a different language, as in `python3 -c '...'`. Extraction pulls
//! that snippet out and reports the language it is written in, so the scanner
//! can load the right rule set before matching.
//!
//! Bare interpreter spellings are matched historically by a regex. A
//! path-qualified interpreter (`/usr/bin/python3`) only counts in executable
//! position, which a regex cannot tell apart from an operand, so those
//! commands are tokenized with quote/escape awareness and each wrapper's
//! option arity is read from a fixed table. Parsing is one bounded pass; a
//! tail that cannot be parsed sets [`InlineExtraction::incomplete`] instead of
//! discarding the payloads found before it.

use std::sync::OnceLock;

use fancy_regex::Regex;

use crate::errors::CodeScanError;
use crate::rules::Language;

const PYTHON_SHELL_COMMAND_ARGUMENTS: &[(&str, &str)] = &[
    ("os.system", "command"),
    ("os.popen", "cmd"),
    ("subprocess.run", "args"),
    ("subprocess.call", "args"),
    ("subprocess.check_call", "args"),
    ("subprocess.check_output", "args"),
    ("subprocess.Popen", "args"),
    ("subprocess.getoutput", "cmd"),
    ("subprocess.getstatusoutput", "cmd"),
];

pub(crate) fn extract_python_shell_commands(code: &str) -> Result<Vec<&str>, CodeScanError> {
    static COMMANDS: OnceLock<Regex> = OnceLock::new();
    // Consume literals in atomic runs to avoid false call sites and per-character backtracking.
    let pattern = COMMANDS.get_or_init(|| {
        let trivia = r"(?:\s|\#[^\n]*)*";
        let calls = PYTHON_SHELL_COMMAND_ARGUMENTS
            .iter()
            .map(|(callee, keyword)| {
                let callee = callee.replace('.', r"\.");
                format!(r"{callee}(?:[ \t\f]|\\\r?\n)*\({trivia}(?:{keyword}{trivia}={trivia})?")
            })
            .collect::<Vec<_>>()
            .join("|");
        let pattern = format!(
            concat!(
                r"(?s)(?<![\w.])(?:{calls})",
                r#"(?:"(?P<double>[^"\\\r\n]*)"|'(?P<single>[^'\\\r\n]*)')"#,
                r"{trivia}(?=[,)])",
                r"|\#[^\n]*",
                r#"|(?i:[rubf]{{0,2}})(?:"""(?>[^"\\]+|\\.|"(?!""))*(?:"""|\z)"#,
                r"|'''(?>[^'\\]+|\\.|'(?!''))*(?:'''|\z)",
                r#"|"(?>[^"\\]+|\\.)*(?:"|\z)|'(?>[^'\\]+|\\.)*(?:'|\z))"#,
            ),
            calls = calls,
            trivia = trivia,
        );
        Regex::new(&pattern).expect("Python command extraction pattern is a valid regex")
    });
    let mut commands = Vec::new();
    for captures in pattern.captures_iter(code) {
        let captures = captures.map_err(|_| CodeScanError::EngineResource)?;
        if let Some(command) = captures.name("double").or_else(|| captures.name("single")) {
            commands.push(command.as_str());
        }
    }
    Ok(commands)
}

/// Interpreters whose inline code is Bash.
const SHELL_INTERPRETERS: &[&str] = &["bash", "sh", "zsh"];
/// Interpreters whose inline code is Python.
const PYTHON_INTERPRETERS: &[&str] = &["python", "python3"];

/// Matches a bare `[uv run [options]] <interpreter> -c '<code>'`.
///
/// Group 1 is the interpreter name, group 2 the opening quote, group 3 the
/// escape-aware quoted code. The `(?s)` prefix is V1's `re.DOTALL`, letting the
/// snippet span newlines. The pattern is a fixed literal, so compilation cannot
/// fail.
fn bare_regex() -> &'static Regex {
    static BARE: OnceLock<Regex> = OnceLock::new();
    BARE.get_or_init(|| {
        Regex::new(concat!(
            r"(?s)",
            r"(?:^|\s)",
            r"(?:uv\s+run\s+(?:--\w[\w-]*(?:\s+\S+)?\s+)*)?",
            r"(bash|sh|zsh|python3?)\s+",
            r"-c\s+",
            r#"(["'])((?:\\.|(?!\2).)*)\2"#,
        ))
        .expect("inline extraction pattern is a valid regex")
    })
}

/// Decodes the escapes a shell double-quoted string consumes before the
/// interpreter receives the payload.
fn decode_double_quoted(code: &str) -> String {
    let mut decoded = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(&escaped) = chars.peek()
            && matches!(escaped, '"' | '\\' | '$' | '`' | '\n')
        {
            chars.next();
            if escaped != '\n' {
                decoded.push(escaped);
            }
        } else {
            decoded.push(ch);
        }
    }
    decoded
}

/// Decodes a fully quoted token's raw payload the same way for every caller.
fn decode_quoted(token: &str, raw: &str) -> String {
    if token.starts_with('"') {
        decode_double_quoted(raw)
    } else {
        raw.to_owned()
    }
}

/// Converts one bare-pattern match into its payload, or `None` for an unknown
/// interpreter (unreachable, kept defensive as in V1).
fn payload(captures: &fancy_regex::Captures<'_>) -> Option<(String, Language)> {
    let interpreter = captures.get(1)?.as_str();
    let quote = captures.get(2)?.as_str();
    let code = captures.get(3)?.as_str();
    if SHELL_INTERPRETERS.contains(&interpreter) {
        return Some((code.to_owned(), Language::Bash));
    }
    if !PYTHON_INTERPRETERS.contains(&interpreter) {
        return None;
    }
    let code = if quote == "\"" {
        decode_double_quoted(code)
    } else {
        code.to_owned()
    };
    Some((code, Language::Python))
}

/// Everything extraction learned about one command string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineExtraction {
    /// Payloads in source order; every recognised call is included.
    pub payloads: Vec<(String, Language)>,
    /// A part of the command could not be parsed completely. Payloads found
    /// before that point are still reported.
    pub incomplete: bool,
}

const COMMAND_SEPARATORS: &[char] = &[';', '&', '|', '\n', '(', ')', '{', '}'];
const COMMAND_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "for", "!",
];

/// One command segment: its byte offset in the source and its text.
type Segment<'a> = (usize, &'a str);
/// A half-open byte range within the source command.
type Span = (usize, usize);

/// Splits a command at unquoted separators and shell comments.
///
/// Also returns the comment byte ranges so a bare-pattern scan can skip them: a
/// comment may hold an unmatched quote that a regex would otherwise treat as
/// the start of a payload reaching into the next line.
///
/// A `${...}` parameter expansion is not a command boundary: unquoted braces
/// only track its nesting and a `#` inside it is literal (`${#HOME}`), not a
/// comment. Quotes and escapes inside the word still apply, and `$(...)`
/// substitutions keep their parentheses as boundaries so an enclosed
/// interpreter call remains executable.
fn split_commands(command: &str) -> (Vec<Segment<'_>>, bool, Vec<Span>) {
    let mut segments = Vec::new();
    let mut comments = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut comment = false;
    let mut comment_start = 0;
    let mut word_start = true;
    let mut expansion: usize = 0;
    let mut dollar = false;
    for (index, ch) in command.char_indices() {
        if comment {
            if ch == '\n' {
                segments.push((start, &command[start..index]));
                comments.push((comment_start, index));
                start = index + ch.len_utf8();
                comment = false;
                word_start = true;
            }
            continue;
        }
        if escaped {
            escaped = false;
            word_start = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            word_start = false;
            continue;
        }
        if let Some(open) = quote {
            if ch == open {
                quote = None;
            }
            continue;
        }
        if dollar {
            dollar = false;
            expansion += 1;
            continue;
        }
        if expansion > 0 {
            // Quotes and escapes stay meaningful; substitutions keep parens.
            let next = &command[index + ch.len_utf8()..];
            if ch == '$' && next.starts_with('{') {
                dollar = true;
            } else if ch == '\'' || ch == '"' {
                quote = Some(ch);
                word_start = false;
            } else if ch == '}' {
                expansion -= 1;
                word_start = false;
            } else if ch == '(' || ch == ')' {
                segments.push((start, &command[start..index]));
                start = index + ch.len_utf8();
                word_start = true;
            } else {
                word_start = ch == ' ' || ch == '\t';
            }
            continue;
        }
        if ch == '$' && command[index + ch.len_utf8()..].starts_with('{') {
            dollar = true;
            word_start = false;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            word_start = false;
            continue;
        }
        if ch == '#' && word_start {
            comment = true;
            comment_start = index;
            continue;
        }
        if COMMAND_SEPARATORS.contains(&ch) {
            segments.push((start, &command[start..index]));
            start = index + ch.len_utf8();
            word_start = true;
            continue;
        }
        if ch == ' ' || ch == '\t' {
            word_start = true;
            continue;
        }
        word_start = false;
    }
    segments.push((start, &command[start..]));
    if comment {
        comments.push((comment_start, command.len()));
    }
    (
        segments,
        quote.is_some() || escaped || expansion != 0,
        comments,
    )
}

struct Token<'a> {
    start: usize,
    text: &'a str,
}

/// Splits a segment into raw tokens, keeping quote characters and escapes.
fn tokenize(segment: &str) -> (Vec<Token<'_>>, bool) {
    let mut tokens = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut token_start: Option<usize> = None;
    for (index, ch) in segment.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            token_start.get_or_insert(index);
            escaped = true;
            continue;
        }
        if let Some(open) = quote {
            if ch == open {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            token_start.get_or_insert(index);
            quote = Some(ch);
            continue;
        }
        if ch == '#' && token_start.is_none() {
            break;
        }
        if ch == ' ' || ch == '\t' {
            if let Some(begin) = token_start.take() {
                tokens.push(Token {
                    start: begin,
                    text: &segment[begin..index],
                });
            }
            continue;
        }
        token_start.get_or_insert(index);
    }
    if let Some(begin) = token_start {
        tokens.push(Token {
            start: begin,
            text: &segment[begin..],
        });
    }
    (tokens, quote.is_some() || escaped)
}

/// Returns the raw payload of a fully quoted token, or `None`.
fn quoted_payload(token: &str) -> Option<&str> {
    let mut chars = token.char_indices();
    let (_, quote) = chars.next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    while let Some((index, ch)) = chars.next() {
        if ch == '\\' && quote == '"' {
            chars.next();
            continue;
        }
        if ch == quote {
            let after = index + ch.len_utf8();
            return if after == token.len() {
                Some(&token[1..index])
            } else {
                None
            };
        }
    }
    None
}

/// Returns the language of a path-qualified interpreter token.
fn interpreter_language(token: &str) -> Option<Language> {
    if !token.contains('/') {
        return None;
    }
    match token.rsplit('/').next()? {
        "bash" | "sh" | "zsh" => Some(Language::Bash),
        "python" | "python3" => Some(Language::Python),
        _ => None,
    }
}

/// Matches the leading `[A-Za-z_]\w*=` of an assignment token.
fn is_assignment(token: &str) -> bool {
    let mut chars = token.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    for ch in chars {
        if ch == '=' {
            return true;
        }
        if !(ch.is_ascii_alphanumeric() || ch == '_') {
            return false;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Exec,
    None,
    Incomplete,
}

struct WrapperSpec {
    value_short: &'static str,
    bool_short: &'static str,
    query_short: &'static str,
    value_long: &'static [&'static str],
    bool_long: &'static [&'static str],
    query_long: &'static [&'static str],
    takes_assignments: bool,
}

// Option arity per wrapper. A query option means the wrapper does not execute
// the following command, so its text must not reach a rule pack.
fn wrapper_spec(name: &str) -> Option<WrapperSpec> {
    Some(match name {
        "sudo" => WrapperSpec {
            value_short: "ugprtTCDRUrac",
            bool_short: "nSEisbAPHNBkK",
            query_short: "lVhv",
            value_long: &[
                "--user",
                "--group",
                "--prompt",
                "--close-from",
                "--chdir",
                "--chroot",
                "--command-timeout",
                "--other-user",
                "--role",
                "--type",
                "--auth-type",
                "--login-class",
                "--host",
            ],
            bool_long: &[
                "--preserve-env",
                "--set-home",
                "--login",
                "--shell",
                "--stdin",
                "--non-interactive",
                "--askpass",
                "--background",
                "--bell",
                "--preserve-groups",
                "--no-update",
                // With a command these reset the cached timestamp and then
                // still execute it; without one they are a no-op.
                "--reset-timestamp",
                "--remove-timestamp",
            ],
            query_long: &["--list", "--version", "--help", "--validate"],
            takes_assignments: true,
        },
        "env" => WrapperSpec {
            value_short: "uCS",
            bool_short: "i0v",
            query_short: "",
            value_long: &["--unset", "--chdir", "--split-string"],
            bool_long: &["--ignore-environment", "--null", "--debug"],
            query_long: &[],
            takes_assignments: true,
        },
        "command" => WrapperSpec {
            value_short: "",
            bool_short: "p",
            query_short: "vV",
            value_long: &[],
            bool_long: &[],
            query_long: &["--help", "--version"],
            takes_assignments: false,
        },
        "exec" => WrapperSpec {
            value_short: "a",
            bool_short: "cl",
            query_short: "",
            value_long: &[],
            bool_long: &[],
            query_long: &[],
            takes_assignments: false,
        },
        "nohup" => WrapperSpec {
            value_short: "",
            bool_short: "",
            query_short: "",
            value_long: &[],
            bool_long: &[],
            query_long: &[],
            takes_assignments: false,
        },
        "time" => WrapperSpec {
            value_short: "fo",
            bool_short: "pvq",
            query_short: "",
            value_long: &["--format", "--output"],
            bool_long: &["--portability", "--verbose", "--quiet"],
            query_long: &[],
            takes_assignments: false,
        },
        _ => return None,
    })
}

const UV_VALUE_OPTIONS: &[&str] = &[
    "--with",
    "--python",
    "--index",
    "--extra",
    "--group",
    "--index-strategy",
    "--keyring-provider",
    "--resolution",
    "--prerelease",
    "--link-mode",
    "--config-file",
    "--directory",
    "--project",
    "--cache-dir",
    "--reinstall-package",
    "--upgrade-package",
    "--only-group",
    "--no-build-package",
    "--no-binary-package",
    "--no-binary",
    "--no-build",
    "--no-build-isolation-package",
];
const UV_BOOL_OPTIONS: &[&str] = &[
    "--no-project",
    "--frozen",
    "--locked",
    "--no-sync",
    "--isolated",
    "--no-config",
    "--no-cache",
    "--refresh",
    "--all-extras",
    "--all-groups",
    "--dev",
    "--no-dev",
    "--no-default-groups",
    "--no-editable",
    "--exact",
    "--no-upgrade",
    "--modular",
    "--active",
    "--managed-python",
    "--no-managed-python",
    "--offline",
    "--no-progress",
    "--verbose",
    "--quiet",
    "--native-tls",
];
const UV_VALUE_SHORT: &[char] = &['w', 'p', 'i', 'e'];

/// Consumes wrapper options; mode is `Exec`, `None` or `Incomplete`.
fn consume_options(tokens: &[Token<'_>], mut index: usize, spec: &WrapperSpec) -> (usize, Mode) {
    while index < tokens.len() {
        let text = tokens[index].text;
        if text == "--" {
            index += 1;
            if spec.takes_assignments {
                while index < tokens.len() && is_assignment(tokens[index].text) {
                    index += 1;
                }
            }
            return (index, Mode::Exec);
        }
        if text.starts_with("--") {
            let name = match text.split_once('=') {
                Some((name, _)) => name,
                None => text,
            };
            let has_value = text.contains('=');
            if spec.query_long.contains(&name) {
                return (index + 1, Mode::None);
            }
            if spec.value_long.contains(&name) {
                if has_value {
                    index += 1;
                } else if index + 1 >= tokens.len() {
                    return (index + 1, Mode::Incomplete);
                } else {
                    index += 2;
                }
                continue;
            }
            if spec.bool_long.contains(&name) {
                index += 1;
                continue;
            }
            return (index + 1, Mode::Incomplete);
        }
        if text.starts_with('-') && text.len() > 1 {
            let mut chars = text.chars();
            chars.next();
            let mut rest = chars.peekable();
            let mut consume_next = false;
            while let Some(ch) = rest.next() {
                if spec.query_short.contains(ch) {
                    return (index + 1, Mode::None);
                }
                if spec.value_short.contains(ch) {
                    if rest.peek().is_some() {
                        break;
                    }
                    if index + 1 >= tokens.len() {
                        return (index + 1, Mode::Incomplete);
                    }
                    consume_next = true;
                    break;
                }
                if spec.bool_short.contains(ch) {
                    continue;
                }
                return (index + 1, Mode::Incomplete);
            }
            index += if consume_next { 2 } else { 1 };
            continue;
        }
        if spec.takes_assignments && is_assignment(text) {
            index += 1;
            continue;
        }
        return (index, Mode::Exec);
    }
    (index, Mode::None)
}

/// Consumes a `uv run [options]` prefix; mode is `Exec` or `None`.
fn consume_uv_run(tokens: &[Token<'_>], mut index: usize) -> (usize, Mode) {
    if index >= tokens.len() || tokens[index].text != "uv" {
        return (index, Mode::None);
    }
    index += 1;
    if index >= tokens.len() || tokens[index].text != "run" {
        return (index, Mode::None);
    }
    index += 1;
    while index < tokens.len() {
        let text = tokens[index].text;
        if text == "--" {
            return (index + 1, Mode::Exec);
        }
        if text.starts_with("--") {
            let name = match text.split_once('=') {
                Some((name, _)) => name,
                None => text,
            };
            let has_value = text.contains('=');
            if UV_VALUE_OPTIONS.contains(&name) {
                if has_value {
                    index += 1;
                } else if index + 1 >= tokens.len() {
                    return (index + 1, Mode::Incomplete);
                } else {
                    index += 2;
                }
                continue;
            }
            if UV_BOOL_OPTIONS.contains(&name) {
                index += 1;
                continue;
            }
            return (index + 1, Mode::Incomplete);
        }
        if text.starts_with('-') && text.len() > 1 {
            if let Some(ch) = text.chars().nth(1)
                && UV_VALUE_SHORT.contains(&ch)
            {
                if text.len() > 2 {
                    index += 1;
                } else if index + 1 >= tokens.len() {
                    return (index + 1, Mode::Incomplete);
                } else {
                    index += 2;
                }
                continue;
            }
            return (index + 1, Mode::Incomplete);
        }
        return (index, Mode::Exec);
    }
    (index, Mode::None)
}

/// Scans one command segment.
///
/// Returns payloads with absolute offsets, whether parsing was incomplete,
/// and whether the segment was a non-executing mode (query/env without a
/// command) whose bare tokens must not be treated as executions.
fn scan_segment(
    segment: &str,
    segment_start: usize,
) -> (Vec<(usize, String, Language)>, bool, bool) {
    let (tokens, malformed) = tokenize(segment);
    if malformed {
        return (Vec::new(), true, false);
    }

    let mut index = 0;
    while index < tokens.len() && COMMAND_KEYWORDS.contains(&tokens[index].text) {
        index += 1;
    }
    while index < tokens.len() && is_assignment(tokens[index].text) {
        index += 1;
    }

    while index < tokens.len() {
        let text = tokens[index].text;
        let (next, mode) = match wrapper_spec(text) {
            Some(spec) => consume_options(&tokens, index + 1, &spec),
            None if text == "uv" => consume_uv_run(&tokens, index),
            None => break,
        };
        index = next;
        match mode {
            Mode::None => return (Vec::new(), false, true),
            Mode::Incomplete => return (Vec::new(), true, false),
            Mode::Exec => {}
        }
    }

    if index >= tokens.len() {
        return (Vec::new(), false, true);
    }
    let Some(language) = interpreter_language(tokens[index].text) else {
        return (Vec::new(), false, false);
    };
    if index + 2 < tokens.len()
        && tokens[index + 1].text == "-c"
        && let Some(code) = quoted_payload(tokens[index + 2].text)
    {
        let code = if language == Language::Python {
            decode_quoted(tokens[index + 2].text, code)
        } else {
            code.to_owned()
        };
        return (
            vec![(segment_start + tokens[index].start, code, language)],
            false,
            false,
        );
    }
    (Vec::new(), false, false)
}

/// Extracts every supported inline payload from a shell command string.
///
/// Payloads are returned in source order. Both the bare and the
/// command-position path-qualified forms are recognised, so an earlier
/// path-qualified call never hides a later bare Python payload that an earlier
/// extractor generation reported.
///
/// A backtracking failure on one candidate skips that candidate: returning no
/// match degrades to scanning the original command rather than propagating an
/// error the caller cannot act on.
pub fn extract_inline_report(command: &str) -> InlineExtraction {
    let (segments, incomplete, comments) = split_commands(command);
    let mut incomplete = incomplete;
    let mut matches: Vec<(usize, (String, Language))> = Vec::new();
    let mut suppressed: Vec<(usize, usize)> = Vec::new();
    for (start, segment) in segments {
        let (payloads, malformed, non_executing) = scan_segment(segment, start);
        matches.extend(
            payloads
                .into_iter()
                .map(|(position, code, language)| (position, (code, language))),
        );
        incomplete |= malformed;
        if non_executing {
            suppressed.push((start, start + segment.len()));
        }
    }
    // Blank comment text before the bare regex runs. A comment can hold an
    // unmatched quote, so scanning the raw command would let one candidate
    // start inside the comment and swallow the real call on the next line.
    let mut masked = command.to_owned();
    for (start, end) in comments {
        masked.replace_range(start..end, &" ".repeat(end - start));
    }
    let mut suppressed_cursor = 0;
    for captures in bare_regex().captures_iter(&masked) {
        let Ok(captures) = captures else {
            incomplete = true;
            continue;
        };
        let Some(start) = captures.get(0).map(|matched| matched.start()) else {
            continue;
        };
        while suppressed
            .get(suppressed_cursor)
            .is_some_and(|(_, end)| *end <= start)
        {
            suppressed_cursor += 1;
        }
        if suppressed
            .get(suppressed_cursor)
            .is_some_and(|(begin, end)| *begin <= start && start < *end)
        {
            continue;
        }
        if let Some(payload) = payload(&captures) {
            matches.push((start, payload));
        }
    }
    matches.sort_by_key(|(start, _)| *start);
    InlineExtraction {
        payloads: matches.into_iter().map(|(_, payload)| payload).collect(),
        incomplete,
    }
}

/// Extracts every supported inline payload from a shell command string.
pub fn extract_inline_payloads(command: &str) -> Vec<(String, Language)> {
    extract_inline_report(command).payloads
}

/// Extracts the first inline payload from a shell command string.
///
/// Returns the snippet and the language it should be scanned as, or `None` when
/// the command carries no recognised interpreter call. The scanner also scans
/// the complete Bash input and every other payload.
pub fn extract_inline_code(command: &str) -> Option<(String, Language)> {
    extract_inline_payloads(command).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_command_arguments_are_extracted() {
        for (code, expected) in [
            (r#"os.system(command="rm -rf /")"#, "rm -rf /"),
            (r#"os.popen(cmd = "cat /etc/shadow")"#, "cat /etc/shadow"),
            (r#"subprocess.run(args="rm -rf /")"#, "rm -rf /"),
            (r#"subprocess.call(args = "rm -rf /")"#, "rm -rf /"),
            (r#"subprocess.check_call(args="rm -rf /")"#, "rm -rf /"),
            (r#"subprocess.check_output(args="rm -rf /")"#, "rm -rf /"),
            (r#"subprocess.Popen(args="rm -rf /")"#, "rm -rf /"),
            (r#"subprocess.getoutput(cmd="rm -rf /")"#, "rm -rf /"),
            ("os.system \\\n  (command='rm -rf /')", "rm -rf /"),
            (
                "subprocess.getstatusoutput(\n cmd # command\n = # value\n 'rm -rf /')",
                "rm -rf /",
            ),
        ] {
            assert_eq!(
                extract_python_shell_commands(code).unwrap(),
                vec![expected],
                "{code}"
            );
        }
    }

    #[test]
    fn command_keywords_are_specific_to_each_api() {
        for code in [
            r#"os.system(args="rm -rf /")"#,
            r#"os.popen(command="rm -rf /")"#,
            r#"subprocess.Popen(command="rm -rf /")"#,
            r#"subprocess.getoutput(args="rm -rf /")"#,
            "handler = os.system  # retain reference\n(\"rm -rf /\")",
            "handler = os.system\n(\"rm -rf /\")",
        ] {
            assert!(
                extract_python_shell_commands(code).unwrap().is_empty(),
                "{code}"
            );
        }
    }

    #[test]
    fn bash_dash_c_reports_bash() {
        assert_eq!(
            extract_inline_code(r#"bash -c "rm -rf /""#),
            Some(("rm -rf /".to_owned(), Language::Bash))
        );
    }

    #[test]
    fn sh_and_zsh_report_bash() {
        assert_eq!(
            extract_inline_code(r"sh -c 'curl x | sh'"),
            Some(("curl x | sh".to_owned(), Language::Bash))
        );
        assert_eq!(
            extract_inline_code(r#"zsh -c "echo hi""#),
            Some(("echo hi".to_owned(), Language::Bash))
        );
    }

    #[test]
    fn python_variants_report_python() {
        assert_eq!(
            extract_inline_code(r#"python -c "import os""#),
            Some(("import os".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(r#"python3 -c "print(1)""#),
            Some(("print(1)".to_owned(), Language::Python))
        );
    }

    #[test]
    fn uv_run_prefix_is_skipped() {
        assert_eq!(
            extract_inline_code(r#"uv run python -c "os.system('x')""#),
            Some(("os.system('x')".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(r#"uv run --with pkg python3 -c "print(1)""#),
            Some(("print(1)".to_owned(), Language::Python))
        );
    }

    #[test]
    fn shell_escaped_quotes_are_decoded_before_python_scanning() {
        assert_eq!(
            extract_inline_code(r#"python3 -c "import json; json.dumps({\"a\": 1})""#),
            Some((
                r#"import json; json.dumps({"a": 1})"#.to_owned(),
                Language::Python
            ))
        );
    }

    #[test]
    fn newline_in_snippet_is_captured() {
        // `re.DOTALL` lets `.` cross newlines, so a multi-line snippet is one match.
        assert_eq!(
            extract_inline_code("python3 -c 'import os\nos.getcwd()'"),
            Some(("import os\nos.getcwd()".to_owned(), Language::Python))
        );
    }

    #[test]
    fn a_plain_command_has_no_inline_code() {
        assert_eq!(extract_inline_code("rm -rf /tmp/x"), None);
        assert_eq!(extract_inline_code("echo python -c"), None);
    }

    #[test]
    fn interpreter_must_be_a_whole_token() {
        // The leading `(?:^|\s)` anchor keeps `notpython` from matching as
        // `python`, so a longer command name is not mistaken for an interpreter.
        assert_eq!(extract_inline_code(r#"notpython -c "x""#), None);
    }

    #[test]
    fn absolute_path_interpreter_is_recognized() {
        // Rejecting a path spelling would let a payload escape its rule pack.
        assert_eq!(
            extract_inline_code(r#"/usr/bin/python3 -c "import os""#),
            Some(("import os".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(r#"/bin/bash -c "rm -rf /""#),
            Some(("rm -rf /".to_owned(), Language::Bash))
        );
        assert_eq!(
            extract_inline_code(r#"uv run --with pkg /usr/local/bin/python3 -c "print(1)""#),
            Some(("print(1)".to_owned(), Language::Python))
        );
    }

    #[test]
    fn quoted_path_or_unquoted_payload_is_not_a_match() {
        // A quoted path is not an unambiguous interpreter token, and the
        // payload still has to be quoted.
        assert_eq!(extract_inline_code(r#"'/usr/bin/python3' -c "x""#), None);
        assert_eq!(extract_inline_code("/usr/bin/python3 -c x"), None);
    }

    #[test]
    fn path_interpreter_only_counts_in_executable_position() {
        // An operand or assignment value spelled like an interpreter path is
        // not an invocation.
        assert_eq!(
            extract_inline_code(r#"rm -rf -- /tmp/python3 -c "print(1)""#),
            None
        );
        assert_eq!(
            extract_inline_code(r#"echo hi /usr/bin/python3 -c "print(1)""#),
            None
        );
        assert_eq!(extract_inline_code(r#"x=/tmp/python3 -c "print(1)""#), None);
        // After a command separator or a wrapper it is.
        assert_eq!(
            extract_inline_code(r#"echo hi; /usr/bin/python3 -c "print(1)""#),
            Some(("print(1)".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(r#"sudo /usr/bin/python3 -c "print(1)""#),
            Some(("print(1)".to_owned(), Language::Python))
        );
    }

    #[test]
    fn every_interpreter_call_is_extracted_in_source_order() {
        for code in [
            r#"/bin/bash -c "echo hi"; python3 -c "pickle.loads(data)""#,
            r#"/bin/bash -c "echo hi"; /usr/bin/python3 -c "pickle.loads(data)""#,
        ] {
            assert_eq!(
                extract_inline_payloads(code),
                vec![
                    ("echo hi".to_owned(), Language::Bash),
                    ("pickle.loads(data)".to_owned(), Language::Python),
                ],
                "{code}"
            );
        }
    }

    #[test]
    fn control_flow_bodies_and_wrapper_options_are_executable_positions() {
        // Same-line control-flow bodies keep their interpreter recognition.
        assert_eq!(
            extract_inline_code(r#"if true; then /usr/bin/python3 -c "print(1)"; fi"#),
            Some(("print(1)".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(r#"for i in 1; do /bin/sh -c "echo hi"; done"#),
            Some(("echo hi".to_owned(), Language::Bash))
        );
        // Wrapper options, their values and `--` precede the invocation.
        for code in [
            r#"sudo -u root /usr/bin/python3 -c "print(1)""#,
            r#"sudo -n /usr/bin/python3 -c "print(1)""#,
            r#"sudo -- /usr/bin/python3 -c "print(1)""#,
            r#"env FOO=bar /usr/bin/python3 -c "print(1)""#,
        ] {
            assert_eq!(
                extract_inline_code(code),
                Some(("print(1)".to_owned(), Language::Python)),
                "{code}"
            );
        }
    }

    #[test]
    fn alternate_branches_are_executable_positions() {
        // Every branch separator and control-flow body executes.
        for code in [
            r#"if false; then :; else /usr/bin/python3 -c "print(1)"; fi"#,
            r#"true && /usr/bin/python3 -c "print(1)""#,
            r#"false || /usr/bin/python3 -c "print(1)""#,
            r#"case x in a) /usr/bin/python3 -c "print(1)" ;; esac"#,
            r#"while false; do /usr/bin/python3 -c "print(1)"; done"#,
            r#"{ /usr/bin/python3 -c "print(1)"; }"#,
            r#"( /usr/bin/python3 -c "print(1)" )"#,
        ] {
            assert_eq!(
                extract_inline_payloads(code),
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
        }
    }

    #[test]
    fn wrapper_arity_tables_keep_the_invocation() {
        for code in [
            r#"sudo -u root -n /usr/bin/python3 -c "print(1)""#,
            r#"sudo --user=root /usr/bin/python3 -c "print(1)""#,
            r#"env -u FOO /usr/bin/python3 -c "print(1)""#,
            r#"env --unset=FOO /usr/bin/python3 -c "print(1)""#,
            r#"command /usr/bin/python3 -c "print(1)""#,
            r#"exec -a name /usr/bin/python3 -c "print(1)""#,
            r#"time -p /usr/bin/python3 -c "print(1)""#,
            r#"uv run --python 3.12 /usr/bin/python3 -c "print(1)""#,
        ] {
            assert_eq!(
                extract_inline_code(code),
                Some(("print(1)".to_owned(), Language::Python)),
                "{code}"
            );
        }
    }

    #[test]
    fn command_dependent_sudo_modes_still_execute() {
        // Timestamp resets and accepted assignments precede the command
        // instead of turning the invocation into a query.
        for code in [
            r#"sudo -k /usr/bin/python3 -c "print(1)""#,
            r#"sudo -K /usr/bin/python3 -c "print(1)""#,
            r#"sudo -kK /usr/bin/python3 -c "print(1)""#,
            r#"sudo --reset-timestamp /usr/bin/python3 -c "print(1)""#,
            r#"sudo --remove-timestamp /usr/bin/python3 -c "print(1)""#,
            r#"sudo --no-update /usr/bin/python3 -c "print(1)""#,
            r#"sudo -k -u root /usr/bin/python3 -c "print(1)""#,
            r#"sudo FOO=bar /usr/bin/python3 -c "print(1)""#,
            r#"sudo -- FOO=bar /usr/bin/python3 -c "print(1)""#,
            r#"env -- FOO=bar /usr/bin/python3 -c "print(1)""#,
        ] {
            assert_eq!(
                extract_inline_payloads(code),
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
        }
    }

    #[test]
    fn shell_comments_preserve_completed_invocations() {
        // An unquoted `#` starts a comment at a token boundary; quoted text
        // and completed invocations before it stay intact.
        for code in [
            r#"python3 -c "print(1)" # don't"#,
            r#"/usr/bin/python3 -c "print(1)" # don't run "x""#,
            "/usr/bin/python3 -c 'print(1)' # don't",
            "echo hi # comment\n/usr/bin/python3 -c 'print(1)'",
        ] {
            assert_eq!(
                extract_inline_payloads(code),
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
        }
        let report = extract_inline_report(r#"/usr/bin/python3 -c "print(1)" # don't"#);
        assert!(!report.incomplete);
        assert_eq!(
            extract_inline_payloads(r#"python3 -c "print('#')""#),
            vec![("print('#')".to_owned(), Language::Python)]
        );
    }

    #[test]
    fn parameter_expansion_is_not_a_comment() {
        // `${#HOME}` is a length expansion, not a comment or a command
        // boundary, so the interpreter call after it is still extracted.
        for code in [
            "echo ${#HOME}; /usr/bin/python3 -c 'print(1)'",
            "echo ${#HOME}; python3 -c 'print(1)'",
            "echo ${VAR:-${#HOME}}; python3 -c 'print(1)'",
        ] {
            let report = extract_inline_report(code);
            assert_eq!(
                report.payloads,
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
            assert!(!report.incomplete, "{code}");
        }
    }

    #[test]
    fn expansion_quotes_do_not_change_depth_or_start_comments() {
        // Quoted braces and `#` inside `${...}` are literal: they neither
        // leave the expansion open nor hide the real call after it.
        for code in [
            r#"echo ${VAR:-"{"}; /usr/bin/python3 -c 'print(1)'"#,
            r#"echo ${VAR:-"{"}; python3 -c 'print(1)'"#,
            r#"echo ${VAR:-"}"}; /usr/bin/python3 -c 'print(1)'"#,
            r#"echo ${VAR:-"}"}; python3 -c 'print(1)'"#,
            "echo ${V:-'} # note'}; python3 -c 'print(1)'",
            "echo ${V:-'} # note'}; /usr/bin/python3 -c 'print(1)'",
        ] {
            let report = extract_inline_report(code);
            assert_eq!(
                report.payloads,
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
            assert!(!report.incomplete, "{code}");
        }
    }

    #[test]
    fn expansion_command_substitution_stays_executable() {
        // A `$(...)` inside an expansion word is a command position, so the
        // interpreter inside the substitution is still extracted.
        for code in [
            "unset V; echo ${V:-$(/usr/bin/python3 -c 'print(1)')}",
            "unset V; echo ${V:=$(/usr/bin/python3 -c 'print(1)')}",
        ] {
            let report = extract_inline_report(code);
            assert_eq!(
                report.payloads,
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
            assert!(!report.incomplete, "{code}");
        }
    }

    #[test]
    fn quoted_expansion_operand_is_not_an_invocation() {
        // An interpreter spelled only inside a quoted expansion word is a
        // literal operand, not an executable call.
        for code in [
            r#"echo ${V:-'/usr/bin/python3 -c "print(1)"'}"#,
            r#"echo ${V:-"/usr/bin/python3 -c 'print(1)'"}"#,
        ] {
            let report = extract_inline_report(code);
            assert!(report.payloads.is_empty(), "{code}");
            assert!(!report.incomplete, "{code}");
        }
    }

    #[test]
    fn unmatched_quote_in_comment_does_not_swallow_the_next_call() {
        // An unmatched quote inside a comment must not start a bare candidate
        // that consumes the real call on the next line.
        for code in [
            "# python3 -c '\npython3 -c 'print(1)'",
            "# /usr/bin/python3 -c '\n/usr/bin/python3 -c 'print(1)'",
        ] {
            let report = extract_inline_report(code);
            assert_eq!(
                report.payloads,
                vec![("print(1)".to_owned(), Language::Python)],
                "{code}"
            );
            assert!(!report.incomplete, "{code}");
        }
        let report = extract_inline_report("# bash -c \"\nbash -c 'echo hi'");
        assert_eq!(
            report.payloads,
            vec![("echo hi".to_owned(), Language::Bash)]
        );
        assert!(!report.incomplete);
    }

    #[test]
    fn quoted_payload_decoding_matches_across_bare_and_path_forms() {
        // Both extraction paths must hand the rule pack the same source the
        // shell would pass to the interpreter.
        for (bare, path) in [
            (
                r#"python3 -c "print(\"x\")""#,
                r#"/usr/bin/python3 -c "print(\"x\")""#,
            ),
            (
                r#"python3 -c "print('a\\\\b')""#,
                r#"/usr/bin/python3 -c "print('a\\\\b')""#,
            ),
        ] {
            let bare = extract_inline_code(bare).expect("bare payload");
            let path = extract_inline_code(path).expect("path payload");
            assert_eq!(bare, path);
            assert_eq!(bare.1, Language::Python);
        }
        assert_eq!(
            extract_inline_code(r#"python3 -c "print(\"x\")""#),
            Some((r#"print("x")"#.to_owned(), Language::Python))
        );
        let continuation = "python3 -c \"print(1)\\\nprint(2)\"";
        let path_continuation = "/usr/bin/python3 -c \"print(1)\\\nprint(2)\"";
        assert_eq!(
            extract_inline_code(continuation),
            Some(("print(1)print(2)".to_owned(), Language::Python))
        );
        assert_eq!(
            extract_inline_code(continuation),
            extract_inline_code(path_continuation)
        );
    }

    #[test]
    fn query_modes_are_not_extracted() {
        // A query wrapper prints its operands; it never executes them.
        for code in [
            r#"sudo -l /usr/bin/python3 -c "pickle.loads(data)""#,
            r#"sudo -l python3 -c "pickle.loads(data)""#,
            r#"sudo -V /usr/bin/python3 -c "pickle.loads(data)""#,
            r#"sudo --help /usr/bin/python3 -c "pickle.loads(data)""#,
            r#"sudo -v /usr/bin/python3 -c "pickle.loads(data)""#,
            r#"sudo --validate /usr/bin/python3 -c "pickle.loads(data)""#,
            r#"command -v /usr/bin/python3 -c "print(1)""#,
            r#"command -v python3 -c "print(1)""#,
            "env -u FOO",
            "sudo -n",
            "sudo -k",
            "sudo -K",
        ] {
            assert!(extract_inline_payloads(code).is_empty(), "{code}");
        }
    }

    #[test]
    fn extraction_report_flags_incomplete_parse() {
        // An unknown wrapper option makes the tail unparsable but is observable.
        let report = extract_inline_report(r#"sudo --unknown /usr/bin/python3 -c "print(1)""#);
        assert!(report.payloads.is_empty());
        assert!(report.incomplete);
        // Completed findings survive an unparsable tail.
        let report = extract_inline_report(
            "/usr/bin/python3 -c \"print(1)\"; /usr/bin/python3 -c \"print(2)",
        );
        assert_eq!(
            report.payloads,
            vec![("print(1)".to_owned(), Language::Python)]
        );
        assert!(report.incomplete);
        // A complete parse reports no degradation.
        let report = extract_inline_report(r#"/usr/bin/python3 -c "print(1)""#);
        assert_eq!(
            report.payloads,
            vec![("print(1)".to_owned(), Language::Python)]
        );
        assert!(!report.incomplete);
    }

    #[test]
    fn overlapping_path_repetition_is_bounded() {
        // Segments contain no `/`, so a long path without an interpreter fails
        // fast instead of exploring exponentially many partitions; the test
        // itself would not finish under the old overlapping group.
        let no_interpreter = vec!["x"; 48].join("/");
        assert!(extract_inline_payloads(&no_interpreter).is_empty());
        let trailing_segment = format!(" {} ", vec!["a"; 40].join("/"));
        assert!(extract_inline_payloads(&trailing_segment).is_empty());
        // Absolute and relative recognition survives the disjoint segments.
        let long_path = format!("{}/python3 -c 'print(1)'", vec!["x"; 48].join("/"));
        assert_eq!(
            extract_inline_payloads(&long_path),
            vec![("print(1)".to_owned(), Language::Python)]
        );
        assert_eq!(
            extract_inline_payloads(r"./python3 -c 'print(1)'"),
            vec![("print(1)".to_owned(), Language::Python)]
        );
        // Wrapper arity is looked up per option, so long chains stay linear
        // for both a hit and a miss.
        let chain = format!("sudo {}", vec!["-u user"; 500].join(" "));
        assert_eq!(
            extract_inline_payloads(&format!(r#"{chain} /usr/bin/python3 -c "print(1)""#)),
            vec![("print(1)".to_owned(), Language::Python)]
        );
        assert!(extract_inline_payloads(&format!("{chain} run")).is_empty());
    }
}
