/// Largest excerpt kept per observation, in characters.
pub(super) const EXCERPT_LIMIT: usize = 256;

/// Characters that make up every secret shape `Sanitizer` recognises: the
/// base64url/hex alphabet plus the separators used by JWTs, vendor-prefixed
/// tokens and `key=value` assignments (`.`, `-`, `_`, `+`, `/`, `=`, `%`,
/// `~`). A run of these is treated as one token for truncation purposes.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/' | '=' | '%')
}

/// Shortest run worth protecting. Below this, a value is too short to be
/// flagged as a secret by `Sanitizer` anyway (its shortest unnamed-token
/// heuristic requires 16 characters), so there is nothing a mid-run cut could
/// hide that redaction would otherwise have caught.
pub(super) const MIN_PROTECTED_RUN: usize = 12;

/// Bound on how much a cut point may retreat to avoid splitting a run. Well
/// past the length of every token `Sanitizer` recognises by structure alone
/// (a JWT with a handful of claims runs well under this), so a real secret
/// is always dropped whole; past this bound the kept text is almost
/// certainly one long opaque blob (base64 image data, a minified file, ...)
/// rather than a secret, and retreating further would cost more of the
/// excerpt than it protects.
const MAX_RETREAT: usize = 200;

/// A prefix of at most `limit` characters that never ends partway through a
/// run of [`is_token_char`] characters long enough to be secret-shaped
/// ([`MIN_PROTECTED_RUN`] or more already included). When the naive cut at
/// `limit` would split such a run, the cut retreats to the run's start
/// instead, up to [`MAX_RETREAT`] characters back; past that bound the excerpt
/// would shrink too much to stay useful, so the naive cut is kept and the
/// (necessarily partial, and very likely harmless) remainder is left to
/// `Sanitizer`, as before.
pub(super) fn safe_char_prefix(text: &str, limit: usize) -> String {
    let mut chars = text.char_indices();
    let Some((cut_byte, _)) = chars.by_ref().nth(limit) else {
        // Fewer than `limit` characters: nothing is cut.
        return text.to_owned();
    };
    let first_excluded = text[cut_byte..].chars().next();
    let kept = &text[..cut_byte];
    let last_included = kept.chars().next_back();
    let splitting_a_run = matches!((last_included, first_excluded), (Some(a), Some(b)) if is_token_char(a) && is_token_char(b));
    if !splitting_a_run {
        return kept.to_owned();
    }
    let run_start = kept
        .char_indices()
        .rev()
        .take_while(|&(_, c)| is_token_char(c))
        .last()
        .map_or(0, |(i, _)| i);
    let run_chars = kept[run_start..].chars().count();
    if !(MIN_PROTECTED_RUN..=MAX_RETREAT).contains(&run_chars) {
        return kept.to_owned();
    }
    kept[..run_start].to_owned()
}
