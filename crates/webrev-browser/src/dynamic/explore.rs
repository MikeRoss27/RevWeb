//! TECH-9 bounded exploration beyond clicking: canary form-fill,
//! hashchange/popstate and postMessage probes (TECH-5 vectors), and
//! SPA state deduplication. Every probe is a single bounded script
//! evaluation; none submits a form, and the destructive-control
//! policy of the click driver is mirrored for form filling.

use crate::hooks::Canary;

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serializes")
}

/// Set the fragment to the canary (fires `hashchange`) and dispatch a
/// `popstate`, covering routers that read `location.hash` on either.
pub(super) fn fragment_probe_script(canary: &Canary) -> String {
    let value = json_string(&canary.for_vector("fragment"));
    format!(
        r"(() => {{
  try {{ location.hash = {value}; }} catch (e) {{}}
  try {{ window.dispatchEvent(new PopStateEvent('popstate')); }} catch (e) {{}}
  return true;
}})();"
    )
}

/// Post the canary to the page itself (exact origin), as a bare
/// string and as an object, covering both handler shapes.
pub(super) fn postmessage_probe_script(canary: &Canary) -> String {
    let value = json_string(&canary.for_vector("postmessage"));
    format!(
        r"(() => {{
  try {{ window.postMessage({value}, location.origin); }} catch (e) {{}}
  try {{
    window.postMessage({{ webrev_canary: {value}, data: {value} }}, location.origin);
  }} catch (e) {{}}
  return true;
}})();"
    )
}

/// Seed web storage with the canary under an unlikely key and nudge
/// listeners. The profile is disposable, so the key does not persist
/// beyond the run.
pub(super) fn storage_probe_script(canary: &Canary) -> String {
    let value = json_string(&canary.for_vector("storage"));
    format!(
        r"(() => {{
  try {{ localStorage.setItem('webrev_canary', {value}); }} catch (e) {{}}
  try {{ sessionStorage.setItem('webrev_canary', {value}); }} catch (e) {{}}
  try {{
    window.dispatchEvent(new StorageEvent('storage',
      {{ key: 'webrev_canary', newValue: {value} }}));
  }} catch (e) {{}}
  return true;
}})();"
    )
}

/// Inputs filled per probe: bounded like the click budget.
pub(super) const MAX_FORM_FILLS: usize = 20;

/// Fill text-like inputs with the form canary and fire `input`/
/// `change`, never submitting. Password/hidden/file/choice inputs,
/// credential-looking fields, and inputs inside destructive-looking
/// or non-GET forms are skipped (filling can trigger auto-submit
/// handlers, so the form's own intent is checked first). Returns how
/// many inputs were filled.
pub(super) fn form_fill_script(canary: &Canary) -> String {
    let value = json_string(&canary.for_vector("form"));
    format!(
        r"(() => {{
  const DESTRUCTIVE = ['delete', 'logout', 'log out', 'sign out', 'pay', 'purchase',
    'checkout', 'transfer', 'withdraw', 'unsubscribe', 'deactivate', 'supprimer',
    'payer', 'eliminar', 'loschen'];
  const SKIP_TYPES = ['password', 'hidden', 'file', 'checkbox', 'radio',
    'submit', 'button', 'reset', 'image', 'date', 'time', 'number', 'color', 'range'];
  let filled = 0;
  const fields = document.querySelectorAll('input, textarea');
  for (const el of fields) {{
    if (filled >= {MAX_FORM_FILLS}) break;
    const type = String(el.getAttribute('type') || 'text').toLowerCase();
    if (el.tagName === 'INPUT' && SKIP_TYPES.includes(type)) continue;
    if (el.disabled || el.readOnly) continue;
    const identity = [el.id, el.getAttribute('name'), el.getAttribute('autocomplete'),
      el.getAttribute('placeholder')].filter(Boolean).join(' ').toLowerCase();
    if (/password|passwd|token|secret|otp|card|cvv|pin/.test(identity)) continue;
    const form = el.form || el.closest('form');
    if (form) {{
      const method = String(form.getAttribute('method') || 'get').toLowerCase();
      if (method !== 'get') continue;
      const formText = ((form.getAttribute('action') || '') + ' '
        + (form.textContent || '')).toLowerCase().slice(0, 2000);
      if (DESTRUCTIVE.some(word => formText.includes(word))) continue;
    }}
    try {{
      const proto = el.tagName === 'TEXTAREA'
        ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(proto, 'value');
      if (desc && desc.set) desc.set.call(el, {value}); else el.value = {value};
      el.dispatchEvent(new Event('input', {{ bubbles: true }}));
      el.dispatchEvent(new Event('change', {{ bubbles: true }}));
      filled += 1;
    }} catch (e) {{}}
  }}
  return filled;
}})();"
    )
}

/// Seed URL with the query canary added (existing parameters kept,
/// fragment dropped). `None` when the seed does not parse.
pub(super) fn query_probe_url(seed: &str, canary: &Canary) -> Option<String> {
    let mut url = url::Url::parse(seed).ok()?;
    url.set_fragment(None);
    url.query_pairs_mut()
        .append_pair("webrev_canary", &canary.for_vector("query"));
    Some(url.to_string())
}

/// Structural SPA state fingerprint script: normalized URL (origin +
/// path, no query/fragment) plus a bounded tag/id/class skeleton of
/// the body. Text content is excluded on purpose: a clock or counter
/// must not mint a new state every pass.
pub(super) const STATE_FINGERPRINT_SCRIPT: &str = r"(() => {
  const parts = [location.origin + location.pathname];
  const elements = document.body ? document.body.querySelectorAll('*') : [];
  const cap = Math.min(elements.length, 200);
  for (let i = 0; i < cap; i++) {
    const el = elements[i];
    parts.push(el.tagName + '#' + (el.id || '') + '.'
      + String(el.className && el.className.baseVal !== undefined
          ? el.className.baseVal : el.className || '').split(/\s+/)[0]);
  }
  return parts.join('|').slice(0, 8192);
})();";

/// FNV-1a hash of a state fingerprint string.
pub(super) fn state_hash(fingerprint: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in fingerprint.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_scripts_carry_only_their_vector_canary() {
        let canary = Canary::new();
        assert!(fragment_probe_script(&canary).contains(&canary.for_vector("fragment")));
        assert!(postmessage_probe_script(&canary).contains("location.origin"));
        assert!(storage_probe_script(&canary).contains("webrev_canary"));
        let form = form_fill_script(&canary);
        assert!(form.contains(&canary.for_vector("form")));
        // Never submits, skips credential fields and non-GET forms.
        assert!(!form.contains(".submit("));
        assert!(form.contains("'password'"));
        assert!(form.contains("method !== 'get'"));
    }

    #[test]
    fn query_probe_url_preserves_existing_parameters() {
        let canary = Canary::new();
        let url = query_probe_url("https://x.test/app?a=1#frag", &canary).unwrap();
        assert!(
            url.starts_with("https://x.test/app?a=1&webrev_canary="),
            "{url}"
        );
        assert!(!url.contains("#frag"));
        assert!(query_probe_url("not a url", &canary).is_none());
    }

    #[test]
    fn state_hash_is_stable_and_discriminating() {
        let a = state_hash("https://x/|DIV#app.main|BUTTON#.go");
        assert_eq!(a, state_hash("https://x/|DIV#app.main|BUTTON#.go"));
        assert_ne!(a, state_hash("https://x/|DIV#app.main|BUTTON#.stop"));
        assert!(STATE_FINGERPRINT_SCRIPT.contains("200"), "bounded skeleton");
    }
}
