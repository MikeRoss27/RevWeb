#!/usr/bin/env python3
"""Regenerate the embedded wordlist core from pinned upstream sources.

Usage:
    python3 scripts/build_wordlist_core.py <source-dir>

<source-dir> must contain the four upstream files named in SOURCES
below, fetched at the recorded commits. The generator is offline and
deterministic: maison (hand-curated) entries first, then the filtered
upstream entries in upstream order, deduplicated case-insensitively
(headers/params) or exactly (paths). It writes the three data files
plus manifest.json (provenance, licences, SHA-256 of each output)
under crates/webrev-pipeline/wordlists/.

Licence policy (docs/wordlists.md): MIT/Apache sources only, with
attribution. Param Miner / Arjun / Kiterunner material is never
embedded; the SecLists files derived from Param Miner
(BurpSuite-ParamMiner/*, burp-parameter-names.txt) are excluded for
the same reason.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "crates" / "webrev-pipeline" / "wordlists"
import datetime
DATE = datetime.date.today().isoformat()

SOURCES = {
    "headers-seclists.txt": {
        "repo": "danielmiessler/SecLists",
        "path": "Miscellaneous/Web/http-request-headers/http-request-headers-fields-large.txt",
        "commit": "3075205c4515",
        "blob": "44db548cbc531489c472ce738b9725470bc29e45",
        "license": "MIT",
        "copyright": "Copyright (c) 2018 Daniel Miessler",
        "note": "HTTP request header fields, credited to Ian Gallagher (@craSH) in SecLists CONTRIBUTORS.md",
    },
    "common.txt": {
        "repo": "danielmiessler/SecLists",
        "path": "Discovery/Web-Content/common.txt",
        "commit": "3075205c4515",
        "blob": "15bb1c17533b4c0cf0100abe4fa1789093f4e724",
        "license": "MIT",
        "copyright": "Copyright (c) 2018 Daniel Miessler",
        "note": "common web content paths",
    },
    "raft-dirs.txt": {
        "repo": "danielmiessler/SecLists",
        "path": "Discovery/Web-Content/raft-medium-directories-lowercase.txt",
        "commit": "3075205c4515",
        "blob": "f5095ac9f2d0fd8b25513fa1c8650a16acf6f954",
        "license": "MIT",
        "copyright": "Copyright (c) 2018 Daniel Miessler",
        "note": "raft medium directories, frequency ordered; only the head is used",
    },
    "sam-params.txt": {
        "repo": "the-xentropy/samlists",
        "path": "sam-cc-parameters-lowercase-all.txt",
        "commit": "fa161cbe9184",
        "blob": "af72b7e92af4f98b611ce469d46430d33667e077",
        "license": "MIT",
        "copyright": "Copyright (c) 2021 Sam Anttila ( https://twitter.com/SamuelAnttila )",
        "note": "CommonCrawl parameter names by frequency (data 2020-2021); only the head is used",
    },
}

# --- Maison entries: hand-curated for this project, no third-party
# --- corpus copied. Ordered by expected impact.
MAISON_HEADERS = [
    ("X-Internal-User-Id", "identity"), ("X-User-Id", "identity"),
    ("X-Internal-User", "identity"), ("X-Auth-User", "identity"),
    ("X-Remote-User", "identity"), ("X-Forwarded-User", "identity"),
    ("X-Internal-Role", "identity"), ("X-User-Role", "identity"),
    ("X-Roles", "identity"), ("X-Internal-Admin", "identity"),
    ("X-Is-Admin", "identity"), ("X-Internal-Service", "identity"),
    ("X-Internal-Api-Key", "identity"), ("X-Service-Token", "identity"),
    ("X-Internal-Token", "identity"), ("X-Tenant-Id", "identity"),
    ("X-Internal-Tenant", "identity"), ("X-Account-Id", "identity"),
    ("X-Internal-Account", "identity"), ("X-Org-Id", "identity"),
    ("X-Debug", "debug"), ("X-Debug-Mode", "debug"),
    ("X-Internal-Debug", "debug"), ("X-Debug-Token", "debug"),
    ("X-Trace", "debug"), ("X-Internal-Trace", "debug"),
    ("X-Feature-Flag", "debug"), ("X-Internal-Feature", "debug"),
    ("X-Preview", "debug"), ("X-Internal-Preview", "debug"),
    ("X-Admin-Mode", "debug"), ("X-Maintenance-Mode", "debug"),
    ("X-Original-Url", "override"), ("X-Rewrite-Url", "override"),
    ("X-Override-Url", "override"), ("X-HTTP-Method-Override", "override"),
    ("X-Method-Override", "override"), ("X-Original-Host", "override"),
    ("X-Forwarded-Host", "override"), ("X-Internal-Host", "override"),
    ("X-Host-Override", "override"), ("X-Forwarded-For", "override"),
    ("X-Real-Ip", "override"), ("X-Internal-Ip", "override"),
    ("X-Trusted-Proxy", "override"), ("X-Internal-Proxy", "override"),
    ("X-Cache-Key", "cache"), ("X-Cache-Bypass", "cache"),
    ("X-No-Cache", "cache"), ("X-Internal-Cache", "cache"),
    ("X-Cache-Status", "cache"), ("X-Varnish", "cache"),
    ("X-Internal-Request", "cache"),
]

MAISON_PARAMS = [
    "debug", "admin", "is_admin", "isAdmin", "role", "roles", "user_id",
    "userId", "account_id", "tenant_id", "org_id", "preview", "trace",
    "test", "dev", "internal", "feature", "flag", "beta", "impersonate",
    "as_user", "view_as", "sudo", "superuser", "staff", "privileged",
    "redirect", "redirect_uri", "return_url", "returnUrl", "next",
    "callback", "url", "uri", "target", "dest", "destination", "continue",
    "goto", "ref", "referer", "origin", "host", "domain", "path", "file",
    "filename", "template", "view", "layout", "format", "output", "export",
    "download", "sort", "order", "filter", "search", "q", "query",
    "page", "per_page", "limit", "offset", "cursor", "fields", "include",
    "expand", "embed", "version", "api_version", "lang", "locale",
    "currency", "price", "amount", "total", "discount", "coupon",
    "quantity", "status", "state", "type", "category", "owner", "author",
    "created_by", "updated_by", "deleted", "archived", "published",
    "visible", "public", "private", "shared", "token", "key", "secret",
    "signature", "expires", "timestamp", "nonce", "state_token",
]

MAISON_PATHS = [
    "admin", "administrator", "api", "api/docs", "api/openapi.json",
    "openapi.json", "swagger", "swagger-ui", "docs", "graphql",
    "graphiql", "debug", "health", "healthz", "ready", "readyz",
    "metrics", "prometheus", "actuator", "actuator/health",
    "actuator/env", "actuator/mappings", ".env", ".git/HEAD",
    ".git/config", "config", "configuration", "settings", "internal",
    "private", "backup", "backups", "dump", "export", "import",
    "console", "shell", "terminal", "phpinfo.php", "info.php",
    "server-status", "server-info", "status", "version", "robots.txt",
    "sitemap.xml", ".well-known/security.txt", "manifest.json",
    "wp-admin", "wp-login.php", "login", "logout", "register",
    "account", "profile", "dashboard", "panel", "cpanel", "webmail",
    "uploads", "upload", "files", "file", "download", "static",
    "assets", "media", "images", "css", "js", "vendor", "node_modules",
    "test", "tests", "dev", "staging", "beta", "old", "new", "v1",
    "v2", "api/v1", "api/v2",
]

HEADER_FAMILY = [
    ("identity", r"user|auth|role|admin|tenant|account|org|service|token|api-?key|session|identity|principal|group|permission|scope"),
    ("debug", r"debug|trace|preview|feature|flag|test|dev|staging|beta|maintenance|profile|verbose"),
    ("override", r"forward|original|rewrite|override|real-?ip|proxy|host|method|url|path|scheme|proto|port"),
    ("cache", r"cache|varnish|cdn|edge|age|vary|purge"),
]
PARAM_FAMILY = [
    ("identity", r"user|role|admin|tenant|account|org|owner|author|staff|sudo|impersonat|permission|group"),
    ("debug", r"debug|trace|preview|test|dev|internal|feature|flag|beta"),
    ("redirect", r"redirect|return|next|callback|url|uri|target|dest|continue|goto|ref|origin|host|domain"),
    ("file", r"file|path|template|view|layout|download|export|upload|dir|folder"),
    ("money", r"price|amount|total|discount|coupon|currency|quantity|balance|credit"),
]
PATH_FAMILY = [
    ("admin", r"admin|panel|console|dashboard|cpanel|manage|backend"),
    ("debug", r"debug|phpinfo|server-status|server-info|actuator|trace|profiler"),
    ("api", r"^api|graphql|swagger|openapi|rest|rpc|soap|wsdl"),
    ("docs", r"docs|documentation|redoc|api-docs"),
    ("health", r"health|ready|live|ping|status|metrics|prometheus"),
    ("config", r"\.env|\.git|config|settings|\.htaccess|\.htpasswd|backup|dump"),
    ("auth", r"login|logout|register|signup|signin|auth|account|profile|password"),
]

TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,63}$")
PARAM_OK = re.compile(r"^[a-z][a-z0-9_-]{0,63}$|^[a-z]$")
PARAM_NOISE = {"replytocom", "add-to-cart", "remove_item", "wc-ajax",
               "elementor-preview", "customize_changeset_uuid"}


def family(name, table, default="generic"):
    low = name.lower()
    for fam, pattern in table:
        if re.search(pattern, low):
            return fam
    return default


def read_lines(path):
    return [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()]


def build_headers(src):
    rows, seen = [], set()
    for name, fam in MAISON_HEADERS:
        rows.append((name, fam, "maison"))
        seen.add(name.lower())
    for name in read_lines(src / "headers-seclists.txt"):
        if not TOKEN.match(name) or name.lower() in seen or name.endswith("-"):
            continue
        seen.add(name.lower())
        rows.append((name, family(name, HEADER_FAMILY), "seclists"))
    return rows


def build_params(src, cap=3000):
    rows, seen = [], set()
    for name in MAISON_PARAMS:
        if name.lower() not in seen:
            seen.add(name.lower())
            rows.append((name, family(name, PARAM_FAMILY), "maison"))
    for name in read_lines(src / "sam-params.txt"):
        if len(rows) >= cap:
            break
        if (not PARAM_OK.match(name) or name in seen
                or name.startswith("utm_") or name in PARAM_NOISE):
            continue
        seen.add(name)
        rows.append((name, family(name, PARAM_FAMILY), "samlists"))
    return rows


def path_ok(name):
    return (0 < len(name) <= 128 and "?" not in name and "#" not in name
            and " " not in name and "\\" not in name and "://" not in name
            and not name.startswith(("http:", "https:", "//")))


def build_paths(src, cap=5000):
    rows, seen = [], set()
    for name in MAISON_PATHS:
        if name not in seen:
            seen.add(name)
            rows.append((name, family(name, PATH_FAMILY), "maison"))
    for name in read_lines(src / "common.txt"):
        name = name.lstrip("/")
        if path_ok(name) and name not in seen:
            seen.add(name)
            rows.append((name, family(name, PATH_FAMILY), "seclists-common"))
    for name in read_lines(src / "raft-dirs.txt"):
        if len(rows) >= cap:
            break
        name = name.lstrip("/")
        if path_ok(name) and name not in seen:
            seen.add(name)
            rows.append((name, family(name, PATH_FAMILY), "seclists-raft"))
    return rows[:cap]


def write_rows(filename, rows, header):
    lines = [f"# {header}", "# format: name<TAB>family<TAB>provenance"]
    lines += [f"{n}\t{f}\t{p}" for n, f, p in rows]
    text = "\n".join(lines) + "\n"
    (OUT / filename).write_text(text, encoding="utf-8")
    return {
        "file": filename,
        "entries": len(rows),
        "bytes": len(text.encode()),
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "provenance": {p: sum(1 for r in rows if r[2] == p)
                       for p in sorted({r[2] for r in rows})},
        "families": {f: sum(1 for r in rows if r[1] == f)
                     for f in sorted({r[1] for r in rows})},
    }


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    src = Path(sys.argv[1])
    for name, meta in SOURCES.items():
        path = src / name
        if not path.is_file():
            raise SystemExit(f"missing source file: {path}")
        # Verify the pinned git blob so the manifest never claims a
        # commit the input did not come from.
        data = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if blob != meta["blob"]:
            raise SystemExit(
                f"source {name} blob {blob} != pinned {meta['blob']} "
                f"({meta['repo']} {meta['path']} @ {meta['commit']}); "
                "refetch at the pinned commit or update SOURCES deliberately")
    OUT.mkdir(parents=True, exist_ok=True)
    outputs = [
        write_rows("headers.txt", build_headers(src),
                   "Curated header core: maison impact order, then SecLists fields-large."),
        write_rows("params.txt", build_params(src),
                   "Curated parameter core: maison impact order, then SamLists frequency head."),
        write_rows("paths.txt", build_paths(src),
                   "Curated path core: maison, then SecLists common, then raft-medium head."),
    ]
    manifest = {
        "generated": DATE,
        "generator": "scripts/build_wordlist_core.py",
        "policy": "MIT/Apache sources only with attribution; Param Miner, Arjun and "
                  "Kiterunner material is never embedded (opt-in local files only); "
                  "SecLists Param-Miner-derived files are excluded for the same reason.",
        "sources": SOURCES,
        "maison": "Hand-curated entries in the generator script; no third-party corpus copied.",
        "outputs": outputs,
    }
    (OUT / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for o in outputs:
        print(o["file"], o["entries"], o["bytes"], o["provenance"])


if __name__ == "__main__":
    main()
