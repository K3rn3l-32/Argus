# Argus — HTTP/HTTPS Recording Proxy & Traffic Intelligence

A terminal-based recording proxy for authorized bug bounty hunting and web security research. Argus captures, stores, searches, analyzes, replays, and exports HTTP/HTTPS traffic from an interactive CLI and live TUI dashboard.

Built on mitmproxy, SQLAlchemy/SQLite, Textual, and Typer. No external services — everything stays local.

## Build

```bash
git clone https://github.com/K3rn3l-32/Argus.git && cd Argus
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/argus --version
```

## Quick Start

```bash
argus ca                              # generate local CA, print browser setup
argus projects create acme-program    # create a project for this target
argus start --ui                      # start proxy + live dashboard
# browse your target through 127.0.0.1:8080
argus history --host example.com
argus analyze
argus stop
```

## Commands

### Proxy Control

| Command | Description |
|---|---|
| `start [--host] [--port] [--project] [--detach] [--ui]` | Start the proxy and record traffic |
| `stop` | Gracefully stop a running proxy |
| `status` | Running state, config, active project, CA, scope, security warnings |
| `ca` | Generate local CA and print browser setup instructions |

### Traffic Inspection

| Command | Description |
|---|---|
| `history [--method] [--status] [--host] [--since] [--limit]` | List stored requests, newest first |
| `inspect ID [--part request\|response] [--reveal]` | Full detail for one request including WebSocket messages |
| `search [QUERY] [--header] [--param] [--req-body] [--res-body]` | Search all stored traffic with match snippets |
| `endpoints [--host] [--api] [--static]` | Unique endpoints grouped by host, normalized segments |
| `params [--category] [--all]` | Interesting parameters: object refs, privileges, redirects, credentials |

### Analysis

| Command | Description |
|---|---|
| `analyze [--min-severity] [--category] [--detail]` | Passive analysis — saves leads to the project |

### Replay & Diff

| Command | Description |
|---|---|
| `replay ID [edits...] [--yes] [--edit]` | Replay a captured request with optional edits |
| `edit ID` | Open a request in `$EDITOR` for free-form editing, then replay |
| `diff A B` | Compare two responses (`152` = captured, `r3` = replay) |
| `replays` | List stored replays |

### Export

| Command | Description |
|---|---|
| `export [--format json\|har\|csv] [--what traffic\|analysis]` | Export project, filtered traffic, or analysis results |

### Projects

| Command | Description |
|---|---|
| `projects` | List all projects |
| `projects create <name>` | Create a new project |
| `projects use <name>` | Switch active project |
| `projects edit <name>` | Edit project notes, scope, or headers |
| `projects delete <name>` | Delete project and all its traffic |
| `projects backup [--dest]` | Consistent online backup |

### General

| Command | Description |
|---|---|
| `ui [--project]` | Open the live Textual dashboard |
| `console` | Metasploit-style interactive REPL |

## Live Dashboard

`argus ui` or `argus start --ui`. Reads the database every ~0.75s in a worker thread — stays responsive while recording.

| Key | Action |
|---|---|
| `↑` `↓` | Move through traffic |
| `Enter` | Inspect selected request |
| `R` / `V` | Focus Request / Response inspector |
| `F` | Filter (`host=` `method=` `status=` `url=` `header=` `param=` `text=`) |
| `S` | Search all stored traffic |
| `C` | Clear filters |
| `X` | Toggle reveal/mask secrets |
| `E` | Export current view (`json`, `har`, `csv`) |
| `D` | Delete selected request |
| `Q` | Quit |

Request tabs: Raw, Headers, Cookies, Params, Body. Response tabs: Raw, Headers, Body (pretty JSON), Timing. Sensitive values are **masked by default**.

## Passive Analysis Engine

`argus analyze` streams stored traffic through six modules. Leads are ranked by investigation priority (`info` → `high`), never confirmed vulnerabilities.

### Modules

| Module | Looks for |
|---|---|
| Endpoints | Unique normalized paths, API patterns, repeated/polled endpoints |
| Parameters | Object references (`user_id`, `account_id`), privilege fields, redirect URLs, credentials, personal data |
| Headers | CSP (missing/weak), HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Authentication | Login/logout endpoints, auth headers, session cookies and their flags |
| Responses | 401/403/5xx boundaries, stack traces, SQL errors, internal IPs, debug flags, size anomalies |
| Secrets | API keys, tokens, JWTs, private keys in URLs/bodies/headers — **only masked previews stored** |

### Severity Scale

| Level | Meaning |
|---|---|
| `high` | Strong signal — likely worth testing immediately |
| `medium` | Access-control or sensitive-data lead |
| `low` | Hardening observation or weaker signal |
| `info` | Noted for context |

## Replay Safety Rules

Enforced in the engine (`replay/engine.py`), not just the CLI:

1. **Scope** — target must match `in_scope_hosts` (suffix matching). Empty scope blocks everything
2. **Confirmation** — explicit consent required for every send
3. **Rate limit** — `replay_rate_limit_per_minute` (default 30), counted persistently
4. **Redirects** — followed only while every hop stays in scope; credentials dropped on host change
5. **Isolation** — replays stored separately from captured traffic

Edit options: `--method`, `-H "Name: value"`, `--cookie k=v`, `--query k=v`, `--json path=value`, `--form k=v`, `--body`, `--body-file`, `--edit` (opens `$EDITOR`).

## Configuration

`~/.argus/config.toml` — overridden by `ARGUS_*` environment variables.

| Setting | Default | Notes |
|---|---|---|
| `host` / `port` | `127.0.0.1` / `8080` | Localhost only unless `--allow-remote` |
| `in_scope_hosts` | `[]` | Hosts replay may contact. Empty = replay blocked |
| `capture_scope_only` | `false` | Record only in-scope traffic |
| `max_inline_body_bytes` | 1 MB | Larger bodies stored as content-addressed files |
| `max_body_capture_bytes` | 50 MB | Larger bodies streamed through, not stored |
| `replay_rate_limit_per_minute` | 30 | Persistent across CLI invocations |
| `replay_timeout_seconds` | 20 | |
| `replay_max_redirects` | 5 | |

## Project Structure

```
Argus/
├── src/argus/
│   ├── main.py             Typer CLI — all commands
│   ├── config.py           Pydantic settings (TOML + env)
│   ├── security.py         Permission / exposure self-checks
│   ├── console.py          Metasploit-style REPL
│   ├── proxy/
│   │   ├── engine.py       mitmproxy DumpMaster wrapper
│   │   ├── interceptor.py  Request/response/WebSocket hooks
│   │   ├── recorder.py     Background writer thread (bounded queue)
│   │   ├── models.py       Pydantic capture models
│   │   ├── scope.py        Suffix-based scope matching
│   │   ├── tls.py          CA generation and management
│   │   ├── process.py      PID file, detach, port checks
│   │   ├── cookies.py      Forgiving cookie parsing
│   │   ├── websocket.py    WS message conversion
│   │   └── browser.py      Chromium launcher (isolated profile)
│   ├── storage/
│   │   ├── database.py     SQLite engine/session (WAL mode)
│   │   ├── models.py       SQLAlchemy schema (11 tables)
│   │   ├── migrations.py   Versioned, idempotent migrations
│   │   └── repository.py   The only module that talks SQL
│   ├── analyzer/
│   │   ├── endpoints.py    Path normalization, API detection
│   │   ├── parameters.py   Extraction + classification
│   │   ├── headers.py      Security header observations
│   │   ├── authentication.py Login/logout/session detection
│   │   ├── patterns.py     Status codes, stack traces, size anomalies
│   │   ├── secrets.py      Secret detection + redaction
│   │   └── leads.py        Common Lead type + Analyzer protocol
│   ├── replay/
│   │   ├── engine.py       Safety rules + HTTP sending
│   │   ├── editor.py       Request editing (pure functions)
│   │   └── diff.py         Response comparison (JSON-aware)
│   ├── search/
│   │   ├── engine.py       Search with match explanations
│   │   └── filters.py      SQLAlchemy filter conditions
│   ├── exports/
│   │   ├── har.py          HAR 1.2 export
│   │   ├── json_export.py  JSON + CSV export
│   │   └── report.py       Markdown analysis report
│   ├── terminal/
│   │   ├── app.py          Textual application shell
│   │   ├── dashboard.py    Live traffic screen
│   │   ├── request_view.py Request inspector pane
│   │   ├── response_view.py Response inspector pane
│   │   └── widgets.py      Formatting helpers + modals
│   └── projects/
│       └── manager.py      Project CRUD
├── config.example.toml
├── pyproject.toml
├── LICENSE
└── README.md
```

## Requirements

- Python **3.12+** (developed on 3.14, Kali Linux)
- Linux or macOS (process management uses POSIX signals)
- A browser you can proxy and give a CA certificate to

## Known Limitations

- **No live interception** — traffic is recorded, not held. Edit via replay
- **Body search** covers inline bodies only (≤ `max_inline_body_bytes`)
- **WebSocket** — handshake + message metadata stored; replay not supported
- **Replay** is single-request — no cookie jars, CSRF refresh, or multi-step flows
- **Analysis** is heuristic — expect false positives, verify everything manually

## Responsible Use

Only test what you are authorized to test. Follow the program's rules — scope, rate limits, required headers, test accounts only. Never touch other users' data. Captured traffic contains credentials: protect and delete it.

## License

MIT — see [LICENSE](LICENSE).
