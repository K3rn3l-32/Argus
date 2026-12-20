"""
Argus CLI.

Every command here is backed by real behaviour; commands for features
that are not built yet fail loudly via `_not_yet` instead of faking a
result (see README's phase checklist).
"""

from __future__ import annotations

import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from argus.config import effective_settings
from argus.config import settings as base_settings
from argus.proxy import process
from argus.proxy.tls import ca_cert_path, ensure_ca, install_instructions
from argus.search.filters import SearchFilters
from argus.storage.repository import Repository, open_repository
from argus.terminal import request_view, response_view
from argus.terminal.widgets import human_duration, human_size, method_style, status_style

def _version_callback(value: bool) -> None:
    if value:
        from importlib.metadata import PackageNotFoundError, version
        try:
            print(f"argus {version('argus')}")
        except PackageNotFoundError:
            print("argus (not installed as a package)")
        raise typer.Exit()


# _full_app carries every command (start, stop, status, history, inspect,
# search, endpoints, params, analyze, replay, edit, diff, replays, export,
# projects, ui, console, ...). `app` below is an alias for it.
_full_app = typer.Typer(
    name="argus",
    help="Terminal-based HTTP/HTTPS interception proxy and traffic intelligence "
         "platform for authorized web security research.",
    no_args_is_help=True,
)
console = Console()
err = Console(stderr=True)

# Every command is available directly: `argus start`, `argus history`, ...
# `argus console` is an optional interactive shell over the same commands.
app = _full_app


@app.callback()
def _root(version: bool = typer.Option(False, "--version", callback=_version_callback, is_eager=True,
                                       help="Show the version and exit.")) -> None:
    pass

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _not_yet(command: str, phase: int) -> None:
    console.print(
        f"[yellow]'{command}' is not implemented yet.[/yellow] "
        f"It's planned for Phase {phase}. See README.md's phase checklist."
    )
    raise typer.Exit(code=2)


def _fail(message: str, code: int = 1) -> None:
    err.print(f"[red]error:[/red] {message}")
    raise typer.Exit(code=code)


def _repo(cfg=None) -> Repository:
    return open_repository(cfg or base_settings)


def _project_id(repo: Repository, name: str | None) -> int:
    if not name:
        return repo.active_project_id()
    try:
        return repo.project_id_by_name(name)
    except KeyError:
        _fail(f"no such project '{name}'. Create it with: argus projects create {name}")
        raise  # unreachable, keeps type checkers happy


# ------------------------------------------------------------------ proxy


def _close_browser(cfg) -> None:
    from argus.proxy.browser import close_browser
    if close_browser(cfg.data_dir):
        console.print("[green]Chromium closed.[/green]")


def _open_browser(cfg) -> None:
    from argus.proxy.browser import launch_browser
    try:
        bpid = launch_browser(cfg.host, cfg.port, cfg.data_dir, ca_cert_path(cfg.ca_dir))
        console.print(f"[green]Chromium opened[/green] (pid {bpid}) via --proxy-server=http://{cfg.host}:{cfg.port}")
    except Exception as exc:  # never let a browser problem kill the proxy
        console.print(f"[yellow]Could not open browser: {exc}[/yellow]")


@_full_app.command()
def start(
    host: str = typer.Option(None, help="Bind address (default from config: 127.0.0.1)."),
    port: int = typer.Option(None, help="Listen port (default from config: 8080)."),
    project: str = typer.Option(None, help="Record into this project (default: active project)."),
    detach: bool = typer.Option(False, "--detach", help="Run in the background."),
    allow_remote: bool = typer.Option(
        False, "--allow-remote", help="Permit binding to a non-localhost address (exposes the proxy to your network)."
    ),
    ui: bool = typer.Option(False, "--ui", help="Run the proxy and the live dashboard together in this terminal."),
    browser: bool = typer.Option(
        True, "--browser/--no-browser",
        help="Open Chromium pre-configured to use the proxy (isolated profile).",
    ),
) -> None:
    """Start the intercepting proxy and record traffic (and open a proxied Chromium)."""
    from argus.proxy.engine import ProxyEngine
    from argus.proxy.recorder import Recorder

    cfg = base_settings.model_copy(update={
        "host": host or base_settings.host, "port": port or base_settings.port,
    })
    if cfg.host not in LOCAL_HOSTS and not allow_remote:
        _fail(
            f"refusing to bind to '{cfg.host}': that exposes an intercepting proxy to other "
            "machines. Use 127.0.0.1, or pass --allow-remote if you really mean it."
        )
    running = process.read_state(cfg)
    if running:
        _fail(f"already running (pid {running.pid}) on {running.host}:{running.port}. Use 'argus stop' first.")
    if process.port_in_use(cfg.host, cfg.port):
        _fail(f"{cfg.host}:{cfg.port} is already in use. Choose another with --port.")

    repo = _repo(cfg)
    pid = _project_id(repo, project)
    proj = repo.get_project_by_id(pid)
    pname = proj.name
    cfg = effective_settings(cfg, proj.scope_hosts, proj.extra_headers)
    if proj.scope_hosts is not None or proj.extra_headers is not None:
        console.print(f"[dim]project '{pname}' overrides: "
                      f"scope={cfg.in_scope_hosts if proj.scope_hosts is not None else 'inherited'}, "
                      f"headers={list(cfg.replay_extra_headers) if proj.extra_headers is not None else 'inherited'}[/dim]")

    if detach:
        child = process.spawn_detached(cfg, cfg.host, cfg.port, pname)
        for _ in range(100):
            if process.read_state(cfg) and process.port_in_use(cfg.host, cfg.port):
                break
            time.sleep(0.1)
        else:
            _fail(f"background proxy did not come up; see {cfg.log_file}")
        console.print(f"[green]Argus started in the background[/green] (pid {child}) on {cfg.host}:{cfg.port}, project '{pname}'.")
        console.print(f"Log: {cfg.log_file}   Stop with: argus stop")
        if browser:
            _open_browser(cfg)
        return

    if ui and detach:
        _fail("--ui and --detach cannot be combined (start detached, then run 'argus ui').")
    cert = ensure_ca(cfg.ca_dir)
    recorder = Recorder(repo, pid)
    engine = ProxyEngine(cfg, recorder)
    if ui:
        from argus.terminal.app import ArgusApp
        engine.start_background()
        if browser:
            _open_browser(cfg)
        process.write_state(cfg, process.RunState(
            pid=__import__("os").getpid(), host=cfg.host, port=cfg.port, project=pname, started_at=time.time(),
        ))
        try:
            ArgusApp(repo, pid, cfg).run()
        finally:
            engine.stop()
            recorder.close()
            process.clear_state(cfg)
            _close_browser(cfg)
        console.print(f"Stopped. Recorded {recorder.saved} transactions.")
        return
    process.write_state(cfg, process.RunState(
        pid=__import__("os").getpid(), host=cfg.host, port=cfg.port, project=pname, started_at=time.time(),
    ))
    console.print(f"[bold green]Argus listening on {cfg.host}:{cfg.port}[/bold green]  project: [cyan]{pname}[/cyan]")
    console.print(f"Database: {cfg.db_path}")
    console.print(f"CA certificate: {cert}  (run 'argus ca' for browser setup)")
    console.print(
        "[yellow]Captured traffic is stored UNREDACTED (so it can be replayed faithfully) and may "
        "contain credentials and session tokens. The database is owner-only (chmod 600); protect "
        "it and delete projects you no longer need.[/yellow]"
    )
    console.print("Press Ctrl+C to stop.\n")
    try:
        if browser:
            import threading
            threading.Timer(1.0, _open_browser, args=(cfg,)).start()  # let the listener bind first
        engine.run_forever()
    finally:
        recorder.close()
        process.clear_state(cfg)
        _close_browser(cfg)
        console.print(f"\nStopped. Recorded {recorder.saved} transactions"
                      + (f" ({recorder.dropped} dropped)" if recorder.dropped else "") + ".")


@_full_app.command()
def stop() -> None:
    """Stop a running proxy (graceful: flushes captured traffic to disk)."""
    if process.stop_running(base_settings):
        console.print("[green]Argus stopped.[/green]")
        _close_browser(base_settings)
    else:
        console.print("Argus is not running.")
        raise typer.Exit(code=1)


@_full_app.command()
def status() -> None:
    """Show whether the proxy is running, plus configuration and storage state."""
    cfg = base_settings
    cfg.ensure_dirs()
    state = process.read_state(cfg)
    table = Table(title="Argus status", show_header=False)
    table.add_row("Proxy", f"[green]running[/green] (pid {state.pid}) on {state.host}:{state.port}, "
                           f"project '{state.project}'" if state else "[yellow]not running[/yellow]")
    if not state and process.port_in_use(cfg.host, cfg.port):
        table.add_row("Port", f"[red]{cfg.host}:{cfg.port} is in use by an untracked process[/red] "
                              f"[dim](find it: sudo ss -ltnp 'sport = :{cfg.port}')[/dim]")
    table.add_row("Configured bind", f"{cfg.host}:{cfg.port}")
    table.add_row("Data directory", str(cfg.data_dir))
    table.add_row("Database", str(cfg.db_path) + ("" if cfg.db_path.exists() else "  (created on first use)"))
    proj = None
    if cfg.db_path.exists():
        repo = _repo()
        pid = repo.active_project_id()
        proj = repo.get_project_by_id(pid)
        table.add_row("Active project", f"{proj.name} ({proj.request_count} requests)")
    table.add_row("CA certificate", str(ca_cert_path(cfg.ca_dir)) + ("" if ca_cert_path(cfg.ca_dir).exists() else "  (not generated yet)"))
    eff = effective_settings(cfg, proj.scope_hosts if proj else None, proj.extra_headers if proj else None)
    scope_label = ", ".join(eff.in_scope_hosts) if eff.in_scope_hosts \
        else "[red]none configured — active replay is blocked until set[/red]"
    if proj and proj.scope_hosts is not None:
        scope_label += " [dim](project override)[/dim]"
    table.add_row("In-scope hosts", scope_label)
    if proj and proj.extra_headers is not None:
        table.add_row("Project headers", ", ".join(eff.replay_extra_headers) + " [dim](project override)[/dim]")
    try:
        import mitmproxy.version as mv
        table.add_row("mitmproxy", mv.VERSION)
    except ImportError:
        table.add_row("mitmproxy", "[red]MISSING[/red]")
    console.print(table)
    from argus.security import security_warnings
    for w in security_warnings(cfg):
        console.print(f"[bold yellow]security warning:[/bold yellow] {w}")


@_full_app.command()
def ca() -> None:
    """Generate the local CA (if needed) and show browser trust instructions."""
    cert = ensure_ca(base_settings.ca_dir)
    console.print(install_instructions(cert, base_settings.host, base_settings.port))


@_full_app.command(name="console")
def console_cmd() -> None:
    """Metasploit-style interactive console: 'use <project>', then run any command by name."""
    from argus.console import run_console
    run_console()



# ---------------------------------------------------------------- history


def _filters(host, method, status_code, url, since=None, until=None, **extra) -> SearchFilters:
    from argus.search.filters import parse_time
    try:
        f = SearchFilters(
            host=host, method=method, status=status_code, url_contains=url,
            since=parse_time(since) if since else None, until=parse_time(until) if until else None, **extra,
        )
        f.conditions()  # validates the status expression early
        return f
    except ValueError as e:
        _fail(str(e))
        raise


def _print_summaries(rows) -> None:
    table = Table(show_lines=False)
    for col in ("ID", "Method", "Status", "Host", "Path", "Time", "Size"):
        table.add_column(col, overflow="ellipsis", no_wrap=col != "Path")
    for r in rows:
        status = Text(str(r.status) if r.status is not None else "ERR", style=status_style(r.status))
        path = r.full_path if len(r.full_path) <= 60 else r.full_path[:57] + "..."
        table.add_row(str(r.id), Text(r.method, style=method_style(r.method)), status, r.host, path,
                      human_duration(r.duration_ms), human_size(r.size))
    console.print(table)


@_full_app.command()
def history(
    method: str = typer.Option(None, help="HTTP method, e.g. POST."),
    status_code: str = typer.Option(None, "--status", help="Status: 403, or a class like 4xx."),
    host: str = typer.Option(None, help="Host; matches subdomains too (example.com or *.example.com)."),
    url: str = typer.Option(None, help="Substring of the URL."),
    since: str = typer.Option(None, help="Only requests after this time: 2h, 7d, 2026-11-13."),
    until: str = typer.Option(None, help="Only requests before this time."),
    limit: int = typer.Option(50, help="Maximum rows."),
    project: str = typer.Option(None, help="Project (default: active)."),
) -> None:
    """List captured requests from persistent storage (newest first)."""
    repo = _repo()
    pid = _project_id(repo, project)
    rows = repo.list_summaries(_filters(host, method, status_code, url, since, until), pid, limit=limit)
    if not rows:
        console.print("No matching requests.")
        return
    _print_summaries(rows)
    console.print(f"[dim]{len(rows)} shown, {repo.count_requests(pid)} total in project.[/dim]")


@_full_app.command()
def inspect(
    request_id: int,
    reveal: bool = typer.Option(False, "--reveal", help="Show sensitive headers/cookies unmasked."),
    part: str = typer.Option("all", "--part", help="all | request | response"),
) -> None:
    """Show full request/response detail for one captured transaction."""
    repo = _repo()
    txn = repo.get_transaction(request_id)
    if txn is None:
        _fail(f"no request with id {request_id}")
    console.print(Text(request_view.summary_line(txn), style="bold"))
    tags = repo.tags_for(request_id)
    if tags:
        console.print(f"tags: {', '.join(tags)}")
    if not reveal:
        console.print("[dim]Sensitive headers and cookies are masked. Use --reveal to show them.[/dim]")
    if part in ("all", "request"):
        console.rule("REQUEST")
        console.print(Text(request_view.raw_request(txn, reveal)))
        console.print(Text("\nCookies:\n" + request_view.cookies_text(txn, reveal)))
        console.print(Text("\nParameters:\n" + request_view.params_text(txn)))
    if part in ("all", "response"):
        console.rule("RESPONSE")
        console.print(Text(response_view.timing_text(txn), style="dim"))
        console.print(Text(response_view.raw_response(txn, reveal)))
    if txn.is_websocket:
        console.rule("WEBSOCKET MESSAGES")
        for msg in repo.list_ws_messages(request_id, limit=50):
            arrow = "->" if msg.direction == "client" else "<-"
            console.print(Text(f"{arrow} [{msg.kind}] {msg.length} B  {msg.preview[:100]}"))


@_full_app.command()
def ui(project: str = typer.Option(None, help="Project to show (default: active).")) -> None:
    """Open the live terminal dashboard (reads the database; works with a running proxy)."""
    from argus.terminal.app import ArgusApp
    repo = _repo()
    ArgusApp(repo, _project_id(repo, project), base_settings).run()


app.command(name="ui")(ui)  # exposed on the public CLI too


# --------------------------------------------------------------- projects

projects_app = typer.Typer(help="List and manage research projects (independent traffic histories).",
                           invoke_without_command=True)
_full_app.add_typer(projects_app, name="projects")


@projects_app.callback()
def projects_list(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is not None:
        return
    table = Table(title="Projects")
    for col in ("", "Name", "Requests", "Scope override", "Header override", "Notes"):
        table.add_column(col)
    for p in _repo().list_projects():
        table.add_row(
            "*" if p.active else "", p.name, str(p.request_count),
            ", ".join(p.scope_hosts) if p.scope_hosts is not None else "[dim]inherited[/dim]",
            ", ".join(p.extra_headers) if p.extra_headers is not None else "[dim]inherited[/dim]",
            p.notes,
        )
    console.print(table)
    console.print("[dim]* = active project. 'inherited' = uses ~/.argus/config.toml.[/dim]")


@projects_app.command("create")
def projects_create(
    name: str,
    notes: str = typer.Option("", help="Free-text notes."),
    no_activate: bool = typer.Option(False, "--no-activate"),
    scope: list[str] = typer.Option(
        None, "--scope", help="In-scope host for this project only (repeatable), e.g. '*.deriv.com'. "
        "Omit to inherit the global config's in_scope_hosts."
    ),
    header: list[str] = typer.Option(
        None, "--header", "-H", help="Header added to every replay from this project (repeatable): "
        "'Name: value', e.g. required research/legal headers for a program. "
        "Omit to inherit the global config's replay_extra_headers."
    ),
) -> None:
    """Create a project (and make it active). Optionally pin its own scope and required headers."""
    from argus.projects.manager import ProjectManager
    from argus.replay import editor

    try:
        extra_headers = dict(editor.parse_header(h) for h in header) if header else None
    except editor.EditError as e:
        _fail(str(e))
    try:
        ProjectManager(_repo()).create(
            name, notes, activate=not no_activate,
            scope_hosts=list(scope) if scope else None, extra_headers=extra_headers,
        )
    except ValueError as e:
        _fail(str(e))
    console.print(f"[green]Created project '{name}'[/green]" + ("" if no_activate else " and made it active."))
    if scope:
        console.print(f"  scope override: {', '.join(scope)}")
    if extra_headers:
        console.print(f"  header override: {', '.join(extra_headers)}")


@projects_app.command("edit")
def projects_edit(
    name: str,
    notes: str = typer.Option(None, help="Replace the free-text notes."),
    scope: list[str] = typer.Option(None, "--scope", help="Replace this project's scope override (repeatable)."),
    header: list[str] = typer.Option(None, "--header", "-H", help="Replace this project's header override (repeatable: 'Name: value')."),
    clear_scope: bool = typer.Option(False, "--clear-scope", help="Remove the scope override; inherit the global config again."),
    clear_headers: bool = typer.Option(False, "--clear-headers", help="Remove the header override; inherit the global config again."),
) -> None:
    """Edit an existing project's notes, scope, or required headers."""
    from argus.replay import editor

    try:
        extra_headers = dict(editor.parse_header(h) for h in header) if header else None
    except editor.EditError as e:
        _fail(str(e))
    try:
        _repo().update_project(
            name, notes=notes, scope_hosts=list(scope) if scope else None, extra_headers=extra_headers,
            clear_scope=clear_scope, clear_headers=clear_headers,
        )
    except KeyError as e:
        _fail(str(e.args[0]))
    console.print(f"[green]Updated project '{name}'.[/green]")


@projects_app.command("use")
def projects_use(name: str) -> None:
    """Switch the active project."""
    try:
        _repo().set_active_project(name)
    except KeyError as e:
        _fail(str(e.args[0]))
    console.print(f"Active project is now '{name}'. (A running proxy keeps recording into the project it started with.)")


@projects_app.command("delete")
def projects_delete(name: str, yes: bool = typer.Option(False, "--yes", help="Skip confirmation.")) -> None:
    """Delete a project and ALL of its captured traffic (including 'default')."""
    if not yes and not typer.confirm(f"Permanently delete project '{name}' and all its traffic?"):
        raise typer.Exit(code=1)
    try:
        n = _repo().delete_project(name)
    except (KeyError, ValueError) as e:
        _fail(str(e.args[0]))
    console.print(f"Deleted project '{name}' ({n} requests).")


@projects_app.command("backup")
def projects_backup(dest: Path = typer.Argument(None, help="Destination file (default: ~/.argus/backups/...)."),
                    include_bodies: bool = typer.Option(False, "--include-bodies", help="Also copy large stored bodies.")) -> None:
    """Make a consistent backup of the whole database."""
    cfg = base_settings
    dest = dest or cfg.data_dir / "backups" / f"argus-{time.strftime('%Y%m%d-%H%M%S')}.db"
    out = _repo().backup(dest, include_bodies)
    console.print(f"Backup written to {out} (owner-only). It contains unredacted traffic — protect it.")


# -------------------------------------------------- later-phase commands


@_full_app.command()
def search(
    query: str = typer.Argument(None, help="Text to find in URLs, headers, parameters and bodies."),
    method: str = typer.Option(None, help="HTTP method."),
    status_code: str = typer.Option(None, "--status", help="403 or 4xx."),
    host: str = typer.Option(None, help="Host (matches subdomains)."),
    header: str = typer.Option(None, help="Substring of a header name or value."),
    param: str = typer.Option(None, help="Substring of a parameter name or value."),
    req: str = typer.Option(None, "--req-body", help="Substring of the request body."),
    res: str = typer.Option(None, "--res-body", help="Substring of the response body."),
    since: str = typer.Option(None, help="2h, 7d, 2026-11-13."),
    until: str = typer.Option(None),
    limit: int = typer.Option(30, help="Maximum results."),
    project: str = typer.Option(None, help="Project (default: active)."),
    reveal: bool = typer.Option(False, "--reveal", help="Do not redact detected secrets in snippets."),
) -> None:
    """Search persisted traffic (all of history, not just what is on screen)."""
    from argus.search.engine import SearchEngine
    repo = _repo()
    pid = _project_id(repo, project)
    f = _filters(host, method, status_code, None, since, until,
                 header=header, param=param, request_body=req, response_body=res, text=query)
    if f.is_empty():
        _fail("give a query and/or at least one filter (e.g. argus search \"token\" or --method POST --status 200)")
    hits = SearchEngine(repo).search(f, pid, limit=limit)
    if not hits:
        console.print("No matches.")
        return
    for h in hits:
        r = h.summary
        line = Text()
        line.append(f"#{r.id} ", style="bold")
        line.append(r.method, style=method_style(r.method))
        line.append(f" {r.status if r.status is not None else 'ERR'} ", style=status_style(r.status))
        line.append(f"{r.host}{r.full_path[:80]}")
        console.print(line)
        for where, snip in h.matches:
            console.print(Text(f"    {where}: {snip}", style="dim"))
    console.print(f"[dim]{len(hits)} result(s). Inspect one with: argus inspect <id>[/dim]")


@_full_app.command()
def endpoints(
    host: str = typer.Option(None, help="Only this host (and its subdomains)."),
    api_only: bool = typer.Option(False, "--api", help="Only API-looking endpoints."),
    include_static: bool = typer.Option(False, "--static", help="Include static assets."),
    project: str = typer.Option(None),
) -> None:
    """List discovered unique endpoints, grouped by host."""
    from argus.analyzer.endpoints import EndpointAnalyzer
    repo = _repo()
    pid = _project_id(repo, project)
    analyzer = EndpointAnalyzer(include_static=include_static)
    for txn in repo.iter_transactions(pid, body_limit=0):
        analyzer.feed(txn)
    rows = analyzer.sorted(host, api_only)
    if not rows:
        console.print("No endpoints found.")
        return
    current = None
    table = None
    for e in rows:
        if e.host != current:
            if table:
                console.print(table)
            current = e.host
            table = Table(title=e.host, title_justify="left")
            for col in ("Methods", "Endpoint", "Calls", "Statuses", "Notes"):
                table.add_column(col)
        notes = ", ".join(n for n, on in (("api", e.is_api), ("repeated", e.repeated)) if on)
        table.add_row(" ".join(f"{m}" for m in sorted(e.methods)), e.pattern, str(e.count),
                      " ".join(f"{c}x{n}" if n > 1 else str(c) for c, n in sorted(e.statuses.items())), notes)
    if table:
        console.print(table)
    console.print(f"[dim]{len(rows)} unique endpoints. {{id}}/{{uuid}}/{{token}} mark normalised path segments.[/dim]")


@_full_app.command()
def params(
    category: str = typer.Option(None, help="object-reference | privilege | redirect | credential | personal-data"),
    all_params: bool = typer.Option(False, "--all", help="Show every parameter, not just interesting ones."),
    project: str = typer.Option(None),
) -> None:
    """List discovered parameters of interest (ids, roles, redirects, tokens)."""
    from argus.analyzer.parameters import ParameterAnalyzer
    repo = _repo()
    pid = _project_id(repo, project)
    analyzer = ParameterAnalyzer()
    for txn in repo.iter_transactions(pid, body_limit=200_000):
        analyzer.feed(txn)
    rows = sorted(analyzer.params.values(), key=lambda p: (p.category or "zzz", -p.count, p.name)) if all_params \
        else analyzer.interesting(category)
    if not rows:
        console.print("No interesting parameters found yet.")
        return
    table = Table(title="Parameters")
    for col in ("Name", "Category", "Where", "Seen", "Endpoints", "Examples"):
        table.add_column(col, overflow="fold")
    for p in rows:
        table.add_row(p.name, p.category or "-", ",".join(sorted(p.locations)), str(p.count),
                      str(len(p.endpoints)), ", ".join(p.examples))
    console.print(table)
    console.print("[dim]Credential-like values are masked. Categories are heuristics for where to look, not findings.[/dim]")


SEV_STYLE = {"high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}


def _print_leads(leads, min_severity: str, category: str | None) -> None:
    from argus.analyzer.leads import DISCLAIMER, severity_rank
    shown = [l for l in leads if severity_rank(l.severity) >= severity_rank(min_severity)
             and (not category or l.category.startswith(category))]
    if not shown:
        console.print("No leads at this severity/category.")
    else:
        table = Table(title="Potential investigation leads")
        for col in ("Lead", "Category", "Title", "Req"):
            table.add_column(col, overflow="fold")
        for l in shown:
            table.add_row(Text(l.severity, style=SEV_STYLE.get(l.severity, "")), l.category, l.title,
                          str(l.request_id) if l.request_id else "-")
        console.print(table)
    console.print(f"[yellow]{DISCLAIMER}[/yellow]")


@_full_app.command()
def analyze(
    min_severity: str = typer.Option("info", "--min-severity", help="info | low | medium | high"),
    category: str = typer.Option(None, help="Only categories starting with this (e.g. secret, auth, parameter)."),
    detail: bool = typer.Option(False, "--detail", help="Also print each lead's explanation."),
    project: str = typer.Option(None),
) -> None:
    """Run passive analysis over captured traffic and save the resulting leads."""
    from argus.analyzer import run_analysis
    from argus.analyzer.leads import SEVERITIES
    if min_severity not in SEVERITIES:
        _fail(f"--min-severity must be one of {', '.join(SEVERITIES)}")
    repo = _repo()
    pid = _project_id(repo, project)
    result = run_analysis(repo.iter_transactions(pid, body_limit=200_000))
    repo.replace_findings(pid, result.leads)
    console.print(f"Analyzed {result.analyzed} transactions; {len(result.leads)} leads saved to the project.\n")
    _print_leads(result.leads, min_severity, category)
    if detail:
        for l in result.leads:
            if l.detail:
                console.print(Text(f"- {l.title}\n    {l.detail}"))


def _print_response_summary(result, reveal: bool) -> None:
    from argus.analyzer.secrets import redact_headers
    from argus.terminal.widgets import format_body
    if result.error and result.status_code is None:
        console.print(f"[red]Request failed:[/red] {result.error}")
        return
    console.print(Text(f"HTTP {result.status_code} {result.reason}", style=status_style(result.status_code)) +
                  Text(f"   {human_duration(result.duration_ms)}   {human_size(len(result.body))}"
                       + ("   (body truncated)" if result.truncated else ""), style="dim"))
    headers = result.headers if reveal else redact_headers(result.headers)
    console.print(Text("\n".join(f"{k}: {v}" for k, v in headers)))
    ctype = next((v for k, v in result.headers if k.lower() == "content-type"), "")
    console.print(Text("\n" + format_body(result.body, ctype, len(result.body), False, redact=not reveal)))
    if result.error:
        console.print(f"[yellow]note:[/yellow] {result.error}")


def _replay_core(
    request_id: int,
    method: str | None = None,
    header: list[str] | None = None,
    remove_header: list[str] | None = None,
    cookie: list[str] | None = None,
    remove_cookie: list[str] | None = None,
    query: list[str] | None = None,
    remove_query: list[str] | None = None,
    json_set: list[str] | None = None,
    form: list[str] | None = None,
    body: str | None = None,
    body_file: Path | None = None,
    edit: bool = False,
    yes: bool = False,
    no_diff: bool = False,
    reveal: bool = False,
) -> None:
    """Shared implementation behind both `replay` and `edit` (which is `replay --edit` under a friendlier name)."""
    from argus.analyzer.secrets import redact_headers
    from argus.proxy.scope import ScopeViolation
    from argus.replay import editor
    from argus.replay.diff import diff_responses, format_diff
    from argus.replay.engine import (
        RateLimitExceeded, ReplayEngine, ReplayError, view_from_transaction,
    )

    repo = _repo()
    txn = repo.get_transaction(request_id)
    if txn is None:
        _fail(f"no request with id {request_id}")
    txn_proj = repo.get_project_by_id(txn.project_id)
    cfg = effective_settings(base_settings, txn_proj.scope_hosts, txn_proj.extra_headers)
    engine = ReplayEngine(repo, cfg)
    try:
        spec = engine.spec_from_transaction(txn)
        edits = editor.Edits(
            method=method,
            set_headers=[editor.parse_header(h) for h in header or []],
            remove_headers=list(remove_header or []),
            set_cookies=[editor.parse_kv(c) for c in cookie or []],
            remove_cookies=list(remove_cookie or []),
            set_query=[editor.parse_kv(q) for q in query or []],
            remove_query=list(remove_query or []),
            json_set=[editor.parse_kv(j) for j in json_set or []],
            form_set=[editor.parse_kv(f) for f in form or []],
            body=body_file.read_bytes() if body_file else (body.encode() if body is not None else None),
        )
        new_spec, summary = editor.apply_edits(spec, edits)
        if edit:
            edited = typer.edit(editor.to_editable_json(new_spec), extension=".json")
            if edited is not None:
                final = editor.from_editable_json(edited)
                summary += editor.describe_changes(new_spec, final)
                new_spec = final
        new_spec, defaults_added = engine.with_default_headers(new_spec)
        summary += defaults_added
        engine.check(new_spec)
    except (editor.EditError, ReplayError, ScopeViolation) as e:
        _fail(str(e))

    console.rule("REQUEST TO SEND")
    console.print("changes: " + ("; ".join(summary) if summary else "none (replaying exactly as captured)"))
    console.print(Text(f"{new_spec.method} {new_spec.url}", style="bold"))
    hdrs = new_spec.headers if reveal else redact_headers(new_spec.headers)
    console.print(Text("\n".join(f"{k}: {v}" for k, v in hdrs)))
    if new_spec.body:
        console.print(Text("\n" + new_spec.body[:2000].decode("utf-8", errors="replace")))
    if not yes and not typer.confirm(f"\nSend this request to {txn.request.host}?"):
        console.print("Cancelled; nothing was sent.")
        raise typer.Exit(code=1)

    try:
        result = engine.send(new_spec, confirmed=True, original_request_id=request_id, edits=summary)
    except RateLimitExceeded as e:
        _fail(str(e))
    except (ReplayError, ScopeViolation) as e:
        _fail(str(e))

    console.rule(f"RESPONSE (stored as replay r{result.record_id})")
    _print_response_summary(result, reveal)
    for status, target in result.hops:
        console.print(f"[dim]redirect {status} -> {target}[/dim]")
    if result.redirect_blocked:
        console.print(f"[yellow]Redirect to out-of-scope target NOT followed:[/yellow] {result.redirect_blocked}")
    if not no_diff and result.status_code is not None:
        console.rule("DIFF vs ORIGINAL")
        console.print(Text(format_diff(diff_responses(view_from_transaction(txn), result.view()), reveal)))


_REPLAY_EDIT_OPTIONS = dict(
    method=typer.Option(None, "--method", help="Change the HTTP method."),
    header=typer.Option(None, "--header", "-H", help="Set a header: 'Name: value' (repeatable)."),
    remove_header=typer.Option(None, "--remove-header", help="Remove a header by name (repeatable)."),
    cookie=typer.Option(None, "--cookie", help="Set a cookie: name=value (repeatable)."),
    remove_cookie=typer.Option(None, "--remove-cookie", help="Remove a cookie by name."),
    query=typer.Option(None, "--query", help="Set a query parameter: name=value."),
    remove_query=typer.Option(None, "--remove-query", help="Remove a query parameter."),
    json_set=typer.Option(None, "--json", help="Set a JSON body field: path=value, e.g. user.id=5."),
    form=typer.Option(None, "--form", help="Set a form-body field: name=value."),
    body=typer.Option(None, "--body", help="Replace the whole request body."),
    body_file=typer.Option(None, "--body-file", help="Replace the body with a file's contents."),
    yes=typer.Option(False, "--yes", "-y", help="Skip the send confirmation prompt."),
    no_diff=typer.Option(False, "--no-diff", help="Do not compare with the original response."),
    reveal=typer.Option(False, "--reveal", help="Show sensitive headers/cookies unmasked."),
)


@_full_app.command()
def replay(
    request_id: int,
    method: str = _REPLAY_EDIT_OPTIONS["method"],
    header: list[str] = _REPLAY_EDIT_OPTIONS["header"],
    remove_header: list[str] = _REPLAY_EDIT_OPTIONS["remove_header"],
    cookie: list[str] = _REPLAY_EDIT_OPTIONS["cookie"],
    remove_cookie: list[str] = _REPLAY_EDIT_OPTIONS["remove_cookie"],
    query: list[str] = _REPLAY_EDIT_OPTIONS["query"],
    remove_query: list[str] = _REPLAY_EDIT_OPTIONS["remove_query"],
    json_set: list[str] = _REPLAY_EDIT_OPTIONS["json_set"],
    form: list[str] = _REPLAY_EDIT_OPTIONS["form"],
    body: str = _REPLAY_EDIT_OPTIONS["body"],
    body_file: Path = _REPLAY_EDIT_OPTIONS["body_file"],
    edit: bool = typer.Option(False, "--edit", help="Edit the full request in $EDITOR before sending."),
    yes: bool = _REPLAY_EDIT_OPTIONS["yes"],
    no_diff: bool = _REPLAY_EDIT_OPTIONS["no_diff"],
    reveal: bool = _REPLAY_EDIT_OPTIONS["reveal"],
) -> None:
    """Replay a captured request (optionally edited) against its own, in-scope host."""
    _replay_core(request_id, method, header, remove_header, cookie, remove_cookie, query, remove_query,
                 json_set, form, body, body_file, edit, yes, no_diff, reveal)


@_full_app.command()
def edit(
    request_id: int,
    method: str = _REPLAY_EDIT_OPTIONS["method"],
    header: list[str] = _REPLAY_EDIT_OPTIONS["header"],
    remove_header: list[str] = _REPLAY_EDIT_OPTIONS["remove_header"],
    cookie: list[str] = _REPLAY_EDIT_OPTIONS["cookie"],
    remove_cookie: list[str] = _REPLAY_EDIT_OPTIONS["remove_cookie"],
    query: list[str] = _REPLAY_EDIT_OPTIONS["query"],
    remove_query: list[str] = _REPLAY_EDIT_OPTIONS["remove_query"],
    json_set: list[str] = _REPLAY_EDIT_OPTIONS["json_set"],
    form: list[str] = _REPLAY_EDIT_OPTIONS["form"],
    body: str = _REPLAY_EDIT_OPTIONS["body"],
    body_file: Path = _REPLAY_EDIT_OPTIONS["body_file"],
    yes: bool = _REPLAY_EDIT_OPTIONS["yes"],
    no_diff: bool = _REPLAY_EDIT_OPTIONS["no_diff"],
    reveal: bool = _REPLAY_EDIT_OPTIONS["reveal"],
) -> None:
    """Open a captured request in $EDITOR, then ask to send it. Shorthand for 'replay --edit'.

    Any --header/--cookie/--json/etc. flags are applied first and show up
    already staged when $EDITOR opens, so you can combine quick flag edits
    with freehand editing of the rest of the request.
    """
    _replay_core(request_id, method, header, remove_header, cookie, remove_cookie, query, remove_query,
                 json_set, form, body, body_file, True, yes, no_diff, reveal)


def _load_view(repo: Repository, token: str):
    from argus.replay.engine import view_from_record, view_from_transaction
    token = token.strip().lower()
    if token.startswith("r"):
        if not token[1:].isdigit():
            _fail(f"invalid replay id '{token}' (use r<number>, e.g. r3)")
        rec = repo.get_replay(int(token[1:]))
        if rec is None:
            _fail(f"no replay with id {token}")
        return f"replay {token}", view_from_record(rec)
    if not token.isdigit():
        _fail(f"invalid id '{token}' (use a request number like 152, or r<number> for a replay)")
    txn = repo.get_transaction(int(token))
    if txn is None:
        _fail(f"no request with id {token}")
    return f"request #{token}", view_from_transaction(txn)


@_full_app.command()
def diff(
    id_a: str = typer.Argument(..., help="Request id (152) or replay id (r3)."),
    id_b: str = typer.Argument(..., help="Request id (153) or replay id (r4)."),
    reveal: bool = typer.Option(False, "--reveal", help="Do not redact headers/values in the diff."),
) -> None:
    """Compare the responses of two captured or replayed transactions."""
    from argus.replay.diff import diff_responses, format_diff
    repo = _repo()
    label_a, a = _load_view(repo, id_a)
    label_b, b = _load_view(repo, id_b)
    console.print(Text(f"{label_a}  vs  {label_b}", style="bold"))
    console.print(Text(format_diff(diff_responses(a, b), reveal)))


@_full_app.command()
def replays(limit: int = typer.Option(20, help="Maximum rows."), project: str = typer.Option(None)) -> None:
    """List recent replays (stored separately from captured traffic)."""
    repo = _repo()
    rows = repo.list_replays(_project_id(repo, project), limit)
    if not rows:
        console.print("No replays yet.")
        return
    table = Table(title="Replays")
    for col in ("ID", "Orig", "Method", "Status", "URL", "Time", "Changes"):
        table.add_column(col, overflow="fold")
    for r in rows:
        table.add_row(f"r{r.id}", str(r.original_request_id or "-"), r.method,
                      Text(str(r.status_code) if r.status_code is not None else "ERR", style=status_style(r.status_code)),
                      r.url[:70], human_duration(r.duration_ms), r.edits or "-")
    console.print(table)


@_full_app.command(name="export")
def export_cmd(
    format: str = typer.Option("json", "--format", "-f", help="traffic: json | har | csv   analysis: json | csv | md"),
    what: str = typer.Option("traffic", "--what", help="traffic | analysis"),
    request_id: list[int] = typer.Option(None, "--id", help="Export only this request id (repeatable)."),
    output: str = typer.Option(None, "--output", "-o", help="Output file, or '-' for stdout (default: ~/.argus/exports/)."),
    host: str = typer.Option(None, help="Filter: host (matches subdomains)."),
    method: str = typer.Option(None, help="Filter: HTTP method."),
    status_code: str = typer.Option(None, "--status", help="Filter: 403 or 4xx."),
    url: str = typer.Option(None, help="Filter: URL substring."),
    query: str = typer.Option(None, "--text", help="Filter: text anywhere (URL, headers, params, bodies)."),
    since: str = typer.Option(None, help="Filter: 2h, 7d, 2026-11-13."),
    until: str = typer.Option(None),
    no_redact: bool = typer.Option(False, "--no-redact", help="Include credentials, tokens and cookies UNMASKED."),
    max_body: int = typer.Option(10_000_000, help="Max body bytes exported per message."),
    project: str = typer.Option(None, help="Project (default: active)."),
) -> None:
    """Export a project, filtered traffic, specific requests, or analysis results."""
    import sys
    from argus.exports import ExportError, export_analysis, export_traffic

    if what not in ("traffic", "analysis"):
        _fail("--what must be 'traffic' or 'analysis'")
    repo = _repo()
    pid = _project_id(repo, project)
    pname = next(p.name for p in repo.list_projects() if p.id == pid)
    dest = None if output is None else (sys.stdout if output == "-" else Path(output).expanduser())
    try:
        if what == "analysis":
            if request_id or any([host, method, status_code, url, query, since, until]):
                _fail("filters and --id apply to traffic exports only; analysis always covers the whole project")
            summary = export_analysis(repo, pid, pname, format, output=dest, cfg=base_settings)
        else:
            f = _filters(host, method, status_code, url, since, until, text=query)
            summary = export_traffic(
                repo, pid, pname, format, output=dest, cfg=base_settings,
                filters=None if f.is_empty() else f, ids=list(request_id) if request_id else None,
                redact=not no_redact, max_body=max_body,
            )
    except ExportError as e:
        _fail(str(e))
    if summary.path is None:  # streamed to stdout: keep stdout clean, report on stderr
        err.print(f"exported {summary.count} item(s) as {summary.fmt}")
        return
    console.print(f"[green]Exported {summary.count} {'lead(s)' if what == 'analysis' else 'transaction(s)'}[/green] "
                  f"as {summary.fmt.upper()} to {summary.path}  (owner-only file)")
    if no_redact:
        console.print("[bold yellow]WARNING: this export contains UNMASKED credentials, tokens and cookies. "
                      "Do not share or commit it.[/bold yellow]")
    elif what == "traffic":
        console.print("[dim]Sensitive headers, cookies and detected secrets are masked. Use --no-redact for a full-fidelity copy.[/dim]")


def run() -> None:
    app()


if __name__ == "__main__":
    run()
