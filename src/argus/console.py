"""
Interactive REPL front-end over the existing Typer/Click app.

Metasploit-style workflow: `use <project>` pins a project for the rest of
the session, then every other verb (history, inspect, search, endpoints,
params, analyze, replay, edit, diff, export, start, stop, status, ca,
projects ...) runs exactly as it would from the shell, just without
retyping `argus` and `--project <name>` every time.

This module intentionally does not reimplement any real command: it
dispatches through the same Click command tree `argus.main._full_app`
builds, so behaviour (including safety checks) can never drift between
`argus X` on the shell and `X` inside the console. The only verbs
handled here directly are console-native ones with no shell equivalent:
`use`, `clear`/`cls`, `help`, `exit`/`quit`/`q`.

Line editing: importing `readline` (stdlib, GNU readline binding) is what
gives the `input()` builtin arrow-key history, left/right cursor movement,
and backspace-over-word editing. Without it, those keys are delivered to
us as raw escape bytes (e.g. an up-arrow shows up as the literal text
`^[[A`) because nothing in the process is interpreting the terminal's
escape sequences. Importing it is the whole fix; everything else below
just makes use of it (persistent history across sessions).
"""

from __future__ import annotations

import shlex
import sys

try:
    import readline  # noqa: F401  (import alone enables line editing + history)
    _HAS_READLINE = True
except ImportError:  # pragma: no cover - not available on stock Windows Python
    _HAS_READLINE = False

import click
import typer
from rich.console import Console

console = Console()

BANNER = r"""
[bold cyan]    _    ____   ____ _   _ ____
   / \  |  _ \ / ___| | | / ___|
  / _ \ | |_) | |  _| | | \___ \
 / ___ \|  _ <| |_| | |_| |___) |
/_/   \_\_| \_\\____|\___/|____/[/bold cyan]
[dim]Interactive console. 'help' for commands, '<command> help' for just that one, 'use <project>' to pick a project, 'exit' to quit.[/dim]
"""

HISTORY_FILE = "~/.argus/console_history"
HISTORY_MAX = 2000

# Console-native verbs: no shell equivalent, handled here instead of being
# dispatched into the Click tree.
CONSOLE_COMMANDS = [
    ("use <project>", "Switch the active project (also: 'use project <name>')."),
    ("clear / cls", "Clear the screen, including scrollback."),
    ("help", "List all commands."),
    ("help <command>", "Show full options for one command (same as '<command> help')."),
    ("exit / quit / q", "Leave the console."),
]
EXIT_VERBS = {"exit", "quit", "q"}
NATIVE_HEADS = {"use", "clear", "cls", "help", "exit", "quit", "q"}


def _active_project_label(repo) -> str:
    try:
        pid = repo.active_project_id()
        return next(p.name for p in repo.list_projects() if p.id == pid)
    except Exception:
        return "?"


def _clear_screen() -> None:
    # Rich's Console.clear() only sends "\033[2J\033[H" (clear viewport, home
    # cursor), which some terminals (tmux, certain emulators) treat as just
    # scrolling to a blank viewport instead of a real clear, since it leaves
    # scrollback intact. Adding \033[3J clears the scrollback buffer too.
    sys.stdout.write("\033[H\033[2J\033[3J")
    sys.stdout.flush()


def _print_help(cli: click.Group) -> None:
    """Simple, flat command list. No boxes, no tables - just names and descriptions."""
    console.print("[bold]Console commands[/bold]")
    for name, desc in CONSOLE_COMMANDS:
        console.print(f"  [cyan]{name:<28}[/cyan] {desc}")

    console.print()
    console.print("[bold]Commands[/bold]  (same as 'argus <command>' from the shell)")
    for name, cmd in sorted(cli.commands.items()):
        console.print(f"  [cyan]{name:<28}[/cyan] {cmd.get_short_help_str(limit=90)}")

    console.print()
    console.print("[dim]'<command> help' or 'help <command>' shows that command's full options.[/dim]")


def run_console() -> None:
    from argus.main import _full_app
    from argus.storage.repository import open_repository
    from argus.config import settings as base_settings

    cli = typer.main.get_command(_full_app)  # click.Group: every real command lives here
    repo = open_repository(base_settings)

    history_path = None
    if _HAS_READLINE:
        import os
        history_path = os.path.expanduser(HISTORY_FILE)
        os.makedirs(os.path.dirname(history_path), exist_ok=True)
        readline.set_history_length(HISTORY_MAX)
        try:
            readline.read_history_file(history_path)
        except FileNotFoundError:
            pass

    console.print(BANNER)
    while True:
        try:
            label = _active_project_label(repo)
            console.print(f"[bold green]argus[/bold green]([cyan]{label}[/cyan]) > ", end="")
            line = input()
        except (EOFError, KeyboardInterrupt):
            console.print()
            break

        line = line.strip()
        if not line:
            continue

        try:
            tokens = shlex.split(line)
        except ValueError as e:
            console.print(f"[red]error:[/red] {e}")
            continue

        head, rest = tokens[0], tokens[1:]

        if head in EXIT_VERBS:
            break

        if head in ("clear", "cls"):
            _clear_screen()
            continue

        if head == "help" and not rest:
            _print_help(cli)
            continue

        if head == "help" and rest:
            # "help <command>" -> that command's own --help
            tokens = [rest[0], *rest[1:], "--help"]
        elif rest and rest[-1].lower() == "help" and head not in NATIVE_HEADS:
            # "<command> help" (and "<command> <subcommand> help") -> --help
            tokens = [head, *rest[:-1], "--help"]
        elif head == "use":
            # Metasploit-style "use <project>": also accept "use project <name>".
            if rest and rest[0] == "project":
                rest = rest[1:]
            if not rest:
                console.print("usage: use <project-name>")
                continue
            tokens = ["projects", "use", rest[0]]

        # `start` would take over this prompt (and hide status/history/stop), so run it
        # in the background here. Use the shell `argus start` for a foreground proxy.
        if tokens[0] == "start" and not {"--detach", "--ui", "--help", "-h"} & set(tokens):
            tokens.append("--detach")

        try:
            cli.main(args=tokens, prog_name="argus", standalone_mode=False)
        except KeyboardInterrupt:
            console.print("\n[yellow]interrupted[/yellow]")
        except click.exceptions.Exit:
            pass
        except click.exceptions.UsageError as e:
            console.print(f"[red]{e.format_message()}[/red]")
        except SystemExit:
            pass
        except Exception as e:  # keep the console alive on unexpected errors
            console.print(f"[red]error:[/red] {e}")

    if _HAS_READLINE and history_path:
        try:
            readline.write_history_file(history_path)
        except OSError:
            pass

    console.print("[dim]bye.[/dim]")
