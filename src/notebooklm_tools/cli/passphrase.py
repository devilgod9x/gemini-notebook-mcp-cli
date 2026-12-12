"""Terminal prompts for passphrase-protected profiles (experimental).

The storage layer never prompts by itself: the CLI registers a provider that
asks on the terminal. Without a terminal nothing is registered, so a command
fails at once with PassphraseRequiredError instead of waiting for input.
"""

from __future__ import annotations

import getpass
import sys

from notebooklm_tools.cli.utils import make_console

# Exit code for "needs a passphrase but cannot ask" (cron, pipes, scripts).
EXIT_PASSPHRASE_REQUIRED = 3

_err = make_console(stderr=True)


def stdin_is_terminal() -> bool:
    """True when this process can read a passphrase from an interactive terminal."""
    return sys.stdin.isatty()


def _ask(profile_name: str, attempt: int) -> str | None:
    if attempt > 1:
        _err.print("[yellow]Wrong passphrase, try again.[/yellow]")
    try:
        return getpass.getpass(f"Passphrase for profile '{profile_name}': ")
    except EOFError:  # Ctrl-D / closed stdin: a cancel, never a wrong passphrase
        return None


def install_passphrase_provider() -> None:
    """Let this CLI process ask for passphrases, if it runs in a terminal."""
    from notebooklm_tools.services.auth_storage import set_passphrase_provider

    if stdin_is_terminal():
        set_passphrase_provider(_ask)
    else:
        set_passphrase_provider(None)


def prompt_new_passphrase() -> str:
    """Ask for a new passphrase twice. Raises ValueError on mismatch or no terminal."""
    from notebooklm_tools.services.auth_storage import MIN_PASSPHRASE_LENGTH

    if not stdin_is_terminal():
        raise ValueError("A new passphrase can only be entered in an interactive terminal.")
    first = getpass.getpass(f"New passphrase (at least {MIN_PASSPHRASE_LENGTH} characters): ")
    second = getpass.getpass("Repeat the new passphrase: ")
    if first != second:
        raise ValueError("The two passphrases do not match. Nothing was changed.")
    return first
