"""Reusable terminal presentation helpers for the educational CLI tools."""

from contextlib import contextmanager
from typing import Iterable, Iterator, Mapping, Sequence

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table


class TerminalUI:
    """Present structured output with an accessible plain-text mode."""

    _MESSAGE_STYLES = {
        "info": ("INFO", "cyan"),
        "success": ("OK", "green"),
        "warning": ("WARNING", "yellow"),
        "error": ("ERROR", "bold red"),
    }

    def __init__(
        self,
        *,
        plain: bool = False,
        console: Console | None = None,
    ) -> None:
        self.plain = plain
        self.console = console or Console(
            highlight=False,
            markup=not plain,
            no_color=plain,
        )

    def header(
        self,
        title: str,
        *,
        subtitle: str | None = None,
        details: Mapping[str, str] | None = None,
    ) -> None:
        """Display a clear heading and optional contextual details."""
        lines = [subtitle] if subtitle else []
        if details:
            lines.extend(f"{label}: {value}" for label, value in details.items())

        if self.plain:
            self.console.print(f"\n=== {title} ===")
            for line in lines:
                self.console.print(line)
            return

        body = "\n".join(escape(line) for line in lines)
        self.console.print(
            Panel(
                body,
                title=f"[bold]{escape(title)}[/bold]",
                border_style="cyan",
                expand=False,
            )
        )

    def message(self, text: str, *, kind: str = "info") -> None:
        """Display a consistently labelled status message."""
        label, style = self._MESSAGE_STYLES.get(kind, self._MESSAGE_STYLES["info"])
        if self.plain:
            self.console.print(f"[{label}] {text}")
        else:
            self.console.print(f"[{style}][{label}][/{style}] {escape(str(text))}")

    def section(self, title: str) -> None:
        """Start a visually distinct output section."""
        if self.plain:
            self.console.print(f"\n--- {title} ---")
        else:
            self.console.rule(f"[bold]{escape(title)}[/bold]", style="blue")

    def table(
        self,
        *,
        title: str,
        columns: Sequence[tuple[str, str]],
        rows: Iterable[Sequence[object]],
    ) -> None:
        """Render tabular information, retaining readable redirected output."""
        materialised_rows = [
            tuple(str(value) if value is not None else "" for value in row)
            for row in rows
        ]

        if self.plain:
            self.section(title)
            for row in materialised_rows:
                values = [
                    f"{columns[index][0]}: {value}" for index, value in enumerate(row)
                ]
                self.console.print(" | ".join(values))
            return

        table = Table(title=title, box=box.ROUNDED, header_style="bold cyan")
        for heading, style in columns:
            table.add_column(heading, style=style)
        for row in materialised_rows:
            table.add_row(*(escape(value) for value in row))
        self.console.print(table)

    def note(
        self,
        title: str,
        lines: Iterable[str],
        *,
        style: str = "blue",
    ) -> None:
        """Display guidance without losing readability in plain mode."""
        materialised_lines = [str(line) for line in lines]
        if self.plain:
            self.section(title)
            for line in materialised_lines:
                self.console.print(f"- {line}")
            return

        self.console.print(
            Panel(
                "\n".join(f"- {escape(line)}" for line in materialised_lines),
                title=f"[bold]{escape(title)}[/bold]",
                border_style=style,
                expand=False,
            )
        )

    @contextmanager
    def activity(self, description: str) -> Iterator[None]:
        """Show progress only when the output stream supports animation."""
        if self.plain or not self.console.is_terminal:
            self.message(description)
            yield
            return

        with self.console.status(
            f"[bold cyan]{escape(description)}[/bold cyan]",
            spinner="dots",
        ):
            yield
