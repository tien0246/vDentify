import asyncio
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

from patchpoc.settings import get_settings
from patchpoc.mcp_client import MCPClient
from patchpoc.llm import create_llm
from patchpoc.analyzer import analyze_patch
from patchpoc.storage import save_analysis, get_analysis, list_analyses


app = typer.Typer(
    name="patchpoc",
    help="AI-powered binary patch analysis for vulnerability discovery",
    add_completion=False,
)
console = Console()

_config_path: Optional[Path] = None

@app.callback()
def main_callback(
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to configuration YAML file (default: ~/.patchpoc/config.yml)",
        exists=True,
        dir_okay=False,
    )
):
    """Global options for all commands."""
    global _config_path
    _config_path = config


def print_vulnerabilities(vulnerabilities: list, title: str = "Vulnerabilities Found"):
    """Print vulnerabilities in a formatted table."""
    if not vulnerabilities:
        console.print("[green]No vulnerabilities detected.[/green]")
        return
    
    table = Table(title=title, show_header=True, header_style="bold magenta")
    table.add_column("Function", style="cyan", no_wrap=False)
    table.add_column("Type", style="yellow")
    table.add_column("Severity", style="red")
    table.add_column("Confidence", justify="right")
    table.add_column("Description", style="dim", no_wrap=False)
    
    for vuln in vulnerabilities:
        severity_color = {
            "CRITICAL": "red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "green",
        }.get(vuln.get("severity", "").upper(), "white")
        
        table.add_row(
            vuln.get("function_name", "N/A"),
            vuln.get("type", "N/A"),
            f"[{severity_color}]{vuln.get('severity', 'N/A')}[/{severity_color}]",
            f"{vuln.get('confidence', 0):.2f}",
            vuln.get("description", "N/A"),
        )
    
    console.print(table)


@app.command()
def analyze(
    old_binary: Path = typer.Argument(..., help="Path to the old binary file", exists=True, dir_okay=False),
    new_binary: Path = typer.Argument(..., help="Path to the new binary file", exists=True, dir_okay=False),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path for the analysis results (JSON)"),
):
    """Analyze a binary patch for potential security vulnerabilities."""
    
    async def run_analysis():
        settings = get_settings(_config_path)
        
        with console.status("[bold green]Initializing MCP clients...", spinner="dots"):
            mcp_client = MCPClient(settings.mcp_diff_server_url, settings.mcp_binql_server_url)
            await mcp_client.initialize()
        
        console.print("[green]✓[/green] MCP clients initialized")
        
        with console.status("[bold green]Initializing LLM...", spinner="dots"):
            llm = create_llm(settings)
        
        console.print("[green]✓[/green] LLM initialized")
        
        try:
            with console.status(f"[bold green]Analyzing patch: {old_binary.name} → {new_binary.name}...", spinner="dots"):
                result = await analyze_patch(llm, mcp_client, str(old_binary), str(new_binary))
            
            console.print(f"[green]✓[/green] Analysis complete")
            
            analysis_id = save_analysis(result, settings.analysis_storage_path)
            result["analysis_id"] = analysis_id
            
            console.print(Panel(
                f"[bold]Analysis ID:[/bold] {analysis_id}\n"
                f"[bold]Timestamp:[/bold] {result['timestamp']}\n"
                f"[bold]Old Binary:[/bold] {result['old_binary']}\n"
                f"[bold]New Binary:[/bold] {result['new_binary']}\n"
                f"[bold]Vulnerabilities:[/bold] {len(result['vulnerabilities'])}",
                title="Analysis Summary",
                border_style="green"
            ))
            
            print_vulnerabilities(result["vulnerabilities"])
            
            if output:
                import json
                output.parent.mkdir(parents=True, exist_ok=True)
                with open(output, "w") as f:
                    json.dump(result, f, indent=2)
                console.print(f"[green]✓[/green] Results saved to {output}")
            
        finally:
            await mcp_client.close()
    
    try:
        asyncio.run(run_analysis())
    except Exception as e:
        console.print(f"[red]✗ Error:[/red] {str(e)}")
        raise typer.Exit(code=1)


@app.command()
def show(
    analysis_id: str = typer.Argument(..., help="Analysis ID to retrieve"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed information"),
):
    """Show a specific analysis result."""
    settings = get_settings(_config_path)
    result = get_analysis(analysis_id, settings.analysis_storage_path)
    
    if not result:
        console.print(f"[red]✗ Analysis not found:[/red] {analysis_id}")
        raise typer.Exit(code=1)
    
    console.print(Panel(
        f"[bold]Analysis ID:[/bold] {result.get('analysis_id', 'N/A')}\n"
        f"[bold]Timestamp:[/bold] {result.get('timestamp', 'N/A')}\n"
        f"[bold]Old Binary:[/bold] {result.get('old_binary', 'N/A')}\n"
        f"[bold]New Binary:[/bold] {result.get('new_binary', 'N/A')}\n"
        f"[bold]Vulnerabilities:[/bold] {len(result.get('vulnerabilities', []))}",
        title="Analysis Summary",
        border_style="cyan"
    ))
    
    print_vulnerabilities(result.get("vulnerabilities", []))
    
    if verbose:
        import json
        console.print("\n[bold]Full Analysis Data:[/bold]")
        rprint(result)


@app.command()
def list(
    limit: int = typer.Option(10, "--limit", "-n", help="Maximum number of analyses to show"),
):
    """List all available analyses."""
    settings = get_settings(_config_path)
    analyses = list_analyses(settings.analysis_storage_path)
    
    if not analyses:
        console.print("[yellow]No analyses found.[/yellow]")
        return
    
    table = Table(title="Available Analyses", show_header=True, header_style="bold magenta")
    table.add_column("Analysis ID", style="cyan")
    table.add_column("Timestamp", style="green")
    table.add_column("Vulnerabilities", justify="right", style="yellow")
    
    for analysis in analyses[:limit]:
        table.add_row(
            analysis.get("analysis_id", "N/A"),
            analysis.get("timestamp", "N/A"),
            str(analysis.get("vulnerabilities_count", 0)),
        )
    
    console.print(table)
    
    if len(analyses) > limit:
        console.print(f"\n[dim]Showing {limit} of {len(analyses)} analyses. Use --limit to show more.[/dim]")


@app.command()
def version():
    """Show version information."""
    console.print("[bold]PatchPOC[/bold] - Binary Patch Analysis")
    console.print("Version: [cyan]0.1.0[/cyan]")


def main():
    """Entry point for the CLI application."""
    app()


if __name__ == "__main__":
    main()
