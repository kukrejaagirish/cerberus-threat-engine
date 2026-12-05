import argparse
import sys
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from cerberus.banner import display_banner
from cerberus.dns_scanner import DomainSecurityScanner
from cerberus.typosquat import BrandTyposquatScanner
from cerberus.scorer import ThreatScoringEngine
from cerberus.reporter import ReportGenerator

def main():
    console = Console()
    display_banner(console)

    parser = argparse.ArgumentParser(description="CERBERUS: BFSI Brand Defense & Domain Spoofing Threat Engine")
    parser.add_argument("-d", "--domain", help="Target domain to scan (e.g., fatakpay.com, cred.club)")
    parser.add_argument("--json", help="Path to export JSON results")
    parser.add_argument("--md", help="Path to export Markdown executive advisory")
    parser.add_argument("--skip-typosquat", action="store_true", help="Skip typosquatting domain probe")
    args = parser.parse_args()

    target_domain = args.domain
    if not target_domain:
        try:
            target_domain = console.input("[bold yellow]Enter target domain to assess (e.g. fatakpay.com): [/bold yellow]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[red]Exiting...[/red]")
            sys.exit(0)

    if not target_domain:
        console.print("[red]Error: Target domain cannot be empty.[/red]")
        sys.exit(1)

    # Clean domain
    target_domain = target_domain.replace("https://", "").replace("http://", "").split("/")[0].strip().lower()

    scanner = DomainSecurityScanner()
    typosquat_scanner = BrandTyposquatScanner()
    scorer = ThreatScoringEngine()
    reporter = ReportGenerator(console)

    dns_results = {}
    active_threats = []

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[bold cyan]{task.description}"),
        console=console
    ) as progress:
        task1 = progress.add_task(f"Auditing DNS authentication records for {target_domain}...", total=None)
        dns_results = scanner.scan(target_domain)
        progress.update(task1, completed=True)

        if not args.skip_typosquat:
            task2 = progress.add_task(f"Probing weaponized lookalikes and phishing infrastructure...", total=None)
            active_threats = typosquat_scanner.check_active_threats(target_domain)
            progress.update(task2, completed=True)

    risk_data = scorer.calculate_risk(dns_results, active_threats)

    reporter.display_results(dns_results, risk_data, active_threats)

    # Export outputs
    json_path = args.json or f"cerberus_report_{target_domain.replace('.', '_')}.json"
    md_path = args.md or f"cerberus_advisory_{target_domain.replace('.', '_')}.md"

    reporter.export_json(target_domain, dns_results, risk_data, active_threats, json_path)
    reporter.export_markdown(target_domain, dns_results, risk_data, active_threats, md_path)

    console.print("\n[bold green][✓] Threat assessment successfully finalized.[/bold green]\n")

if __name__ == "__main__":
    main()
