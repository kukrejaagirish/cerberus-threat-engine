import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

class ReportGenerator:
    def __init__(self, console: Console):
        self.console = console

    def display_results(self, domain_data: dict, risk_data: dict, typosquats: list):
        self.console.print(f"\n[bold green]Scan Completed for Target Domain:[/bold green] [bold yellow]{domain_data['domain']}[/bold yellow]\n")

        grade_colors = {
            "CRITICAL": "bold red",
            "HIGH": "bold bright_red",
            "MEDIUM": "bold yellow",
            "LOW": "bold green"
        }
        color = grade_colors.get(risk_data["risk_grade"], "white")
        risk_panel = Panel(
            Text(f"RISK SCORE: {risk_data['risk_score']} / 100  |  GRADE: {risk_data['risk_grade']}\n{risk_data['summary']}", justify="center", style=color),
            title="[bold white]Threat Intelligence Assessment[/bold white]",
            border_style=color
        )
        self.console.print(risk_panel)

        auth_table = Table(title="Domain Authentication Status (SPF / DMARC / MX)", show_header=True, header_style="bold magenta")
        auth_table.add_column("Protocol", style="cyan", width=12)
        auth_table.add_column("Status", width=15)
        auth_table.add_column("Key Parameters / Findings", style="white")

        spf = domain_data["spf"]
        spf_status = "[green]Published[/green]" if spf["exists"] else "[red]Missing[/red]"
        spf_details = f"Qualifier: {spf.get('qualifier') or 'N/A'} | Lookups: {spf.get('lookup_count')} | Includes: {len(spf.get('includes', []))}"
        auth_table.add_row("SPF", spf_status, spf_details)

        dmarc = domain_data["dmarc"]
        dmarc_status = "[green]Enforced[/green]" if dmarc["enforced"] else ("[yellow]Monitoring Only[/yellow]" if dmarc["exists"] else "[red]Missing[/red]")
        dmarc_details = f"Policy: p={dmarc.get('policy') or 'none'} | Subdomain: sp={dmarc.get('subdomain_policy') or 'inherit'} | Reporting: {dmarc.get('rua') or 'None'}"
        auth_table.add_row("DMARC", dmarc_status, dmarc_details)

        mx = domain_data["mx"]
        mx_status = f"[green]{len(mx['records'])} Servers[/green]" if mx["exists"] else "[red]None[/red]"
        mx_details = ", ".join([r["exchange"] for r in mx["records"][:3]]) if mx["records"] else "No MX records found"
        auth_table.add_row("MX Relays", mx_status, mx_details)

        self.console.print(auth_table)

        if spf.get("recursive_includes"):
            inc_table = Table(title="SPF Recursive Delegation Chain", show_header=True, header_style="bold blue")
            inc_table.add_column("Depth", width=8, style="cyan")
            inc_table.add_column("Delegated Include Domain", style="yellow")
            inc_table.add_column("Sub-delegations", style="dim")
            for item in spf["recursive_includes"]:
                subs = ", ".join(item.get("sub_includes", [])) or "None (Terminating)"
                inc_table.add_row(str(item.get("depth", 0)), item.get("domain", ""), subs)
            self.console.print(inc_table)

        if typosquats:
            typo_table = Table(title="Weaponized / Active Brand Lookalike Domains", show_header=True, header_style="bold red")
            typo_table.add_column("Lookalike Domain", style="bold red")
            typo_table.add_column("IP Address (A)", style="yellow")
            typo_table.add_column("Mail Server (MX)", style="cyan")
            for t in typosquats:
                typo_table.add_row(t["domain"], t.get("ip") or "None", t.get("mx") or "None")
            self.console.print(typo_table)
        else:
            self.console.print("[dim green][+] No immediately active lookalike phishing infrastructure detected in sample window.[/dim green]")

        if risk_data["factors"]:
            factor_table = Table(title="Identified Vulnerabilities & Threat Factors", show_header=True, header_style="bold bright_red")
            factor_table.add_column("Severity", width=12)
            factor_table.add_column("Vulnerability Description", style="white")
            for f in risk_data["factors"]:
                sev_color = "[red]" if f["severity"] == "CRITICAL" else ("[bright_red]" if f["severity"] == "HIGH" else "[yellow]")
                factor_table.add_row(f"{sev_color}{f['severity']}[/]", f["desc"])
            self.console.print(factor_table)

        rem_panel = Panel(
            "\n".join([f"[bold cyan]{step}[/bold cyan]" for step in risk_data["remediation_steps"]]),
            title="[bold green]Strategic 3-Step Remediation Roadmap[/bold green]",
            border_style="green"
        )
        self.console.print(rem_panel)

    def export_json(self, domain: str, domain_data: dict, risk_data: dict, typosquats: list, filename: str):
        payload = {
            "target_domain": domain,
            "analyst": "Mr. Girish Ramesh Kukreja",
            "title": "Cybersecurity Researcher",
            "risk_assessment": risk_data,
            "dns_telemetry": domain_data,
            "active_lookalike_threats": typosquats
        }
        with open(filename, "w") as f:
            json.dump(payload, f, indent=2)
        self.console.print(f"[bold cyan][✓] Telemetry exported to JSON:[/bold cyan] {filename}")

    def export_markdown(self, domain: str, domain_data: dict, risk_data: dict, typosquats: list, filename: str):
        md = f"""# Executive Threat Advisory: Domain Authentication & Brand Protection
**Target Domain**: `{domain}`  
**Security Lead / Analyst**: Mr. Girish Ramesh Kukreja (Cybersecurity Researcher)  
**Risk Score**: {risk_data['risk_score']}/100 ({risk_data['risk_grade']})  
**Evaluation Standard**: RBI Digital Lending Norms & Google/Yahoo Bulk Sender Requirements  

---

## 1. Executive Summary
{risk_data['summary']}

The domain `{domain}` was evaluated using the **CERBERUS Threat Engine** for email spoofability, recursive SPF delegation vulnerability, DMARC enforcement posture, and brand lookalike impersonation risks.

## 2. Authentication Vulnerability Findings
- **SPF Record**: `{domain_data['spf'].get('record') or 'NOT CONFIGURED'}`
  - Qualifier: `{domain_data['spf'].get('qualifier') or 'N/A'}`
  - Lookup Count: `{domain_data['spf'].get('lookup_count')}` lookups (RFC limit: 10)
- **DMARC Record**: `{domain_data['dmarc'].get('record') or 'NOT CONFIGURED'}`
  - Policy: `{domain_data['dmarc'].get('policy') or 'none'}` (Enforced: {domain_data['dmarc'].get('enforced')})
  - Aggregate Reporting: `{domain_data['dmarc'].get('rua') or 'None'}`

## 3. Compliance & Risk Impact
{chr(10).join(['- ' + c for c in risk_data['compliance_violations']])}

## 4. Threat Factors
{chr(10).join([f"- **[{f['severity']}]** {f['desc']}" for f in risk_data['factors']])}

## 5. Remediation Roadmap
{chr(10).join([f"{i+1}. {step}" for i, step in enumerate(risk_data['remediation_steps'])])}

---
*Generated by CERBERUS Brand Defense Engine | Mr. Girish Ramesh Kukreja*
"""
        with open(filename, "w") as f:
            f.write(md)
        self.console.print(f"[bold cyan][✓] Advisory report exported to Markdown:[/bold cyan] {filename}")
