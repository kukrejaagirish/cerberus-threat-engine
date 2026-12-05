from rich.console import Console
from rich.panel import Panel
from rich.text import Text

def display_banner(console: Console):
    banner_text = """
   ______ ______ ____   ____  ______ ____   __  __ _____ 
  / ____// ____// __ \\ / __ )/ ____// __ \\ / / / // ___/ 
 / /    / __/  / /_/ // __  / __/  / /_/ // / / / \\__ \\  
/ /___ / /___ / _, _// /_/ / /___ / _, _// /_/ / ___/ /  
\\____//_____//_/ |_|/_____//_____//_/ |_| \\____/ /____/   
                                                          
   BFSI Brand Defense & Domain Spoofing Threat Engine     
                   Version 1.0.0                          
"""
    panel = Panel(
        Text(banner_text, style="bold cyan", justify="center"),
        subtitle="[bold yellow]Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher[/bold yellow]",
        border_style="bright_blue"
    )
    console.print(panel)
