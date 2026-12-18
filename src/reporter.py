import click

class Reporter:
    def __init__(self, config):
        self.config = config

    def generate_summary(self, alerts):
        if not alerts:
            click.secho("[+] No anomalies detected.", fg='green')
            return

        click.secho(f"[!] Detected {len(alerts)} suspicious DNS events!", fg='red', bold=True)
        
        # Grouping by type for clarity
        for alert in alerts:
            if alert['type'] == "HIGH_ENTROPY":
                click.echo(f"  - [EXFIL] {alert['client']} -> {alert['query']} (Entropy: {alert['entropy']})")
            else:
                click.echo(f"  - [TUNNEL] {alert['client']} -> {alert['query']} (Type: {alert['qtype']})")

        if self.config['alerting']['slack_webhook_url']:
            click.echo("[*] Forwarding alerts to Slack...")