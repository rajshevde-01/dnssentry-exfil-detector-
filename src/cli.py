import click
import json
import yaml
from src.core import Analyzer
from src.reporter import Reporter

@click.group()
def main():
    """DnsSentry: DNS Anomaly & Exfiltration Detection CLI."""
    pass

@main.command()
@click.option('--file', required=True, help='Path to DNS log file (JSON format)')
@click.option('--config', default='config.example.yaml', help='Path to config file')
def analyze(file, config):
    """Analyze DNS logs for suspicious activity."""
    with open(config, 'r') as f:
        cfg = yaml.safe_load(f)
    
    click.echo(f"[*] Loading logs from {file}...")
    analyzer = Analyzer(cfg)
    
    with open(file, 'r') as f:
        logs = [json.loads(line) for line in f]
    
    alerts = analyzer.process_batch(logs)
    
    reporter = Reporter(cfg)
    reporter.generate_summary(alerts)

if __name__ == "__main__":
    main()