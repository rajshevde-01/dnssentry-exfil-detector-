# DnsSentry

## Overview
DNS remains one of the most common vectors for stealthy data exfiltration and Command & Control (C2) because it is rarely blocked. **DnsSentry** provides SOC analysts with a specialized tool to identify these patterns within DNS logs (CoreDNS, Bind, or Cloud-native logs).

## Key Features
- **Entropy Analysis**: Detects high-entropy subdomains (e.g., `a1b2c3d4e5f6.malicious.com`) indicative of encoded data.
- **DGA Detection**: Uses statistical models to identify Domain Generation Algorithms.
- **Record Triage**: Flags unusual usage of TXT, NULL, and AAAA records for non-standard communication.
- **Volume Baselines**: Detects spikes in query frequency per source IP.
- **Whitelisting**: Easy-to-manage YAML configuration for known-good CDN and infrastructure domains.

## Setup
1. `pip install -r requirements.txt`
2. Copy `config.example.yaml` to `config.yaml` and tune your thresholds.
3. Run: `python src/cli.py analyze --file examples/dns_logs.json`

## Docker Usage
```bash
docker build -t dnssentry .
docker run -v $(pwd)/logs:/logs dnssentry analyze --file /logs/query.log
```