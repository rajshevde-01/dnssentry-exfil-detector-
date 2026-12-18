import math
from collections import Counter
import tldextract

class Analyzer:
    def __init__(self, config):
        self.cfg = config
        self.threshold = config['thresholds']['entropy_limit']
        self.whitelist = set(config['whitelist'])

    def calculate_entropy(self, text):
        if not text:
            return 0
        probs = [n/len(text) for n in Counter(text).values()]
        return -sum(p * math.log2(p) for p in probs)

    def is_whitelisted(self, domain):
        ext = tldextract.extract(domain)
        registered_domain = f"{ext.domain}.{ext.suffix}"
        return registered_domain in self.whitelist

    def process_batch(self, logs):
        findings = []
        for entry in logs:
            # Expected log format: {"timestamp": ..., "client_ip": ..., "query": "...", "qtype": "..."}
            query = entry.get('query', '')
            qtype = entry.get('qtype', 'A')
            
            if self.is_whitelisted(query):
                continue

            entropy = self.calculate_entropy(query)
            if entropy > self.threshold:
                findings.append({
                    "type": "HIGH_ENTROPY",
                    "query": query,
                    "entropy": round(entropy, 2),
                    "client": entry.get('client_ip'),
                    "qtype": qtype
                })
            
            if qtype in self.cfg['thresholds']['suspicious_record_types']:
                findings.append({
                    "type": "SUSPICIOUS_RECORD",
                    "query": query,
                    "qtype": qtype,
                    "client": entry.get('client_ip')
                })
        return findings