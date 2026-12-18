import pytest
from src.core import Analyzer

def test_entropy_calculation():
    cfg = {'thresholds': {'entropy_limit': 3.0, 'suspicious_record_types': []}, 'whitelist': []}
    analyzer = Analyzer(cfg)
    # Low entropy
    assert analyzer.calculate_entropy("google.com") < 3.5
    # High entropy (random-looking string)
    assert analyzer.calculate_entropy("a1b2c3d4e5f6g7h8i9j0.xyz") > 3.5

def test_whitelist_logic():
    cfg = {
        'thresholds': {'entropy_limit': 4.0, 'suspicious_record_types': []}, 
        'whitelist': ['example.com']
    }
    analyzer = Analyzer(cfg)
    assert analyzer.is_whitelisted("sub.example.com") == True
    assert analyzer.is_whitelisted("malicious.net") == False

def test_batch_processing():
    cfg = {
        'thresholds': {'entropy_limit': 3.0, 'suspicious_record_types': ['TXT']},
        'whitelist': []
    }
    analyzer = Analyzer(cfg)
    logs = [
        {"client_ip": "10.0.0.1", "query": "normal.com", "qtype": "A"},
        {"client_ip": "10.0.0.2", "query": "verylongrandomstringthathashighentropy.com", "qtype": "A"},
        {"client_ip": "10.0.0.3", "query": "tunnel.com", "qtype": "TXT"}
    ]
    results = analyzer.process_batch(logs)
    assert len(results) == 2
    types = [r['type'] for r in results]
    assert "HIGH_ENTROPY" in types
    assert "SUSPICIOUS_RECORD" in types