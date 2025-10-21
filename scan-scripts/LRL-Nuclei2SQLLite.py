import json
import os
import sqlite3
import sys
import time

# Create database
def create_database(db_name):
	conn = sqlite3.connect(db_name)
	c = conn.cursor()
	c.execute('''CREATE TABLE IF NOT EXISTS findings
		(id INTEGER PRIMARY KEY AUTOINCREMENT,
		protocol TEXT,
		ip TEXT,
		host TEXT,
		port TEXT,
		cve_id TEXT,
		cpe_id TEXT,
		cwe_id TEXT,
		cvss_metrics TEXT,
		cvss_score TEXT,
		affected_resource TEXT,
		severity TEXT,
		cve_references TEXT,
		remediation TEXT,
		name TEXT,
		tool_name TEXT)''')
	conn.commit()
	return conn

def insert_data(conn, findings):
	c = conn.cursor()
	for finding in findings:
		c.execute("""
			INSERT INTO findings (
				protocol, ip, host, port, cve_id, cpe_id, 
				cwe_id, cvss_metrics, cvss_score, affected_resource, 
				severity, cve_references, 
				remediation, name, tool_name
			) VALUES (
				?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
			)
			""", 
			(
				finding['protocol'], finding['ip'], finding['host'], finding['port'],
				finding['cve_id'], finding['cpe_id'], finding['cwe_id'], finding['cvss_metrics'],
				finding['cvss_score'], finding['affected_resource'], finding['severity'],
				finding['cve_references'], finding['remediation'], finding['name'], finding['tool_name']
			)
		)
	conn.commit()

def parse_results(data):
	# Iterate through findings
	def join_if_list(data, seperator=';'):
		return seperator.join(data) if isinstance(data, list) else data
	findings = []
	for result in data:
		finding = {}
		info = result.get('info', '')
		severity = info.get('severity', '')
		if severity in ['low', 'medium', 'high', 'critical']:
			finding['severity'] = severity
			finding['ip'] = result.get('ip', '')
			finding['host'] = result.get('host', '')
			finding['port'] = result.get('port', '')
			classification = info.get('classification', {})
			finding['cve_id'] = join_if_list(classification.get('cve-id', ''))
			finding['cpe_id'] = join_if_list(classification.get('cpe', ''))
			finding['cwe_id'] = join_if_list(classification.get('cwe-id', ''))
			finding['cvss_metrics'] = join_if_list(classification.get('cvss-metrics', ''))
			finding['cvss_score'] = join_if_list(classification.get('cvss-score', ''))
			finding['affected_resource'] = join_if_list(result.get('matched-at', ''))
			finding['cve_references'] = join_if_list(info.get('reference', ''))
			finding['remediation'] = join_if_list(info.get('remediation', ''))
			finding['name'] = join_if_list(info.get('name', ''))
			finding['tool_name'] = "Nuclei"
			if 'udp' in info.get('tags', ''):
				finding['protocol'] = 'udp' # Can be within request also
			else:
				finding['protocol'] = 'tcp'
		if len(finding) > 0:
			findings.append(finding)
	return findings

# Run Nuclei
command = f"nuclei -l {sys.argv[1]}/scan-targets.txt -rl 100 -je {sys.argv[1]}/ALL-RESULTS/nuclei.json >> {sys.argv[1]}/ALL-RESULTS/nuclei.txt"
os.system(command)

json_file = f"{sys.argv[1]}/ALL-RESULTS/nuclei.json"
with open(json_file, 'r') as f:
	data = json.load(f)

conn = create_database(f"{sys.argv[1]}/nmap-did-what/data/nmap_results.db")
findings = parse_results(data)
insert_data(conn, findings)