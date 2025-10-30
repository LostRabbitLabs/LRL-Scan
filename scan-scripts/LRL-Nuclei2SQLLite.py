import json
import os
import sqlite3
import sys
import time

# Parse Nuclei JSON Results
def parse_results(data):
	# Iterate through findings
	def join_if_list(data, seperator=';'):
		return seperator.join(data) if isinstance(data, list) else data
	findings = []
	for result in data:
		finding = {}
		info = result.get('info', '')
		severity = info.get('severity', '')
		if severity in ['info', 'low', 'medium', 'high', 'critical']:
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

def insert_data(conn, findings, host_ids, scan_id):
	c = conn.cursor()
	for host_id in host_ids:
		for finding in findings:
			c.execute("""
				INSERT INTO findings (
					host_id, scan_id, protocol, ip, host,
					port, cve_id, cpe_id, cwe_id, cvss_metrics,
            		cvss_score, affected_resource, severity, cve_references,
            		remediation, name, tool_name
				) VALUES (
					?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
				)
				""",
				(
					host_id, scan_id, finding['protocol'], finding['ip'], finding['host'], finding['port'],
					finding['cve_id'], finding['cpe_id'], finding['cwe_id'], finding['cvss_metrics'],
					finding['cvss_score'], finding['affected_resource'], finding['severity'],
					finding['cve_references'], finding['remediation'], finding['name'], finding['tool_name']
				)
			)
		conn.commit()

conn = sqlite3.connect(f"{sys.argv[1]}/nmap-did-what/data/nmap_results.db")
c = conn.cursor()

scan_id = ""
try: # Get the latest scan_id
	c.execute('''
		SELECT id FROM scans ORDER BY id DESC LIMIT 1
	''')
	sid = c.fetchone()
	if sid:
		scan_id = sid[0]
except:
	pass

hostname_dict = {}
try: # Try to gather hostnames, host_ids
	c.execute('''
		SELECT hostname, GROUP_CONCAT(id) AS host_ids
		FROM hosts
		WHERE scan_id = ? AND hostname != ''
		GROUP BY hostname
	''', (int(scan_id),))
	results = c.fetchall()
	hostname_dict = {
		hostname: [int(id) for id in host_ids.split(',')]
		for hostname, host_ids in results
	}
except:
	pass

ips_dict = {}
try: # Try to gather ips, host_ids
	c.execute('''
		SELECT ip, GROUP_CONCAT(id) AS host_ids
		FROM hosts
		WHERE scan_id = ? GROUP BY ip
	''', (int(scan_id),))
	results = c.fetchall()
	ips_dict = {
		ip: [int(id) for id in host_ids.split(',')]
		for ip, host_ids in results
	}
except:
	pass

# Run Nuclei for each ip address
for hostname, host_ids in hostname_dict.items():
	command = f"nuclei -u {hostname} -rl 30 -c 5 -je {sys.argv[1]}/ALL-RESULTS/nuclei-{hostname}.json >> {sys.argv[1]}/ALL-RESULTS/nuclei-{hostname}.txt"
	os.system(command)
	json_file = f"{sys.argv[1]}/ALL-RESULTS/nuclei-{hostname}.json"
	try:
		with open(json_file, 'r') as f:
			data = json.load(f)
		findings = parse_results(data)
		insert_data(conn, findings, host_ids, scan_id)
	except:
		pass
	
# Run Nuclei for each hostname
for ip, host_ids in ips_dict.items():
	command = f"nuclei -u {ip} -rl 30 -c 5 -je {sys.argv[1]}/ALL-RESULTS/nuclei-{ip}.json >> {sys.argv[1]}/ALL-RESULTS/nuclei-{ip}.txt"
	os.system(command)
	json_file = f"{sys.argv[1]}/ALL-RESULTS/nuclei-{ip}.json"
	try:
		with open(json_file, 'r') as f:
			data = json.load(f)
		findings = parse_results(data)
		insert_data(conn, findings, host_ids, scan_id)
	except:
		pass