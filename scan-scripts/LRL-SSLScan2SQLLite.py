import os
import sqlite3
import sys

import xml.etree.ElementTree as ET

# Main Logic
conn = sqlite3.connect(sys.argv[1])
cursor = conn.cursor()

# Create a finding in the findings table
def insert_finding(conn, finding):
	c = conn.cursor()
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
				finding['host_id'], finding['scan_id'], finding['protocol'], finding['ip'],
				finding['host'], finding['port'], finding['cve_id'], finding['cpe_id'],
				finding['cwe_id'], finding['cvss_metrics'], finding['cvss_score'], finding['affected_resource'],
				finding['severity'], finding['cve_references'], finding['remediation'], finding['name'],
				finding['tool_name']
			)
		)
	conn.commit()

# Run SQL Query
cursor.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1") # Get latest scan_id
latest_scan_id = cursor.fetchone()[0]

cursor.execute("""
SELECT
	CASE
		WHEN h.hostname IS NOT NULL AND h.hostname != ''
		THEN h.hostname
		ELSE h.ip
	END AS hostname,
	CASE
		WHEN p.protocol = 'tcp'
		THEN p.port
		ELSE NULL
	END AS port,
	CASE
		WHEN p.protocol = 'tcp'
		THEN p.protocol
		ELSE NULL
	END AS protocol,
	CASE
		WHEN p.state = 'open'
		THEN p.state
		ELSE NULL
	END AS state,
	p.is_http,
	h.id as id,
	h.ip
FROM hosts h
JOIN ports p ON h.id = p.host_id
WHERE p.protocol = 'tcp' AND p.state = 'open' AND h.scan_id = ?;
""", (latest_scan_id,))
hosts = cursor.fetchall()
host_protos = {}
for host in hosts:
	if not host[4]:
		continue
	os.system(f"sslscan --xml={sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.xml {host[0]}:{host[1]} > {sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.txt; cat {sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.txt")
	tree = ET.parse(f"{sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.xml")
	root = tree.getroot()
	enabled_protos = []
	for proto in root.findall('.//protocol'):
		if proto.get('enabled') == '1':
			proto_type = proto.get('type')
			proto_version = proto.get('version')
			enabled_protos.append(f"{proto_type.upper()}v{proto_version}")
			if proto_type == "ssl" and proto_version == "2": # SSL 2 enabled (MEDIUM: 5.8)
				try:
					finding = {
						'host_id': host[5], 'scan_id': latest_scan_id, 'protocol': 'tcp', 'ip': host[6],
						'host': host[0], 'port': host[1], 'cve_id': '', 'cpe_id': '', 'cwe_id': 'cwe-327',
						'cvss_metrics': '', 'cvss_score': '5.8', 'affected_resource': f'{host[0]}:{host[1]}',
						'severity': 'medium', 'cve_references': '', 'remediation': 'Disable SSLv2', 'name': 'SSLv2 Enabled',
						'tool_name': 'SSLScan'
					}
					insert_finding(conn, finding)
				except:
					pass # latest_scan_id
			if proto_type == "ssl" and proto_version == "3": # SSL 3 enabled (MEDIUM: 5.8)
				try:
					finding = {
						'host_id': host[5], 'scan_id': latest_scan_id, 'protocol': 'tcp', 'ip': host[6],
						'host': host[0], 'port': host[1], 'cve_id': '', 'cpe_id': '', 'cwe_id': 'cwe-327',
						'cvss_metrics': '', 'cvss_score': '5.8', 'affected_resource': f'{host[0]}:{host[1]}',
						'severity': 'medium', 'cve_references': '', 'remediation': 'Disable SSLv3', 'name': 'SSLv3 Enabled',
						'tool_name': 'SSLScan'
					}
					insert_finding(conn, finding)
				except:
					pass
			if proto_type == "tls" and proto_version == "1.0": # TLS 1.0 enabled (MEDIUM: 4.8)
				try:
					finding = {
						'host_id': host[5], 'scan_id': latest_scan_id, 'protocol': 'tcp', 'ip': host[6],
						'host': host[0], 'port': host[1], 'cve_id': '', 'cpe_id': '', 'cwe_id': 'cwe-327',
						'cvss_metrics': '', 'cvss_score': '4.8', 'affected_resource': f'{host[0]}:{host[1]}',
						'severity': 'medium', 'cve_references': '', 'remediation': 'Disable TLSv1.0', 'name': 'TLSv1.0 Enabled',
						'tool_name': 'SSLScan'
					}
					insert_finding(conn, finding)
				except:
					pass
			if proto_type == "tls" and proto_version == "1.1": # TLS 1.1 enabled (MEDIUM: 4.6)
				try:
					finding = {
						'host_id': host[5], 'scan_id': latest_scan_id, 'protocol': 'tcp', 'ip': host[6],
						'host': host[0], 'port': host[1], 'cve_id': '', 'cpe_id': '', 'cwe_id': 'cwe-327',
						'cvss_metrics': '', 'cvss_score': '4.6', 'affected_resource': f'{host[0]}:{host[1]}',
						'severity': 'medium', 'cve_references': '', 'remediation': 'Disable TLSv1.1', 'name': 'TLSv1.1 Enabled',
						'tool_name': 'SSLScan'
					}
					insert_finding(conn, finding)
				except:
					pass
			if proto_type == "tls" and proto_version == "1.2": # TLS 1.2 enabled (LOW: 3.2)
				try:
					finding = {
						'host_id': host[5], 'scan_id': latest_scan_id, 'protocol': 'tcp', 'ip': host[6],
						'host': host[0], 'port': host[1], 'cve_id': '', 'cpe_id': '', 'cwe_id': 'cwe-327',
						'cvss_metrics': '', 'cvss_score': '3.2', 'affected_resource': f'{host[0]}:{host[1]}',
						'severity': 'low', 'cve_references': '', 'remediation': '', 'name': 'TLSv1.2 Enabled',
						'tool_name': 'SSLScan'
					}
					insert_finding(conn, finding)
				except:
					pass
	# Enabled protos for services
	cursor.execute("""
		UPDATE ports
		SET ssl_versions = ?
		WHERE host_id = ? AND port = ?
	""", (';'.join(enabled_protos), host[5], host[1]))

# Commit the changes to the table
conn.commit()
conn.close()