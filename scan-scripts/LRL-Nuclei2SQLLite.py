import json
import os
import sqlite3
import sys
import time

#
#### Parse findings
#
def parse_results(data):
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

def insert_data(conn, findings, scan_id):
    c = conn.cursor()
    for finding in findings:
        try:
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
                    "", scan_id, finding['protocol'], "", "",
                    finding['port'], finding['cve_id'], finding['cpe_id'], finding['cwe_id'],
                    finding['cvss_metrics'], finding['cvss_score'], finding['affected_resource'],
                    finding['severity'], finding['cve_references'], finding['remediation'],
                    finding['name'], "nuclei"
                )
            )
            conn.commit()
        except Exception as e:
            pass

#
#### Main Logic
#
def nuclei_func(db_loc, out_dir):
	conn = sqlite3.connect(db_loc)
	c = conn.cursor()

	scan_id = ""
	try: # Get the latest scan_id
		c.execute('''
			SELECT id FROM scans ORDER BY id DESC LIMIT 1
		''')
		sid = c.fetchone()
		if sid:
			scan_id = sid[0]
	except Exception as e:
		pass
	
	# Run Nuclei on all targets
	with open(f"{out_dir}/allurls.txt", 'r') as f:
		for i, line in enumerate(f):
			url = line.strip()
			json_file = f"{out_dir}/nuclei_{i}.json"
			command = f'nuclei -u {url} -rl 30 -c 5 -te "Client.Timeout exceeded" -te "context deadline exceeded" -te "i/o timeout" -je {json_file} >> {out_dir}/nuclei_{i}.txt'
			os.system(command)
			try:
				with open(json_file, 'r') as jf:
					data = json.load(jf)
					findings = parse_results(data)
					insert_data(conn, findings, scan_id)
			except Exception as e:
				pass
	conn.close()

if __name__ == "__main__":
    nuclei_func(sys.argv[1], sys.argv[2])