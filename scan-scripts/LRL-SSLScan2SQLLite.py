import os
import sqlite3
import sys

import xml.etree.ElementTree as ET

# Main Logic
conn = sqlite3.connect(sys.argv[1])
cursor = conn.cursor()

# Run SQL Query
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
	h.id as id
FROM hosts h
JOIN ports p ON h.id = p.host_id
WHERE p.protocol = 'tcp' AND p.state = 'open';
""")
hosts = cursor.fetchall()
host_protos = {}
for host in hosts:
    os.system(f"sslscan --xml={sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.xml {host[0]}:{host[1]} > {sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.txt; cat {sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.txt")
    tree = ET.parse(f"{sys.argv[2]}/ALL-RESULTS/{host[0]}-{host[1]}-sslscan.xml")
    root = tree.getroot()
    enabled_protos = []
    for proto in root.findall('.//protocol'):
        if proto.get('enabled') == '1':
            proto_type = proto.get('type')
            proto_version = proto.get('version')
            enabled_protos.append(f"{proto_type.upper()}v{proto_version}")
    cursor.execute("""
        UPDATE ports
        SET ssl_versions = ?
        WHERE host_id = ? AND port = ?
    """, (';'.join(enabled_protos), host[4], host[1]))

# Commit the changes to the table
conn.commit()
conn.close()