import os
import requests
import sqlite3
import sys

# Main Logic
conn = sqlite3.connect(sys.argv[1])
cursor = conn.cursor()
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
WHERE p.protocol = 'tcp' AND p.state = 'open' AND h.scan_id = (
    SELECT id FROM scans ORDER BY id DESC LIMIT 1
);
""")
hosts = cursor.fetchall()
for host in hosts:
    if os.system(f"curl -s -k -m 2 https://{host[0]}:{host[1]} -o /dev/null 2>/dev/null") == 0:
        print(f"Potential web service discovered at {host[0]}:{host[1]}")
        cursor.execute("""
            UPDATE ports
            SET is_http = ?
            WHERE host_id = ? AND port = ?
        """, (True, host[4], host[1]))
        os.system(f"echo 'https://{host[0]}:{host[1]}' >> {sys.argv[2]}/allurls.txt")
    else:
        if os.system(f"curl -s -m 2 http://{host[0]}:{host[1]} -o /dev/null 2>/dev/null") == 0:
            print(f"Potential web service discovered at {host[0]}:{host[1]}")
            cursor.execute("""
                UPDATE ports
                SET is_http = ?
                WHERE host_id = ? AND port = ?
            """, (True, host[4], host[1]))
            os.system(f"echo 'http://{host[0]}:{host[1]}' >> {sys.argv[2]}/allurls.txt")

# Commit the changes to the table
conn.commit()
conn.close()