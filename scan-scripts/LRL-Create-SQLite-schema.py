import sqlite3
import sys

def create_database(db_name):
    conn = sqlite3.connect(db_name)
    c = conn.cursor()

    # Create the scans table
    c.execute('''
        CREATE TABLE IF NOT EXISTS scans
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nmap_version TEXT,
            command_line TEXT,
            start_time INTEGER,
            elapsed_time TEXT,
            total_hosts INTEGER,
            total_open_ports INTEGER
        )
    ''')

    # Create the hosts table
    c.execute('''
        CREATE TABLE IF NOT EXISTS hosts
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            ip TEXT,
            domain_asnid TEXT,
            asn_country TEXT,
            asn_org TEXT,
            asn_region TEXT,
            asn_city TEXT,
            asn_lat TEXT,
            asn_long TEXT,
            hostname TEXT,
            mdns_hostname TEXT,
            macaddr TEXT,
            vendor TEXT,
            os TEXT,
            cpe TEXT,
            cveid_host TEXT,
            protocol TEXT,
            ports_tested INTEGER,
            ports_open INTEGER,
            ports_closed INTEGER,
            ports_filtered INTEGER,
            start_time INTEGER,
            end_time INTEGER,
            FOREIGN KEY (scan_id) REFERENCES scans (id)
        )
    ''')

    # Create the ports table
    c.execute('''
        CREATE TABLE IF NOT EXISTS ports
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            host_id INTEGER,
            port TEXT,
            protocol TEXT,
            state TEXT,
            service_name TEXT,
            service_info TEXT,
            cpe_port TEXT,
            cveid_port TEXT,
            cveid_highestseverity TEXT,
            cveid_references TEXT,
            http_title TEXT,
            ssl_common_name TEXT,
            ssl_issuer TEXT,
            ssl_versions TEXT,
            is_http BOOLEAN,
            FOREIGN KEY (scan_id) REFERENCES scans (id),
            FOREIGN KEY (host_id) REFERENCES hosts (id)
        )
    ''')

    # Create the findings table
    c.execute('''
        CREATE TABLE IF NOT EXISTS findings
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER,
            scan_id INTEGER,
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
            tool_name TEXT
        )
    ''')

def main():
    db_name = sys.argv[1]
    create_database(db_name)

main()
