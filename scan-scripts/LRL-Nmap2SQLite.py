import argparse
import json
import re
import requests
import sqlite3
import subprocess
import sys
import time
import warnings

import xml.etree.ElementTree as ET

from datetime import datetime
from ipwhois import IPWhois
from packaging import version
from urllib.parse import quote_plus

# Organize these MDNS imports
from scapy.all import *
from ipaddress import ip_address

# PLEASE CHANGE THESE API KEYS TO YOUR OWN
NIST_NVD_KEY = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
IPINFO_TOKEN = "xxxxxxxxxxxxxx"

# Based from: https://hackertarget.com/nmap-dashboard-with-grafana/
# Modifications made by Lost Rabbit Labs, Inc.

warnings.filterwarnings("ignore", category=DeprecationWarning)

# NIST NVD API Logic
cpeResults = {}
def parseCves(cve_data, cpe):
    def parseCPE(cpe_string):
        portions = cpe_string.split(':')
        return ':'.join(portions[:5])

    def parseVersioning(cpe_string):
        portions = cpe_string.split(':')
        if len(portions) > 5:
            return portions[5]
        return ""
        
    def version_compare(version1, version2): # This is an edge case for versions with contain p1
        def parse_version(version):
            components = re.findall(r'(\d+|\D+)', version)
            result = []
            for component in components:
                if component.isdigit():
                    result.append(int(component))
                else:
                    result.append(component)
            return result
        v1_components = parse_version(version1)
        v2_components = parse_version(version2)
        for c1, c2 in zip(v1_components, v2_components):
            if type(c1) != type(c2):
                return -1 if isinstance(c1, int) else 1
            if c1 != c2:
                return -1 if c1 < c2 else 1
        return len(v1_components) - len(v2_components)
    
    if not cve_data or 'vulnerabilities' not in cve_data:
        return None
    output = {}
    for item in cve_data['vulnerabilities']:
        cve = item['cve']
        for element in cve['configurations']:
            for matcher in element['nodes']:
                for versioning in matcher['cpeMatch']:
                    if versioning['vulnerable'] == True:
                        if parseCPE(cpe) in versioning['criteria']:
                            try:
                                startV = ''
                                endV = ''
                                cpeV = parseVersioning(cpe)
                                if 'versionStartIncluding' in versioning and 'versionEndExcluding' in versioning:
                                    startV = versioning['versionStartIncluding']
                                    endV = versioning['versionEndExcluding']
                                elif 'versionStartIncluding' in versioning:
                                    startV = versioning['versionStartIncluding']
                                    endV = '99999999'
                                elif 'versionEndExcluding' in versioning:
                                    startV = '0'
                                    endV = versioning['versionEndExcluding']

                                def is_version_in_range(version, start_version, end_version):
                                    return (version_compare(version, start_version) >= 0 and 
                                        version_compare(version, end_version) < 0)
                                
                                try:
                                    if is_version_in_range(cpeV, startV, endV):
                                        try:
                                            cvss = cve['metrics']['cvssMetricV31'][0]['cvssData']['baseScore']
                                            output[cve['id']] = {
                                                "baseScore": cvss,
                                                "reference": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"
                                            }
                                        except Exception as e:
                                            output[cve['id']] = {
                                                "baseScore": 0,
                                                "reference": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"
                                            }
                                except Exception as e:
                                    try:
                                        max_len = 0
                                        try:
                                            if len(startV.split('.')) > max_len:
                                                max_len = len(startV.split('.'))
                                        except Exception as e:
                                            pass
                                        try:
                                            if len(endV.split('.')) > max_len:
                                                max_len = len(endV.split('.'))
                                        except Exception as e:
                                            pass
                                        try:
                                            if len(cpeV.split('.')) > max_len:
                                                max_len = len(cpeV.split('.'))
                                        except Exception as e:
                                            pass
                                        
                                        if len(startV.split('.')) < max_len:
                                            c = len(startV.split('.'))
                                            d = max_len - c
                                            startV += '.0' * d
                                        if len(endV.split('.')) < max_len:
                                            c = len(endV.split('.'))
                                            d = max_len - c
                                            endV += '.0' * d
                                        if len(cpeV.split('.')) < max_len:
                                            c = len(cpeV.split('.'))
                                            d = max_len - c
                                            cpeV += '.0' * d
                                        
                                        import packaging.version as version
                                        if version.parse(startV) <= version.parse(cpeV) < version.parse(endV):
                                            try:
                                                cvss = cve['metrics']['cvssMetricV31'][0]['cvssData']['baseScore']
                                                output[cve['id']] = {
                                                    "baseScore": cvss,
                                                    "reference": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"
                                                }
                                            except Exception as e:
                                                output[cve['id']] = {
                                                    "baseScore": 0,
                                                    "reference": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"
                                                }
                                    except Exception as e:
                                        pass
                            except Exception as e:
                                pass
    return output

def parseCpes(cpestr):
    if cpestr not in cpeResults:
        # Convert this bad boy from cpe URI to cpe2.3
        try:
            cpe23 = 'cpe:2.3:' + cpestr[5:]
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={quote_plus(cpe23)}"
            headers = {
                'User-Agent': 'Mozilla/5.0 (Android 4.4; Mobile; rv:41.0) Gecko/41.0 Firefox/41.0',
                'apiKey': NIST_NVD_KEY
            }
            try:
                response = requests.get(url, headers=headers)
                if response.status_code == 403:
                    print("There might be some rate limiting happening, please use an API key, or wait a little bit.")
                    time.sleep(30)
                    return parseCpes(cpestr)
                if response.status_code == 404:
                    cpeResults[cpestr] = {}
                    return None
                data = response.json()
                output = parseCves(data, cpe23)
                if len(output.items()) > 0:
                    cpeResults[cpestr] = output
                return output
            except Exception as e:
                print(f"Error getting CVEs: {e}")
                return None
        except:
            pass
            print('cpe error')
    else:
        return cpeResults[cpestr]

# MDNS Lookup function
def mdns_hostname_lookup(ipaddr): # Returns string
    ip = ip_address(ipaddr).reverse_pointer

    # Start AsyncSniffer
    newfilter = "port 53 or port 5353 and src host " + ipaddr
    a = AsyncSniffer(filter=newfilter)
    a.start()

    # Send reverse DNS query via multicast DNS (mDNS)
    send(IP()/UDP(dport=5353)/DNS(rd=1,qd=DNSQR(qname=ip, qtype='PTR')),verbose=False)
    time.sleep(.6)
    results = a.stop()
    try:
        if results[0].haslayer(DNS) and results[0][DNS].ancount:
            return str(results[0][DNS].an.rdata.decode().rstrip('.'))
        else:
            return ""
    except:
        return ""

# RFC1918 address check function (Returns Boolean)
def is_rfc1918(ip):
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        octets = [int(part) for part in parts]
    except ValueError:
        return False
    if any(octet < 0 or octet > 255 for octet in octets):
        return False
    if octets[0] == 10: # 10.0.0.0-10.255.255.255
        return True
    if octets[0] == 192 and octets[1] == 168: # 192.168.0.0-192.168.255.255
        return True
    if octets[0] == 172 and 16 <= octets[1] <= 31: # 172.16.0.0-172.31.255.255
        return True
    return False # Catch all case

def parse_nmap_xml(xml_file, lookup_file, scan_protocol):
    tree = ET.parse(xml_file)
    root = tree.getroot()
    nmap_version = root.get('version', '')
    command_line = root.get('args', '')
    scan_start_time = root.get('start')

    if scan_start_time is not None:
        scan_start_timestamp = int(scan_start_time) * 1000
    elapsed_time = ''
    elapsed_time_elem = root.find('runstats/finished')
    if elapsed_time_elem is not None:
        elapsed_time = elapsed_time_elem.get('elapsed')

    total_hosts = 0
    total_open_ports = 0
    
    # Parse hosts and ports
    hosts = []
    for host in root.findall('host'):
        macaddr = ""
        vendor = ""
        cveid_host = ""
        macaddr_elem = "" # Fix incorrect vendor assignment for IPs with no MAC element
        all_cves_host = []
        total_hosts += 1
        ip = host.find('address').get('addr', '')

        # If host is RFC1918, then get its MDNS hostname
        mdns_hostname = ""
        if is_rfc1918(ip) and scan_protocol.lower() == "tcp":
            print(f"Performing MDNS Lookup for {ip}")
            subprocess.run(['nmap', '-sn', ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            mdns_hostname = mdns_hostname_lookup(ip)

        # Get Host ASN Infos (CHANGE TO NON-RFC 1918 addresses only to save API keys)
        base_url = f'https://ipinfo.io/{ip}/json'
        tokens = [None, IPINFO_TOKEN]
        asn_data = {}
        if not is_rfc1918(ip): # Don't waste API calls for RFC1918 addresses
            for token in tokens:
                try:
                    murl = base_url if token is None else f'{base_url}?token={token}'
                    response = requests.get(murl)
                    if response.status_code == 200:
                        asn_data = response.json()
                        break # This means the token worked, so no need to try the next
                    elif response.status_code != 429:
                        break # Non-rate limiting error, so break out
                except:
                    continue

        # Extract our values
        asn_country = asn_data.get("country", "")
        asn_region = asn_data.get("region", "")
        asn_city = asn_data.get("city", "")
        domain_asnorg_info = asn_data.get("org", "")
        domain_asnid = ""
        asn_org = ""
        if domain_asnorg_info:
            parts = domain_asnorg_info.split()
            if parts and parts[0].startswith("AS"):
                domain_asnid = parts[0] # ASXXXX
                asn_org = parts[1] # ASN Org
        asn_lat = ""
        asn_long = ""
        loc = asn_data.get("loc", "")
        if loc and "," in loc:
            try:
                lat_str, long_str = loc.split(",", 1)
                asn_lat = lat_str.strip()
                asn_long = long_str.strip()
            except ValueError:
                pass

        # Failover for empty values to IPWhoIs (Does not cover lat/long)
        asn_variables = [asn_country, domain_asnid, asn_org]
        if any(not var for var in asn_variables):
            try:
                obj = IPWhois(ip)
                results = obj.lookup_whois()
                if domain_asnid == "":
                    domain_asnid = "AS" + results['asn']
                if asn_country == "":
                    asn_country = results['asn_country_code']
                if asn_org == "":
                    asn_org = results['nets'][0]['description']
            except:
                pass

        # Try to get macaddr_elem, and if it does not return or is empty on MAC, do our check on hop
        try:
            macaddr_elem = host.findall('address')[1]
        except:
            macaddr_elem = ""
            pass
        
        try:
            macaddr = macaddr_elem.get('addr')
            vendor = macaddr_elem.get('vendor')
        except:
            try:
                # Distance hop check is local (0) is not (>0)
                distance_elem = host.find('distance')
                if distance_elem is not None and int(distance_elem.get('value')) == 0: # Is local
                    interface_cmd = f"ip -4 -o addr show | grep -q '{ip}' && ip -4 -o addr show | grep '{ip}' | awk '{{print $2}}'"
                    interface_lookup = subprocess.run(interface_cmd, shell=True, capture_output=True, text=True).stdout.strip()
                    if len(interface_lookup) > 0:
                        interface_mac_cmd = f"cat /sys/class/net/{interface_lookup}/address"
                        interface_mac = subprocess.run(interface_mac_cmd, shell=True, capture_output=True, text=True).stdout.strip()
                        macaddr = interface_mac.upper()
                        if len(interface_mac) > 0 and interface_mac != "00:00:00:00:00:00": # Exclude lo interfaces for accuracy
                            formatted_mac = interface_mac.replace(':', '')[:6]
                            interface_vendor_cmd = f"grep -i '{formatted_mac}' {lookup_file} | cut -d' ' -f2-"
                            interface_vendor = subprocess.run(interface_vendor_cmd, shell=True, capture_output=True, text=True, timeout=5).stdout.strip()
                            vendor = interface_vendor
            except:
                pass # Really can't get mac or vendor, likely a public IP these values are empty

        # Get host's hostname if any
        hostname_elems = host.findall('hostnames/hostname')
        hostname = hostname_elems[0].get('name', '') if hostname_elems else ''

        # Get OS Information (First CPE Location)
        os = 'Unknown'
        os_element = host.find('os')
        if os_element:
            os_match = os_element.find('osmatch')
            os = os_match.get('name', 'Unknown') if os_match else 'Unknown'
            try:
                cpe1 = os_match.find('osclass')
                cpe = cpe1.find('cpe').text
            except:
                pass
                cpe = ""

        # Port counters
        ports_tested = 0
        ports_open = 0
        ports_closed = 0
        ports_filtered = 0

        # Get all CVEs for the host
        scripts_host_cve = host.findall(".//script")
        all_cves_host = []
        for script in scripts_host_cve:
            for table in script.findall('.//table'):
                for elem in table.findall('.//elem'):
                    if elem.text[:3] == "CVE":
                        cveid_host = elem.text
                        all_cves_host.append(cveid_host)
                all_cves_host = list(set(all_cves_host))
                cveid_host =  str(all_cves_host).strip("[").strip("]").strip("'").replace("', '", ",")

        # Parse ports and services
        ports_element = host.find('ports')

        ports = []
        if ports_element is not None:
            for port in ports_element.findall('port'):
                cveid_port = ""
                cveid_highestseverity = 0
                cveid_references = ""
                all_cves_port = {}
                port_id = port.get('portid')
                protocol = port.get('protocol')
                state = port.find('state').get('state')
                if state == 'open':
                    ports_open += 1
                    total_open_ports += 1
                elif state == 'closed':
                    ports_closed += 1
                elif state == 'filtered':
                    ports_filtered += 1
                service = port.find('service')
                cpe_port = service.get('cpe', None) if service else None
                if cpe_port:
                    try:
                        cveObjs = parseCpes(cpe_port)
                        if cveObjs:
                            all_cves_port = cveObjs
                    except:
                        pass
                        print('error')
                try:
                    for s in service:
                        if "cpe:/a" in s.text:
                            cpe_port = s.text
                            try:
                                cveObjs = parseCpes(cpe_port)
                                if cveObjs:
                                    all_cves_port = cveObjs
                            except:
                                pass
                                print('error')
                except:
                    pass
                    cpe_port = ""
                
                # Get service name and such
                service_name = service.get('name', None) if service else None
                service_product = service.get('product', None) if service else None
                service_version = service.get('version', None) if service else None
                service_ostype = service.get('ostype', None) if service else None
                service_info = (service_product if service_product else '') + (' ' + service_version if service_version else '')
                http_title = None
                ssl_common_name = None
                ssl_issuer = None

                # Get HTTP Title, SSL Cert, and Such
                try:  
                    scripts = port.findall('script')
                    for script in scripts:
                        if script.get('id') == 'http-title':
                            http_title = script.get('output')
                        elif script.get('id') == 'ssl-cert':
                            for table in script.findall('table'):
                                if table.get('key') == 'subject':
                                    cn_elem = table.find("elem[@key='commonName']")
                                    if cn_elem is not None:
                                        ssl_common_name = cn_elem.text
                                elif table.get('key') == 'issuer':
                                    issuer_elems = {elem.get('key'): elem.text for elem in table.findall('elem')}
                                    if 'commonName' in issuer_elems:
                                        ssl_issuer = f"{issuer_elems.get('commonName')} {issuer_elems.get('organizationName', '')}".strip()
                except:
                    pass
                    print ('error')

                # Comma seperate the CVEs for the DB entry
                try:
                    cveid_port = ','.join(all_cves_port.keys())
                except:
                    pass
                    cveid_port = ""

                # Get highest severity CVE and set it to the highestseverity value, also get refs joined
                refs = []
                try:
                    for cid, details in all_cves_port.items():
                        if details not in refs:
                            refs.append(details['reference'])                    
                        if details['baseScore'] > cveid_highestseverity:
                            cveid_highestseverity = details['baseScore']
                except:
                    pass
                
                try:
                    cveid_references = ','.join(refs)
                except:
                    pass
                    cveid_references = ""
                
                if service_ostype and os == 'Unknown':
                    os = service_ostype
                
                ports.append({
                    'port': port_id,
                    'protocol': protocol,
                    'state': state,
                    'service_name': service_name,
                    'service_info': service_info,
                    'cpe_port': cpe_port,
                    'cveid_port': cveid_port,
                    'cveid_highestseverity': cveid_highestseverity,
                    'cveid_references': cveid_references,
                    'http_title': http_title,
                    'ssl_common_name': ssl_common_name,
                    'ssl_issuer': ssl_issuer
                })
            extraports = ports_element.find('extraports')
            if extraports is not None and len(extraports):
                extraports_count = int(extraports.get('count', '0'))
                extraports_state = extraports.get('state', '')
                if extraports_state == 'closed':
                    ports_closed += extraports_count
                elif extraports_state == 'filtered':
                    ports_filtered += extraports_count
                ports_tested += extraports_count
        host_start_time = host.get('starttime')
        host_end_time = host.get('endtime')
        start_timestamp = int(host_start_time) * 1000 if host_start_time else None
        end_timestamp = int(host_end_time) * 1000 if host_end_time else None
        cpe = ""

        hosts.append({
            'ip': ip,
            'hostname': hostname,
            'mdns_hostname': mdns_hostname,
            'domain_asnid': domain_asnid,
            'asn_country': asn_country,
            'asn_org': asn_org,
            'asn_region': asn_region,
            'asn_city': asn_city,
            'asn_lat': asn_lat,
            'asn_long': asn_long,
            'macaddr': macaddr,
            'vendor': vendor,
            'os': os,
            'cpe': cpe,
            'cveid_host': cveid_host,
            'ports_tested': ports_tested,
            'ports_open': ports_open,
            'ports_closed': ports_closed,
            'ports_filtered': ports_filtered,
            'start_time': start_timestamp,
            'end_time': end_timestamp,
            'ports': ports
        })

    scan = {
        'nmap_version': nmap_version,
        'command_line': command_line,
        'start_time': scan_start_time,
        'elapsed_time': elapsed_time,
        'total_hosts': total_hosts,
        'total_open_ports': total_open_ports
    }

    return scan, hosts

def insert_data(conn, scan, hosts, protocol):
    c = conn.cursor()
    c.execute("INSERT INTO scans (nmap_version, command_line, start_time, elapsed_time, total_hosts, total_open_ports) VALUES (?, ?, ?, ?, ?, ?)",
              (scan['nmap_version'], scan['command_line'], scan['start_time'], scan['elapsed_time'], scan['total_hosts'], scan['total_open_ports']))
    scan_id = c.lastrowid

    for host in hosts:
        c.execute("""
            INSERT INTO hosts (
                scan_id, ip, domain_asnid, asn_country, asn_org, asn_region, asn_city, asn_lat, asn_long,
                hostname, mdns_hostname, macaddr, vendor, os, cpe, cveid_host, 
                protocol, ports_tested, ports_open, ports_closed, ports_filtered, start_time,
                end_time
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                scan_id,
                host['ip'],
                host['domain_asnid'],
                host['asn_country'],
                host['asn_org'],
                host['asn_region'],
                host['asn_city'],
                host['asn_lat'],
                host['asn_long'],
                host['hostname'],
                host['mdns_hostname'],
                host['macaddr'],
                host['vendor'],
                host['os'],
                host['cpe'],
                host['cveid_host'],
                protocol,
                host['ports_tested'],
                host['ports_open'],
                host['ports_closed'],
                host['ports_filtered'],
                host['start_time'],
                host['end_time']
            )
        )
        host_id = c.lastrowid

        for port in host['ports']:
            c.execute("""
                INSERT INTO ports (
                    scan_id, host_id, port, protocol, state,
                    service_name, service_info, cpe_port, cveid_port, cveid_highestseverity,
                    cveid_references, http_title, ssl_common_name, ssl_issuer, ssl_versions, is_http
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )""", (
                    scan_id,
                    host_id,
                    port['port'],
                    port['protocol'],
                    port['state'],
                    port['service_name'],
                    port['service_info'],
                    port['cpe_port'],
                    port['cveid_port'],
                    port['cveid_highestseverity'],
                    port['cveid_references'],
                    port['http_title'],
                    port['ssl_common_name'],
                    port['ssl_issuer'],
                    "",
                    False
                )
            )
    conn.commit()

def main():
    parser = argparse.ArgumentParser(description="Process nmap scan results.")
    parser.add_argument("-xml", "--xml_file", required=True, help="Path to the nmap scan output XML file")
    parser.add_argument("-db", "--db_name", required=True, help="Path for the outputted SQLite database file")
    parser.add_argument("-lf", "--lookup_file", required=True, help="Path for the nmap-mac-prefixes.txt lookup file")
    parser.add_argument("-pr", "--protocol", required=True, help="Protocol of Nmap scan file provided")
    args = parser.parse_args()

    # Parse Nmap Output and perform lookups
    scan, hosts = parse_nmap_xml(args.xml_file, args.lookup_file, args.protocol)

    # Write to the DB
    conn = sqlite3.connect(args.db_name)
    insert_data(conn, scan, hosts, args.protocol)
    conn.close()

    # Print closing message
    print("Scan results outputted to created SQLite DB")

if __name__ == '__main__':
    main()
