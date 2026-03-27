#!/bin/bash

# Root check for script run
if [ "$(whoami)" != "root" ]; then
        echo "LRL Scan must be run as root"
        exit 1
fi

# Banner
echo " 🐇🐇🐇 Presented by Lost Rabbit Labs 🐇🐇🐇"
echo '     __    ____  __           _____                '
echo '    / /   / __ \/ /          / ___/_________ _____ '
echo '   / /   / /_/ / /    _____  \__ \/ ___/ __ `/ __ \'
echo '  / /___/ _, _/ /__  /____/ ___/ / /__/ /_/ / / / /'
echo ' /_____/_/ |_/_____/       /____/\___/\__,_/_/ /_/ '
echo ''
echo ' Network Scanner & Inventory Collector (v1.1) '
echo '  https://gitlab.com/lostrabbitlabs/lrl-scan   '
echo ''

# Create output directory structure
mydir=$(pwd)
mkdir "$mydir"/ALL-RESULTS 2>/dev/null

# Create Database file and its respective schema
python3 "$mydir"/scan-scripts/LRL-Create-SQLite-schema.py "$mydir"/nmap-did-what/data/nmap_results.db

# Perform Initial Nmap TCP Scan
printf "\033[0;32mPERFORMING FULL NMAP TCP 65535 PORT SCANS FOR ALL TARGETS\033[0m\n"
nmap -p- -sV -O -A -T4 -Pn --max-retries 4 -oA "$mydir"/ALL-RESULTS/lrl-nmap-tcp-full -iL "$mydir"/scan-targets.txt
python3 "$mydir"/scan-scripts/LRL-Nmap2SQLite.py -xml "$mydir"/ALL-RESULTS/lrl-nmap-tcp-full.xml -db "$mydir"/nmap-did-what/data/nmap_results.db -lf "$mydir"/scan-scripts/nmap-mac-prefixes.txt -pr "tcp"

# Perform HTTP/HTTPs Port Probing of Discovered Ports
echo ""
printf "\033[0;32mPERFORMING HTTP/HTTPS PROTOCOL DISCOVERY ON ALL DISCOVERED TCP PORTS\033[0m\n"
python3 "$mydir"/scan-scripts/LRL-Curl2SQLite.py "$mydir"/nmap-did-what/data/nmap_results.db "$mydir"/ALL-RESULTS
sort -u "$mydir"/ALL-RESULTS/allurls.txt >> "$mydir"/ALL-RESULTS/allurls2.txt
mv "$mydir"/ALL-RESULTS/allurls2.txt "$mydir"/ALL-RESULTS/allurls.txt

# Run SSLScan on all HTTPs Ports
echo ""
printf "\033[0;32mPERFORMING SSLSCAN ON ALL DISCOVERED TCP PORTS\033[0m\n"
python3 "$mydir"/scan-scripts/LRL-SSLScan2SQLLite.py "$mydir"/nmap-did-what/data/nmap_results.db "$mydir"

# Run Nuclei Scans
echo ""
printf "\033[0;32mPERFORMING NUCLEI SCANS FOR ALL TARGETS\033[0m\n"
python3 "$mydir"/scan-scripts/LRL-Nuclei2SQLLite.py "$mydir"/nmap-did-what/data/nmap_results.db "$mydir"/ALL-RESULTS
mv "$mydir"/screenshots "$mydir"/ALL-RESULTS/nuclei-screenshots 2>/dev/null

# Perform UDP top 1000 port scan
echo ""
printf "\033[0;32mPERFORMING NMAP UDP TOP 1000 PORT SCANS FOR ALL TARGETS\033[0m\n"
nmap -sU -T4 -Pn --max-retries 4 --version-intensity 0 --min-rate 1000 -oA "$mydir"/ALL-RESULTS/lrl-nmap-udp-1000 -iL "$mydir"/scan-targets.txt
python3 "$mydir"/scan-scripts/LRL-Nmap2SQLite.py -xml "$mydir"/ALL-RESULTS/lrl-nmap-udp-1000.xml -db "$mydir"/nmap-did-what/data/nmap_results.db -lf "$mydir"/scan-scripts/nmap-mac-prefixes.txt -pr "udp"