#!/bin/bash

# Root check for script run
if [ "$(whoami)" != "root" ]; then
        echo "Network Discovery must be run as root"
        exit 1
fi

echo " Nmap Network Host Discovery"

echo "Performing host discovery with Nmap"

# Nmap Default Host Discovery Method
nmap -sn $1 | awk '1==1 {res=gsub("\r","")}/Nmap scan report for/{gsub(/[()]/,"",$NF); printf "%s\t", $NF;}/MAC Address:/{gsub("[()]","");printf "%s\t", $3; for(i=4; i<=NF; ++i) printf "%s ", $i; printf "\n"}' > sn_ips.txt

# Nmap UDP Port Probe Host Discovery Method
nmap -sU -PU650 -p 650 $1 | awk '1==1 {res=gsub("\r","")}/Nmap scan report for/{gsub(/[()]/,"",$NF); printf "%s\t", $NF;}/MAC Address:/{gsub("[()]","");printf "%s\t", $3; for(i=4; i<=NF; ++i) printf "%s ", $i; printf "\n"}' > udp_ips.txt 

awk -v exclude=$2 '$1 != exclude {print $1}' sn_ips.txt >> ips-rough.txt
awk -v exclude=$2 '$1 != exclude {print $1}' udp_ips.txt >> ips-rough.txt

sort ips-rough.txt | sort -V | uniq >> scan-targets.txt && rm ips-rough.txt
rm sn_ips.txt
rm udp_ips.txt

echo ""
printf "\033[0;32mHosts from Host Disco\033[0m\n"
cat scan-targets.txt
echo ""