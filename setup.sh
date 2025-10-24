#!/bin/bash

# Root check for script run
if [ "$(whoami)" != "root" ]; then
        echo "Installer script must be run as root"
        exit 1
fi

printf "\033[0;32mINSTALLING REQUIRED PACKAGES AND DEPENDENCIES\033[0m\n"
apt-get install -y python3 python3-pip curl nmap sslscan

pip install ipwhois --break-system-packages
pip install packaging --break-system-packages
pip install urllib3 --break-system-packages
pip install scapy --break-system-packages

printf "\033[0;32mPrior to running lrlscan.sh:\n\033[0m"
printf "Make sure to install Nuclei into PATH\n"
printf "https://github.com/projectdiscovery/nuclei/releases\n"
printf "\n"
printf "Make sure to change the NVD and IPInfo API keys within scan_scripts/LRL-Nmap2SQLite.py\n"