#!/bin/bash

# Root check for script run
if [ "$(whoami)" != "root" ]; then
	echo "Cleanup script must be run as root"
	exit 1
fi

mydir=$(pwd)
rm "$mydir"/nmap-did-what/data/nmap_results.db
rm -rf "$mydir"/ALL-RESULTS
