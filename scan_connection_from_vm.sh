#!/bin/bash
# Starts the virtual machine with traffic tracking turned on.
# Ctrl+C = shut down the VM, turn off capture, save the report.
#
#   ./scan_connection_from_vm.sh                    # default VM
#   ./scan_connection_from_vm.sh "Ubuntu ARM64"     # another VM

VM="${1:-Windows 11 ARM}"
cd "$(dirname "$0")" || exit 1

# Make sure VirtualBox, Python 3.8+ and whois are installed (offers to install them if not).
. engine/check_deps.sh
check_deps VBoxManage python3 whois || exit 1

if VBoxManage list runningvms | grep -q "^\"$VM\" "; then
    echo "VM '$VM' is already running. Shut it down and run ./scan_connection_from_vm.sh again -"
    echo "capture can only be turned on when the VM starts."
    exit 1
fi

exec python3 engine/scamtrace.py --vm "$VM" --start --poweroff
