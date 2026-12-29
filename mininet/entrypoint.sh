#!/bin/bash
# Démarre Open vSwitch, puis lance la commande du conteneur.
set -e

modprobe openvswitch 2>/dev/null || true
/usr/share/openvswitch/scripts/ovs-ctl start --system-id=random --no-monitor

if grep -q '^openvswitch ' /proc/modules 2>/dev/null || [ -d /sys/module/openvswitch ]; then
    echo "Open vSwitch prêt (mode noyau)"
else
    echo "Open vSwitch prêt (mode utilisateur, module noyau absent)"
fi

exec "$@"
