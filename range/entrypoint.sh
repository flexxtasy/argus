#!/bin/sh
# Argus range: enroll once with a Wazuh token, then run the services.
set -eu
CONF=/var/ossec/etc/ossec.conf
if grep -q '<endpoint>MANAGER_IP</endpoint>' "$CONF"; then
    if [ -z "${WAZUH_ENROLLMENT_TOKEN:-}" ]; then
        echo "argus-range: set WAZUH_ENROLLMENT_TOKEN for the first start" >&2
        exit 1
    fi
    adr=$(printf '%s' "$WAZUH_ENROLLMENT_TOKEN" | /var/ossec/bin/wazuh-agentd --show-token | sed -n 's/^adr: //p')
    [ -n "$adr" ] || { echo "argus-range: the token carries no address" >&2; exit 1; }
    sed -i "s#<endpoint>MANAGER_IP</endpoint>#<endpoint>$adr</endpoint>#" "$CONF"
    umask 077
    printf '%s' "$WAZUH_ENROLLMENT_TOKEN" > /var/ossec/etc/enrollment_token
    chown root:root /var/ossec/etc/enrollment_token
fi
# A fresh random password nobody knows: guesses always fail.
echo "deploy:$(head -c 24 /dev/urandom | base64)" | chpasswd
touch /var/log/auth.log /var/log/syslog
rsyslogd
cron
nginx
/usr/sbin/sshd
/var/ossec/bin/wazuh-control start
trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
tail -F /var/ossec/logs/ossec.log &
wait
