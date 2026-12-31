# Argus sparring range: a small, deliberately watched Linux box for practice.
# Argus runs scripted drills against it; Wazuh watches it; you hunt.
# It has no secrets and should never be published on a real network.
FROM debian:13-slim
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server nginx cron rsyslog procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# The Wazuh agent package matching your manager (setup copies it in).
COPY wazuh-agent.deb /tmp/wazuh-agent.deb
RUN apt-get update && apt-get install -y --no-install-recommends /tmp/wazuh-agent.deb \
    && rm -rf /tmp/wazuh-agent.deb /var/lib/apt/lists/*
COPY argus-range.conf /tmp/argus-range.conf
RUN cat /tmp/argus-range.conf >> /var/ossec/etc/ossec.conf && rm /tmp/argus-range.conf \
    && sed -i 's#</agent>#  <enrollment><agent_name>argus-range</agent_name></enrollment>\n  </agent>#' /var/ossec/etc/ossec.conf
# Logging: no kernel log in a container; auth, cron and web logs to files.
RUN sed -i '/imklog/d' /etc/rsyslog.conf
# SSH: password login on, so failed guesses leave real log lines. The only
# login account gets a random password at every start, so guesses always fail.
RUN mkdir -p /run/sshd && ssh-keygen -A \
    && printf 'PermitRootLogin no\nPasswordAuthentication yes\nMaxAuthTries 3\nLogLevel INFO\n' \
         > /etc/ssh/sshd_config.d/range.conf \
    && useradd -m -s /bin/bash deploy \
    && install -d -m 700 -o deploy -g deploy /home/deploy/.ssh \
    && ssh-keygen -q -t ed25519 -N "" -C deploy@laptop -f /tmp/k && install -m 600 -o deploy -g deploy /tmp/k.pub /home/deploy/.ssh/authorized_keys && rm -f /tmp/k /tmp/k.pub \
    && install -d -m 700 /root/.ssh && touch /root/.ssh/authorized_keys \
    && chmod 600 /root/.ssh/authorized_keys
COPY index.html /var/www/html/index.html
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
