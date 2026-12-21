# A small server with systemd, nginx and Docker, for `tests/interposer.rs`.
FROM ubuntu:26.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv nginx docker.io openssl \
 && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default
RUN openssl req -x509 -newkey rsa:2048 -noenc -days 3650 -subj /CN=agent.test \
      -addext subjectAltName=DNS:agent.test -keyout /etc/nginx/tls.key -out /etc/nginx/tls.crt
COPY tls.conf /etc/nginx/conf.d/
CMD ["/sbin/init"]
