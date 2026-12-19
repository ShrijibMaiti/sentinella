# Dynamically linked to OpenSSL 3.5, which implements X25519MLKEM768: the interposer's target.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends nginx openssl \
 && rm -rf /var/lib/apt/lists/*
RUN openssl req -x509 -newkey rsa:2048 -noenc -days 3650 -subj /CN=nginx-rsa2048.testbed.test \
      -addext subjectAltName=DNS:nginx-rsa2048.testbed.test \
      -keyout /etc/nginx/tls.key -out /etc/nginx/tls.crt
COPY nginx.conf /etc/nginx/nginx.conf
CMD ["nginx", "-g", "daemon off;"]
