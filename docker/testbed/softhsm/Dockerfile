# The private key is generated inside the token and cannot leave it: plan-only, never auto-fixed.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends opensc openssl pkcs11-provider softhsm2 \
 && rm -rf /var/lib/apt/lists/*
RUN softhsm2-util --init-token --free --label testbed --pin 1234 --so-pin 1234 \
 && pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --token-label testbed --login --pin 1234 \
      --keypairgen --key-type rsa:3072 --label tls --id 01
# Set only now: SoftHSM's own tools use OpenSSL too and fail if it loads the token.
COPY openssl.cnf /hsm/openssl.cnf
ENV OPENSSL_CONF=/hsm/openssl.cnf
RUN openssl req -x509 -key "pkcs11:token=testbed;object=tls;type=private" -days 3650 \
      -subj /CN=softhsm.testbed.test -addext subjectAltName=DNS:softhsm.testbed.test -out /hsm/tls.crt
CMD ["openssl", "s_server", "-accept", "8443", "-www", "-cert", "/hsm/tls.crt", \
     "-key", "pkcs11:token=testbed;object=tls;type=private", "-groups", "X25519:P-256"]
