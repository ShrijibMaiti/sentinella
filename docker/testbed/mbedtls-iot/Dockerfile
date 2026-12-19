# An appliance: one static, stripped mbedTLS binary, TLS 1.2 only, one client at a time.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends bzip2 gcc libc6-dev make openssl python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
ADD --checksum=sha256:bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b \
    https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 /src.tar.bz2
RUN tar xf /src.tar.bz2 --strip-components=1 \
 && make -j"$(nproc)" lib \
 && make -C programs LDFLAGS=-static ssl/ssl_server2 \
 && strip programs/ssl/ssl_server2
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 3650 \
      -subj /CN=mbedtls-iot.testbed.test -addext subjectAltName=DNS:mbedtls-iot.testbed.test \
      -keyout /tls.key -out /tls.crt

FROM scratch
COPY --from=build /src/programs/ssl/ssl_server2 /firmware
COPY --from=build /tls.key /tls.crt /
# read_timeout stops one idle client from blocking the device forever.
CMD ["/firmware", "server_addr=0.0.0.0", "server_port=8443", "crt_file=/tls.crt", "key_file=/tls.key", \
     "force_version=tls12", "groups=secp256r1", "read_timeout=5000"]
