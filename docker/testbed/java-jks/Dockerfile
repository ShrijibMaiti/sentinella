# JDK 21 has no post-quantum TLS groups and does not use OpenSSL: only the proxy can fix it.
FROM eclipse-temurin:21-jdk-alpine
WORKDIR /app
RUN keytool -genkeypair -alias server -keyalg EC -groupname secp384r1 -validity 3650 \
      -dname CN=java-jks.testbed.test -ext SAN=dns:java-jks.testbed.test \
      -storetype JKS -keystore keystore.jks -storepass changeit -keypass changeit
COPY Server.java .
RUN javac Server.java
CMD ["java", "Server"]
