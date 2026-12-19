# Static and stripped, key embedded: no library to hook and no symbols to read.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" \
      -ecdsa-curve P256 -host go-static.testbed.test -duration 87600h
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /server

FROM scratch
COPY --from=build /server /server
CMD ["/server"]
