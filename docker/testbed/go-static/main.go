package main

import (
	"crypto/tls"
	_ "embed"
	"fmt"
	"log"
	"net/http"
)

//go:embed cert.pem
var cert []byte

//go:embed key.pem
var key []byte

func main() {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		log.Fatal(err)
	}
	server := http.Server{
		Addr: ":8443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintln(w, "go-static")
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pair},
			// Go offers X25519MLKEM768 unless told otherwise.
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		},
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}
