package main

import (
	"log"
	"net/http"
	"time"
)

const (
	listenAddress = ":6967"
	payloadSize   = 10 * 1024 * 1024 * 1024
	// Clients that accept no compression get the same ballpark transfer as the
	// compressed variants instead of a full 10 GiB; the hooks and node density
	// still make the body expensive to parse and to run.
	identityPayloadSize = 10 * 1024 * 1024
)

func main() {
	err := validatePayloadSize(payloadSize)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", payloadHandler(payloadSize))

	go warmCompressedPayloads(payloadSize)

	server := http.Server{
		Addr:              listenAddress,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("listening on http://localhost%s (%d decoded bytes per response)", listenAddress, payloadSize)

	err = server.ListenAndServe()
	if err != nil {
		log.Fatal(err)
	}
}
