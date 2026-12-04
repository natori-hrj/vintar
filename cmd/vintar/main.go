package main

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"

	"github.com/natori-hrj/vintar/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	// Silence Go's standard library logger so net/http cannot write unsolicited
	// keep-alive response bytes directly to process stderr.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
}
