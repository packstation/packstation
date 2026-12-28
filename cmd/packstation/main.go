package main

import (
	"os"

	"github.com/packstation/packstation/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
