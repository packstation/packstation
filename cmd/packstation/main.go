package main

import (
	"os"

	"github.com/podcd/packstation/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
