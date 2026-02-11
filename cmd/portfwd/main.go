package main

import (
	"os"

	"portforwarder/internal/app"
)

func main() {
	os.Exit(app.Run(os.Args[1:]))
}
