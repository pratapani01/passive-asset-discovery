//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("pktmon-capture-probe only runs on Windows")
}
