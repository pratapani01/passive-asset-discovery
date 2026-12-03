//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("pktmon-probe only runs on Windows")
}
