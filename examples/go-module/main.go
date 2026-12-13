package main

import "fmt"

// SafeVersion returns the fixture module version for CRA SBOM testing.
func SafeVersion() string {
	return "0.1.0"
}

func main() {
	fmt.Println(SafeVersion())
}
