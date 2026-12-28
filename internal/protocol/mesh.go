// Package protocol defines mesh messages, framing and protocol identifiers.
package protocol

const (
	name    = "waysplice-mesh"
	version = "1"

	// A custom ALPN changes routing only. Both cryptographic labels stay fixed.
	DefaultALPN          = name + "/" + version
	ClusterExporterLabel = "EXPORTER-" + name + "-v" + version
	LookupDomain         = DefaultALPN + " lookup\x00"
)
