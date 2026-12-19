// Package protocol defines the fixed identifiers shared by mesh transports and PKI.
package protocol

const (
	MaxControlFrame = 64 << 10

	name    = "waysplice-mesh"
	version = "1"

	// A custom ALPN changes routing only. Both cryptographic labels stay fixed.
	DefaultALPN          = name + "/" + version
	ClusterExporterLabel = "EXPORTER-" + name + "-v" + version
	LookupDomain         = DefaultALPN + " lookup\x00"
)
