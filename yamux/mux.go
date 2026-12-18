// Package yamux implements stream multiplexing based on HashiCorp yamux v0.1.2.
// The upstream MPL-2.0 license is included alongside it.
package yamux

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Config controls a multiplexed connection.
type Config struct {
	// AcceptBacklog limits pending inbound and unacknowledged outbound streams.
	AcceptBacklog     int
	EnableKeepAlive   bool
	KeepAliveInterval time.Duration
	// ConnectionWriteTimeout bounds queueing and sending a frame.
	ConnectionWriteTimeout time.Duration
	MaxStreamWindowSize    uint32
	// StreamOpenTimeout closes the session if the peer fails to acknowledge
	// a stream. Zero disables this timer.
	StreamOpenTimeout time.Duration
	// StreamCloseTimeout bounds the wait for the peer's FIN before resetting
	// a half-closed stream. Zero disables this timer.
	StreamCloseTimeout time.Duration
	// Set exactly one of LogOutput and Logger.
	LogOutput io.Writer
	Logger    Logger
}

// Clone returns a shallow copy of the configuration.
func (c *Config) Clone() *Config {
	c2 := *c
	return &c2
}

// DefaultConfig is used to return a default configuration
func DefaultConfig() *Config {
	return &Config{
		AcceptBacklog:          256,
		EnableKeepAlive:        true,
		KeepAliveInterval:      30 * time.Second,
		ConnectionWriteTimeout: 10 * time.Second,
		MaxStreamWindowSize:    initialStreamWindow,
		StreamCloseTimeout:     5 * time.Minute,
		StreamOpenTimeout:      75 * time.Second,
		LogOutput:              os.Stderr,
	}
}

// VerifyConfig is used to verify the sanity of configuration
func VerifyConfig(config *Config) error {
	if config.AcceptBacklog <= 0 {
		return errors.New("backlog must be positive")
	}
	if config.KeepAliveInterval <= 0 {
		return errors.New("keep-alive interval must be positive")
	}
	if config.MaxStreamWindowSize < initialStreamWindow {
		return fmt.Errorf("MaxStreamWindowSize must be at least %d", initialStreamWindow)
	}
	if config.LogOutput != nil && config.Logger != nil {
		return errors.New("both Logger and LogOutput may not be set, select one")
	}
	if config.LogOutput == nil && config.Logger == nil {
		return errors.New("one of Logger or LogOutput must be set, select one")
	}
	return nil
}

// Server starts a server session. A nil config selects DefaultConfig.
func Server(conn io.ReadWriteCloser, config *Config) (*Session, error) {
	return newSession(config, conn, false)
}

// Client starts a client session. A nil config selects DefaultConfig.
func Client(conn io.ReadWriteCloser, config *Config) (*Session, error) {
	return newSession(config, conn, true)
}
