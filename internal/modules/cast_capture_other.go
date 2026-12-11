//go:build !linux

package modules

import (
	"errors"
	"net"
	"time"
)

// castCapture needs Linux packet sockets.
func castCapture(string, net.IP, time.Duration, [][]byte) ([]castPacket, error) {
	return nil, errors.New("device discovery needs Linux")
}
