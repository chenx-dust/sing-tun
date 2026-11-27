//go:build go1.23

package tun

import (
	"net"

	"github.com/metacubex/sing/common"
)

func (c *GoConn) SetKeepAliveConfig(config net.KeepAliveConfig) error {
	c.access.Lock()
	c.keepaliveEnabled = config.Enable
	c.setKeepaliveIdle(config.Idle)
	switch {
	case config.Interval == 0:
		c.keepaliveInterval = goKeepaliveDefaultInterval
	case config.Interval > 0:
		c.keepaliveInterval = config.Interval
	}
	switch {
	case config.Count == 0:
		c.keepaliveCount = goKeepaliveDefaultCount
	case config.Count > 0:
		c.keepaliveCount = uint8(common.Min(config.Count, goKeepaliveMaxCount))
	}
	c.access.Unlock()
	c.engine.postMessage(&c.keepaliveMessage)
	return nil
}
