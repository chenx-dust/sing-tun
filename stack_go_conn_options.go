package tun

import (
	"time"

	"github.com/metacubex/sing/common"
)

const (
	goKeepaliveDefaultIdle     = 5 * time.Minute
	goKeepaliveDefaultInterval = 75 * time.Second
	goKeepaliveDefaultCount    = 9
	goKeepaliveMaxCount        = 127
)

func (c *GoConn) SetKeepAlive(keepalive bool) error {
	c.access.Lock()
	c.keepaliveEnabled = keepalive
	c.access.Unlock()
	c.engine.postMessage(&c.keepaliveMessage)
	return nil
}

func (c *GoConn) SetKeepAlivePeriod(d time.Duration) error {
	c.access.Lock()
	c.setKeepaliveIdle(d)
	c.access.Unlock()
	c.engine.postMessage(&c.keepaliveMessage)
	return nil
}

func (c *GoConn) setKeepaliveIdle(idle time.Duration) {
	switch {
	case idle == 0:
		c.keepaliveIdle = goKeepaliveDefaultIdle
	case idle > 0:
		c.keepaliveIdle = idle
	}
}

func (c *GoConn) SetNoDelay(noDelay bool) error {
	c.access.Lock()
	c.nagle = !noDelay
	c.access.Unlock()
	return nil
}

func (c *GoConn) SetLinger(sec int) error {
	c.access.Lock()
	c.linger = sec
	c.access.Unlock()
	return nil
}

func (c *GoConn) SetReadBuffer(size int) error {
	c.access.Lock()
	c.receiveCapacityMax = common.Min(uint64(common.Max(size, goSlabSize)), c.engine.stack.profile.receiveMax)
	c.access.Unlock()
	return nil
}

func (c *GoConn) SetWriteBuffer(size int) error {
	c.access.Lock()
	c.transmitCapacity = common.Min(uint64(common.Max(size, goSlabSize)), c.engine.stack.profile.transmitMax)
	c.access.Unlock()
	return nil
}
