package tun

import (
	"syscall"
	"time"

	"github.com/metacubex/sing/common"
	E "github.com/metacubex/sing/common/exceptions"
)

func IsRecoverableReadError(err error) bool {
	return E.IsMulti(err, syscall.EAGAIN, syscall.EINTR, syscall.ENOMEM, syscall.ENOBUFS)
}

type ReadRetry struct {
	delay time.Duration
}

func (r *ReadRetry) NextDelay() time.Duration {
	if r.delay == 0 {
		r.delay = 5 * time.Millisecond
	} else {
		r.delay = common.Min(2*r.delay, time.Second)
	}
	return r.delay
}

func (r *ReadRetry) Wait() {
	time.Sleep(r.NextDelay())
}

func (r *ReadRetry) Reset() {
	r.delay = 0
}
