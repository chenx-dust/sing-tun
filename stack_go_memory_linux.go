package tun

import (
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	goLowMemoryLimit = 512 << 20
	goRegionMapFlags = unix.MAP_ANON | unix.MAP_PRIVATE | unix.MAP_NORESERVE
)

var (
	goArenaEnabledOnce   sync.Once
	goArenaEnabledResult bool
)

func goArenaEnabled() bool {
	goArenaEnabledOnce.Do(func() {
		if goSlabSize%os.Getpagesize() != 0 {
			return
		}
		limit, ok := goLinuxMemoryLimit()
		goArenaEnabledResult = ok && limit < goLowMemoryLimit
	})
	return goArenaEnabledResult
}

func goLinuxMemoryLimit() (uint64, bool) {
	var (
		limit uint64
		found bool
	)
	if cgroupLimit, ok := goReadCgroupMemoryLimit(); ok {
		limit = cgroupLimit
		found = true
	}
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err == nil && info.Totalram > 0 {
		unit := uint64(info.Unit)
		if unit == 0 {
			unit = 1
		}
		total := uint64(info.Totalram) * unit
		if !found || total < limit {
			limit = total
			found = true
		}
	}
	return limit, found
}

func goReadCgroupMemoryLimit() (uint64, bool) {
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		text := strings.TrimSpace(string(data))
		if text != "" && text != "max" {
			if value, parseErr := strconv.ParseUint(text, 10, 64); parseErr == nil && value > 0 {
				return value, true
			}
		}
	}
	if data, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		text := strings.TrimSpace(string(data))
		if value, parseErr := strconv.ParseUint(text, 10, 64); parseErr == nil && value > 0 && value < (1<<60) {
			return value, true
		}
	}
	return 0, false
}

func goRegionPark(memory []byte) {
	unix.Madvise(memory, unix.MADV_DONTNEED)
}

func goRegionReuse(memory []byte) {}
