//go:build !ios

package platform

/*
#include <stdint.h>
uint32_t wayspliceAccent(void);
*/
import "C"

import (
	"context"
	"time"
)

func WatchAccent(ctx context.Context, apply func(uint32)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var previous uint32
	for {
		if accent := uint32(C.wayspliceAccent()); accent != previous {
			apply(accent)
			previous = accent
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
