//go:build !ios

package platform

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation -framework Foundation -framework AppKit
#include <stdlib.h>

char *wayspliceResolvers(const char *name);
void *wayspliceInstallDNS(int index, const char *servers, const char *search);
void wayspliceReleaseDNS(void *session);
*/
import "C"

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"unsafe"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/netlisten"
)

func interfaceDNS(link netlisten.Uplink) ([]netip.Addr, error) {
	name := C.CString(link.Name)
	defer C.free(unsafe.Pointer(name))
	raw := C.wayspliceResolvers(name)
	if raw == nil {
		return nil, errors.New("cannot read macOS network settings")
	}
	defer C.free(unsafe.Pointer(raw))
	var addresses []netip.Addr
	for _, text := range strings.Fields(C.GoString(raw)) {
		if ip, err := netip.ParseAddr(text); err == nil {
			addresses = append(addresses, ip)
		}
	}
	return addresses, nil
}

func installDNS(ctx context.Context, index int, dns profile.DNS) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	servers := C.CString(strings.Join(dns.Servers, ","))
	defer C.free(unsafe.Pointer(servers))
	search := C.CString(strings.Join(dns.Search, ","))
	defer C.free(unsafe.Pointer(search))
	session := C.wayspliceInstallDNS(C.int(index), servers, search)
	if session == nil {
		return nil, errors.New("cannot register macOS VPN DNS")
	}
	return func() error {
		C.wayspliceReleaseDNS(session)
		return nil
	}, nil
}
