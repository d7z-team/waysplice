package platform

/*
#include <jni.h>
#include <stdlib.h>

// Copy across the JVM boundary while Fyne owns this thread's local context.
typedef struct { void *data; int length; } Result;
static Result dispatch(uintptr_t env, uintptr_t activity, const char* op, void* data, int length) {
 JNIEnv *e = (JNIEnv*)env;
 jobject a = (jobject)activity;
 Result result = {NULL, -1};
 if ((*e)->PushLocalFrame(e, 8) < 0) {
   (*e)->ExceptionClear(e);
   return result;
 }
 if (!a) goto done;
 jclass cls = (*e)->GetObjectClass(e, a);
 if (!cls) goto done;
 jmethodID method = (*e)->GetMethodID(e, cls, "dispatch", "(Ljava/lang/String;[B)[B");

 if (!method) goto done;
 jbyteArray input = (*e)->NewByteArray(e,length);
 if (!input) goto done;
 if (length) (*e)->SetByteArrayRegion(e,input,0,length,data);
 if ((*e)->ExceptionCheck(e)) goto done;
 jstring operation = (*e)->NewStringUTF(e,op);
 if (!operation) goto done;
 jbyteArray reply = (*e)->CallObjectMethod(e,a,method,operation,input);
 if ((*e)->ExceptionCheck(e) || !reply) goto done;
 int n = (*e)->GetArrayLength(e,reply);
 if (n > 0) {
   result.data = malloc(n);
   if (!result.data) goto done;
   (*e)->GetByteArrayRegion(e,reply,0,n,result.data);
   if ((*e)->ExceptionCheck(e)) {
     free(result.data);
     result.data = NULL;
     goto done;
   }
 }
 result.length = n;
done:
 if ((*e)->ExceptionCheck(e)) (*e)->ExceptionClear(e);
 (*e)->PopLocalFrame(e,NULL);
 return result;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/driver"
)

func native(op string, input []byte) ([]byte, error) {
	var data []byte
	err := driver.RunNative(func(raw any) error {
		android := raw.(*driver.AndroidContext)
		operation := C.CString(op)
		defer C.free(unsafe.Pointer(operation))
		result := C.dispatch(C.uintptr_t(android.Env), C.uintptr_t(android.Ctx), operation, unsafe.Pointer(unsafe.SliceData(input)), C.int(len(input)))
		ptr, n := result.data, result.length
		if n < 0 {
			return i18n.Problem{Code: "error.system", Value: op}
		}
		if ptr != nil {
			defer C.free(ptr)
			data = C.GoBytes(ptr, n)
			clear(unsafe.Slice((*byte)(ptr), int(n)))
		}
		return nil
	})
	return data, err
}

func Storage(_ string) (profile.Store, error) {
	dir := os.Getenv("FILESDIR")
	if dir == "" {
		return profile.Store{}, i18n.Problem{Code: "error.storage"}
	}
	return profile.Store{Dir: filepath.Join(dir, "waysplice")}, nil
}

type lifetime struct {
	id                     int32
	ready, changes, uplink chan struct{}
	cancel                 context.CancelFunc
}

var (
	current    atomic.Pointer[lifetime]
	generation atomic.Int32
)

//export Java_org_golang_app_WayspliceActivity_event
func Java_org_golang_app_WayspliceActivity_event(env *C.JNIEnv, activity C.jobject, id, event C.jint) {
	l := current.Load()
	if l == nil || l.id != int32(id) {
		return
	}
	var notify chan struct{}
	switch event {
	case 1:
		notify = l.ready
	case 2:
		notify = l.changes
	case 3:
		notify = l.uplink
	default:
		l.cancel()
		return
	}
	select {
	case notify <- struct{}{}:
	default:
	}
}

func (s session) run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	l := &lifetime{
		id: generation.Add(1), cancel: cancel,
		ready: make(chan struct{}, 1), changes: make(chan struct{}, 1), uplink: make(chan struct{}, 1),
	}
	if !current.CompareAndSwap(nil, l) {
		cancel()
		return i18n.Problem{Code: "error.active"}
	}
	token := []byte(strconv.Itoa(int(l.id)))
	defer func() {
		cancel()
		current.CompareAndSwap(l, nil)
		_, _ = native("stop", token)
	}()
	op := "prepare"
	if s.initial.Profile.Mode == service.ModeForward {
		op = "forward"
	}
	payload := []byte(strconv.Itoa(int(l.id)) + "\n" + s.name)
	if _, err := native(op, payload); err != nil {
		return err
	}
	select {
	case <-l.ready:
	case <-ctx.Done():
		return i18n.Problem{Code: "error.cancelled"}
	case <-time.After(2 * time.Minute):
		return i18n.Problem{Code: "error.timeout"}
	}
	opts := service.Options{
		UplinkChanges: l.uplink,
		UplinkIPv6: func() netip.Addr {
			raw, _ := native("uplink6", nil)
			ip, _ := netip.ParseAddr(string(raw))
			return ip
		},
	}
	return s.runLocal(ctx, opts, l.changes)
}

func configureVPN(_ context.Context, opts *service.Options, dns profile.DNS) error {
	opts.SocketControl = func(_, _ string, conn syscall.RawConn) error {
		var failure error
		err := conn.Control(func(fd uintptr) { _, failure = native("protect", []byte(strconv.FormatUint(uint64(fd), 10))) })
		return errors.Join(err, failure)
	}
	opts.LookupIP = lookupAndroid
	opts.DialTCP = uplinkLookup(lookupAndroid).dialTCP
	opts.OpenInterface = func(ctx context.Context, plan service.InterfaceConfig) (io.ReadWriteCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		validated, err := dns.Validate(plan.Routes)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(struct {
			service.InterfaceConfig
			profile.DNS
		}{plan, validated})
		if err != nil {
			return nil, err
		}
		result, err := native("establish", raw)
		if err != nil {
			return nil, err
		}
		fd, err := strconv.Atoi(string(result))
		if err != nil || fd < 0 {
			return nil, i18n.Problem{Code: "error.vpnInterface"}
		}
		return os.NewFile(uintptr(fd), "vpn"), nil
	}
	return nil
}

// The Android VPN resolver may be routed back into this same tunnel.
func lookupAndroid(ctx context.Context, _ *net.Dialer, host string) ([]netip.Addr, error) {
	resolved := make(chan []byte, 1)
	go func() {
		data, _ := native("resolve", []byte(host))
		resolved <- data
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case raw := <-resolved:
		var addresses []netip.Addr
		for field := range strings.FieldsSeq(string(raw)) {
			if ip, err := netip.ParseAddr(field); err == nil {
				addresses = append(addresses, ip)
			}
		}
		return addresses, nil
	}
}

var windowChange atomic.Pointer[func(bool)]

func OnWindowChange(fn func(focused bool)) { windowChange.Store(&fn) }

//export Java_org_golang_app_WayspliceActivity_windowChanged
func Java_org_golang_app_WayspliceActivity_windowChanged(env *C.JNIEnv, activity C.jobject, focused C.jboolean) {
	if fn := windowChange.Load(); fn != nil {
		(*fn)(focused != 0)
	}
}

func readSetting[T any](op string) (T, error) {
	var value T
	raw, err := native(op, nil)
	if err != nil {
		return value, err
	}
	err = json.Unmarshal(raw, &value)
	return value, err
}

func WatchAccent(context.Context, func(uint32)) {}

func SystemBackgroundSettings() *BackgroundSettings {
	return &BackgroundSettings{
		Read: func() (BackgroundStatus, error) { return readSetting[BackgroundStatus]("background") },
		Open: func(target string) error {
			_, err := native("openBackground", []byte(target))
			return err
		},
	}
}

func ReadDisplay() (DisplaySettings, error) {
	return readSetting[DisplaySettings]("display")
}

func ReadLanguages() (i18n.Preferences, error) {
	return readSetting[i18n.Preferences]("languages")
}

func SetLanguage(tag i18n.Language) error {
	_, err := native("language", []byte(tag))
	return err
}

func UpdateNotificationLanguage(lang i18n.Language) {
	_, _ = native("notificationLanguage", []byte(lang))
}
