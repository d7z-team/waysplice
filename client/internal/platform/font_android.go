package platform

/*
#cgo CFLAGS: -D__ANDROID_UNAVAILABLE_SYMBOLS_ARE_WEAK__
#cgo LDFLAGS: -landroid
#include <android/font_matcher.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *file;
    char *locales;
    size_t index;
} FontMatch;

static FontMatch matchFont(const char *language, uint16_t sample, uint16_t weight) {
    FontMatch match = {0};
    if (__builtin_available(android 29, *)) {
        AFontMatcher *matcher = AFontMatcher_create();
        AFontMatcher_setLocales(matcher, language);
        AFontMatcher_setStyle(matcher, weight, false);
        AFont *font = AFontMatcher_match(matcher, "sans-serif", &sample, 1, NULL);
        match.file = strdup(AFont_getFontFilePath(font));
        match.index = AFont_getCollectionIndex(font);
        const char *locales = AFont_getLocale(font);
        if (locales) match.locales = strdup(locales);
        AFont_close(font);
        AFontMatcher_destroy(matcher);
    }
    return match;
}
*/
import "C"

import (
	"strings"
	"unsafe"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
)

// MatchFont asks Android for a sans-serif face using one BMP character.
func MatchFont(tag i18n.Language, sample rune, weight int) (string, int) {
	language := C.CString(string(tag))
	defer C.free(unsafe.Pointer(language))
	match := C.matchFont(language, C.uint16_t(sample), C.uint16_t(weight))
	defer C.free(unsafe.Pointer(match.file))
	defer C.free(unsafe.Pointer(match.locales))
	locales := C.GoString(match.locales)
	for locale := range strings.SplitSeq(locales, ",") {
		if locales == "" || i18n.Match(locale) == tag {
			return C.GoString(match.file), int(match.index)
		}
	}
	return "", 0
}
