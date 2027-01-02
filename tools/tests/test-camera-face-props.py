#!/usr/bin/env python3
"""Host ASan+UBSan test for camera stream FaceDetectionEnabled property and FacesArray metadata."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SERVICES_DIR = ROOT / "userland/src/services"
TESTS_DIR = Path(__file__).resolve().parent

HARNESS = r"""
#include <assert.h>
#include <Block.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "annibale_camera.h"

static CFStringRef k_back = CFSTR("PortTypeBackFacingCamera");
static CFStringRef k_front = CFSTR("PortTypeFrontSuperWide");
static CFStringRef k_md_dict = CFSTR("MetadataDictionary");
static struct { const char *symbol; CFStringRef value; } metadata_symbols[] = {
    { "kFigCaptureStreamMetadata_PortType", CFSTR("PortType") },
    { "kFigCaptureSampleBufferAttachmentKey_OriginalPresentationTimeStamp", CFSTR("PTS") },
    { "kFigCaptureStreamMetadata_ExposureTime", CFSTR("ExposureTime") },
    { "kFigCaptureStreamMetadata_AGC", CFSTR("AGC") },
    { "kFigCaptureStreamMetadata_ispDGain", CFSTR("ispDGain") },
    { "kFigCaptureStreamMetadata_CurrentFrameRate", CFSTR("CurrentFrameRate") },
    { "kFigCaptureStreamMetadata_ZoomFactor", CFSTR("ZoomFactor") },
    { "kFigCaptureStreamMetadata_AFStatus", CFSTR("AFStatus") },
    { "kFigCaptureStreamMetadata_AFLocked", CFSTR("AFLocked") },
    { "kFigCaptureStreamMetadata_CurrentFocusPosition", CFSTR("FocusPos") },
    { "kFigCaptureStreamMetadata_FocusNowCommandID", CFSTR("FocusCmdID") },
    { "kFigCaptureStreamMetadata_AFStable", CFSTR("AFStable") },
    { "kFigCaptureStreamMetadata_FocusPeakSumArray", CFSTR("FocusPeaks") },
    { "kFigFaceDetectionMetadataArray", CFSTR("FacesArray") },
};

enum { PROFILE_FD = 100, PROFILE_BYTES = 6440 };
static uint8_t profile_bytes[PROFILE_BYTES];

static void init_profile(void) {
    struct annibale_camera_profile fixture = {
        .bytes = PROFILE_BYTES, .sensor = 2, .mode = 4,
        .width = 2592, .height = 1458, .stride = 3248, .bayer = 2, .fps_milli = 30003,
    };
    memcpy(fixture.magic, ANNIBALE_CAMERA_PROFILE_MAGIC, sizeof(fixture.magic));
    memcpy(profile_bytes, &fixture, sizeof(fixture));
}

static size_t profile_off;
static int fake_open(const char *path, int flags, ...) {
    if (strstr(path, "camera-") != NULL) {
        profile_off = 0;
        return PROFILE_FD;
    }
    if (strcmp(path, "/dev/annibale-torch") == 0) {
        errno = ENODEV;
        return -1;
    }
    return open(path, flags);
}
static int fake_fstat(int fd, struct stat *st) {
    if (fd != PROFILE_FD) return fstat(fd, st);
    memset(st, 0, sizeof(*st));
    st->st_size = PROFILE_BYTES;
    return 0;
}
static ssize_t fake_read(int fd, void *buf, size_t cnt) {
    if (fd != PROFILE_FD) return read(fd, buf, cnt);
    size_t n = PROFILE_BYTES - profile_off;
    if (n > cnt) n = cnt;
    memcpy(buf, profile_bytes + profile_off, n);
    profile_off += n;
    return (ssize_t)n;
}
static int fake_close(int fd) {
    if (fd == PROFILE_FD) return 0;
    return close(fd);
}

static OSStatus fake_derived_create(CFAllocatorRef alloc, const void *vtable, const void *class_id, void **out) {
    (void)alloc; (void)class_id;
    const struct { const void *res; const struct { uint64_t ver; uint64_t size; } *base; } *vt = vtable;
    CFMutableDataRef data = CFDataCreateMutable(kCFAllocatorDefault, (CFIndex)vt->base->size);
    CFDataSetLength(data, (CFIndex)vt->base->size);
    memset(CFDataGetMutableBytePtr(data), 0, vt->base->size);
    *out = data;
    return 0;
}
static void *fake_derived_storage(void *o) {
    return CFDataGetMutableBytePtr((CFMutableDataRef)o);
}
static const void *fake_device_class_id(void) { return (const void *)1; }
static const void *fake_stream_class_id(void) { return (const void *)2; }

static void *fake_dlopen(const char *p, int m) { (void)p; (void)m; return (void *)1; }
static void *fake_dlsym(void *h, const char *sym) {
    (void)h;
    if (!strcmp(sym, "CMDerivedObjectCreate")) return (void *)fake_derived_create;
    if (!strcmp(sym, "CMBaseObjectGetDerivedStorage")) return (void *)fake_derived_storage;
    if (!strcmp(sym, "FigCaptureDeviceGetClassID")) return (void *)fake_device_class_id;
    if (!strcmp(sym, "FigCaptureStreamGetClassID")) return (void *)fake_stream_class_id;
    if (!strcmp(sym, "kFigCapturePortType_BackFacingCamera")) return &k_back;
    if (!strcmp(sym, "kFigCapturePortType_FrontFacingSuperWideCamera")) return &k_front;
    if (!strcmp(sym, "kFigCaptureSampleBufferAttachmentKey_MetadataDictionary")) return &k_md_dict;
    for (size_t i = 0; i < sizeof(metadata_symbols) / sizeof(metadata_symbols[0]); i++) {
        if (!strcmp(sym, metadata_symbols[i].symbol)) return &metadata_symbols[i].value;
    }
    return NULL;
}

#define dlopen fake_dlopen
#define dlsym fake_dlsym
#define open fake_open
#define fstat fake_fstat
#define read fake_read
#define close fake_close
#include "camera_device.c"
#undef dlopen
#undef dlsym
#undef open
#undef fstat
#undef read
#undef close

int main(void) {
    init_profile();
    assert(find_functions());
    struct annibale_camera_profile prof;
    memcpy(&prof, profile_bytes, sizeof(prof));
    CMBaseObjectRef front = stream_create(kCFAllocatorDefault, &cameras[1], port_front, &prof, -1);
    assert(front != NULL);

    /* 1. FaceDetectionEnabled is ReadWrite Boolean: defaults to false, round-trips true & numeric 1/0. */
    CFTypeRef val = NULL;
    assert(stream_copy_property(front, CFSTR("FaceDetectionEnabled"), NULL, &val) == 0);
    assert(val == kCFBooleanFalse);
    CFRelease(val);

    assert(stream_set_property(front, CFSTR("FaceDetectionEnabled"), kCFBooleanTrue) == 0);
    assert(stream_copy_property(front, CFSTR("FaceDetectionEnabled"), NULL, &val) == 0);
    assert(val == kCFBooleanTrue);
    CFRelease(val);

    int32_t zero = 0;
    CFNumberRef cf_zero = CFNumberCreate(NULL, kCFNumberSInt32Type, &zero);
    assert(stream_set_property(front, CFSTR("FaceDetectionEnabled"), cf_zero) == 0);
    CFRelease(cf_zero);
    assert(stream_copy_property(front, CFSTR("FaceDetectionEnabled"), NULL, &val) == 0);
    assert(val == kCFBooleanFalse);
    CFRelease(val);

    /* 2. FaceDetectionConfiguration round-trips cleanly. */
    CFMutableDictionaryRef cfg = (CFMutableDictionaryRef)new_dict();
    put(cfg, "MaxFaces", number_i32(4));
    assert(stream_set_property(front, CFSTR("FaceDetectionConfiguration"), cfg) == 0);
    CFRelease(cfg);
    CFDictionaryRef got_cfg = NULL;
    assert(stream_copy_property(front, CFSTR("FaceDetectionConfiguration"), NULL, &got_cfg) == 0 && got_cfg != NULL);
    assert(CFDictionaryContainsKey(got_cfg, CFSTR("MaxFaces")));
    CFRelease(got_cfg);

    /* 3. frame_metadata attaches empty FacesArray only when face_enabled == true. */
    struct isp isp_state;
    memset(&isp_state, 0, sizeof(isp_state));
    isp_state.digital = 1.0f;
    isp_state.zoom = 1.0f;
    struct annibale_camera_frame f = {
        .time = 1000, .exposure_lines = 500, .line_ns = 10000,
        .gain = 64, .gain_unity = 64, .frame_lines = 3333,
    };
    CFDictionaryRef m_off = frame_metadata_with_faces(&isp_state, &f, k_front, -1, false, false, 0, 0, false);
    assert(m_off != NULL && !CFDictionaryContainsKey(m_off, CFSTR("FacesArray")));
    CFRelease(m_off);

    CFDictionaryRef m_on = frame_metadata_with_faces(&isp_state, &f, k_front, -1, false, false, 0, 0, true);
    assert(m_on != NULL && CFDictionaryContainsKey(m_on, CFSTR("FacesArray")));
    CFArrayRef faces = CFDictionaryGetValue(m_on, CFSTR("FacesArray"));
    assert(faces != NULL && CFGetTypeID(faces) == CFArrayGetTypeID() && CFArrayGetCount(faces) == 0);
    CFRelease(m_on);

    CFRelease(front);
    puts("PASS: camera stream FaceDetectionEnabled, FaceDetectionConfiguration, and FacesArray metadata verified");
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory(prefix="cam-face-props-") as td:
        src = Path(td) / "test.c"
        exe = Path(td) / "test"
        src.write_text(HARNESS, encoding="utf-8")
        subprocess.run([
            "clang", "-O1", "-Wall", "-Wextra", "-fblocks",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{SERVICES_DIR}", f"-I{TESTS_DIR}",
            str(src),
            str(SERVICES_DIR / "camera_isp.c"),
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "IOSurface",
            "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
