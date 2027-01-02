#!/usr/bin/env python3
"""Check input26 motion ReportInterval state and dispatch gating on Darwin."""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: requires Darwin CoreFoundation and IOKit")
    sys.exit(77)

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services"
CHECK = r'''
#include <assert.h>
#include <math.h>
#include <stdatomic.h>
#include <unistd.h>

#define main input26_main
#include "input26_service.c"
#undef main

int
main(void)
{
	struct service svc = {
		.properties = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks),
		.sensor_event_type = HID_EVENT_TYPE_ACCEL,
	};
	int interval = 20000;
	CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &interval);
	assert(svc.properties && number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 20000);
	CFRelease(number);
	interval = 0;
	number = CFNumberCreate(NULL, kCFNumberIntType, &interval);
	assert(number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 0);
	CFRelease(number);
	number = CFNumberCreate(NULL, kCFNumberDoubleType, &(double){ 50000.0 });
	assert(number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 50000);
	CFRelease(number);
	CFStringRef wrong_type = CFSTR("not-a-number");
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), wrong_type));
	assert(atomic_load(&motion_report_interval_us[0]) == 50000);
	CFDictionaryRef shake = (CFDictionaryRef)CFSTR("shake-value");
	assert(service_set_property(NULL, &svc, NULL, CFSTR("Shake"), shake));
	assert(service_set_property(NULL, &svc, NULL, CFSTR("BatchInterval"),
	    (CFNumberRef)CFSTR("bad-number")));
	assert(CFDictionaryGetCount(svc.properties) == 0);
	assert(CFDictionaryGetCount(svc.dynamic_properties) == 3);
	CFTypeRef copied = service_copy_property(NULL, &svc, NULL, CFSTR("Shake"));
	assert(copied == (CFTypeRef)shake);
	CFRelease(copied);
	assert(motion_index(HID_EVENT_TYPE_ACCEL) == 0);
	assert(motion_index(HID_EVENT_TYPE_GYRO) == 1);
	assert(motion_index(HID_EVENT_TYPE_ALS) == -1);
	CFRelease(svc.dynamic_properties);
	CFRelease(svc.properties);

	struct service motion_service = { .sensor_event_type = HID_EVENT_TYPE_ACCEL };
	assert(!service_copy_event(NULL, &motion_service, NULL, HID_EVENT_TYPE_ACCEL, NULL, 0));
	cached_accel.sample.received_at = 123;
	cached_accel.sample.xyz_milli[0] = 9807;
	cached_accel.sample.xyz_milli[1] = 0;
	cached_accel.sample.xyz_milli[2] = 0;
	cached_accel_valid = true;
	IOHIDEventRef event = service_copy_event(NULL, &motion_service, NULL,
	    HID_EVENT_TYPE_ACCEL, NULL, 0);
	assert(event != NULL);
	CFRelease(event);
	cached_accel_valid = false;
	assert(!service_copy_event(NULL, &motion_service, NULL, HID_EVENT_TYPE_ACCEL, NULL, 0));

	atomic_store(&motion_report_interval_us[0], 0);
	atomic_store(&motion_report_interval_us[1], 0);
	assert(!motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(!motion_dispatch_due(HID_EVENT_TYPE_GYRO));

	atomic_store(&motion_report_interval_us[0], -1);
	atomic_store(&motion_report_interval_us[1], -1);
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(motion_dispatch_due(HID_EVENT_TYPE_GYRO));

	atomic_store(&motion_report_interval_us[0], 50000);
	motion_last_dispatch_us[0] = 0;
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(!motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	usleep(60000);
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));

	struct input26_motion_fusion fusion;
	struct input26_spu_motion_report report;
	const int32_t upright[3] = { 0, 9810, 0 };
	const int32_t still[3] = { 0, 0, 0 };
	input26_motion_fusion_reset(&fusion);
	assert(input26_motion_fusion_feed_accel(&fusion, upright));
	assert(input26_motion_fusion_feed_gyro(&fusion, still, 1000000000ULL, &report));
	assert(report.bytes[0] == 3);
	assert(report.bytes[1] == 0 && report.bytes[2] == 1);
	float qx, qy, qz, qw, gx, gy, gz;
	memcpy(&qx, report.bytes + 12, sizeof(qx));
	memcpy(&qy, report.bytes + 16, sizeof(qy));
	memcpy(&qz, report.bytes + 20, sizeof(qz));
	memcpy(&qw, report.bytes + 24, sizeof(qw));
	assert(fabsf(qx - 0.70710678f) < 0.001f);
	assert(fabsf(qy) < 0.001f && fabsf(qz) < 0.001f);
	assert(fabsf(qw - 0.70710678f) < 0.001f);
	gx = 2.0f * (qy * qw - qx * qz);
	gy = -2.0f * (qx * qw + qy * qz);
	gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
	assert(fabsf(gx) < 0.001f && fabsf(gy + 1.0f) < 0.001f);
	assert(fabsf(gz) < 0.001f);
	memcpy(&gx, report.bytes + 40, sizeof(gx));
	memcpy(&gy, report.bytes + 44, sizeof(gy));
	memcpy(&gz, report.bytes + 48, sizeof(gz));
	assert(fabsf(gx) < 0.001f && fabsf(gy) < 0.001f);
	assert(fabsf(gz) < 0.001f);
	const int32_t flat[3] = { 0, 0, 9810 };
	const int32_t pitch_rate[3] = { 1571, 0, 0 };
	const int32_t orientations[][4] = {
		{ 9807, 0, 0, 3 },
		{ -9807, 0, 0, 4 },
		{ 0, 9807, 0, 1 },
		{ 0, -9807, 0, 2 },
		{ 0, 0, 9807, 5 },
		{ 0, 0, -9807, 6 },
	};
	for (unsigned i = 0; i < sizeof(orientations) / sizeof(orientations[0]); i++) {
		struct annibale_motion_snapshot_v2 orientation_sample = { 0 };
		for (unsigned axis = 0; axis < 3; axis++) {
			orientation_sample.sample.xyz_milli[axis] = orientations[i][axis];
		}
		assert(orientation_from_accel(&orientation_sample) == orientations[i][3]);
	}
	input26_motion_fusion_reset(&fusion);
	assert(input26_motion_fusion_feed_accel(&fusion, flat));
	fusion.have_gravity = false;
	assert(input26_motion_fusion_feed_gyro(&fusion, pitch_rate, 1000000000ULL, &report));
	for (unsigned step = 1; step <= 100; step++) {
		assert(input26_motion_fusion_feed_gyro(&fusion, pitch_rate,
		    1000000000ULL + (uint64_t)step * 10000000ULL, &report));
	}
	memcpy(&qx, report.bytes + 12, sizeof(qx));
	memcpy(&qy, report.bytes + 16, sizeof(qy));
	memcpy(&qz, report.bytes + 20, sizeof(qz));
	memcpy(&qw, report.bytes + 24, sizeof(qw));
	gx = 2.0f * (qy * qw - qx * qz);
	gy = -2.0f * (qx * qw + qy * qz);
	gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
	assert(fabsf(fabsf(gx)) < 0.002f);
	assert(fabsf(gy + 1.0f) < 0.002f);
	assert(fabsf(fabsf(gz)) < 0.002f);

	/* 9-axis SPU (0xff0c / usage 4) ReportInterval wiring and 100-byte type=2 report layout. */
	struct service spu9_svc = {
		.properties = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks),
		.spu_usage = 4,
	};
	int spu9_iv = 20000;
	CFNumberRef spu9_num = CFNumberCreate(NULL, kCFNumberIntType, &spu9_iv);
	assert(spu9_svc.properties && spu9_num);
	assert(atomic_load(&spu9_report_interval_us) == 0);
	assert(service_set_property(NULL, &spu9_svc, NULL, CFSTR("ReportInterval"), spu9_num));
	assert(atomic_load(&spu9_report_interval_us) == 20000);
	CFRelease(spu9_num);
	CFRelease(spu9_svc.dynamic_properties);
	CFRelease(spu9_svc.properties);

	struct input26_motion_fusion fusion9;
	struct input26_spu9_motion_report report9;
	const float mag_bias[3] = { 80.0f, -60.0f, 40.0f };
	/* Uncalibrated (mag_accuracy == 0): heading = -1.0f, headingAccuracy = -1.0f. */
	input26_motion_fusion_reset(&fusion9);
	assert(input26_motion_fusion_feed_accel(&fusion9, flat));
	const float raw_uncal[3] = { 80.0f, -12.0f, 5.0f };
	input26_motion_fusion_feed_mag(&fusion9, raw_uncal, mag_bias, 0);
	assert(input26_motion_fusion_feed_gyro_spu9(&fusion9, still, 1000000000ULL, &report9));
	assert(report9.bytes[0] == 2 && report9.bytes[1] == 0);
	assert(report9.bytes[2] == 0 && report9.bytes[3] == 1);
	float hdg = 0.0f, hdg_acc = 0.0f;
	memcpy(&hdg, report9.bytes + 0x44, sizeof(hdg));
	memcpy(&hdg_acc, report9.bytes + 0x48, sizeof(hdg_acc));
	assert(hdg == -1.0f && hdg_acc == -1.0f);

	/* Cardinal compass headings when flat screen-up (+Z = Up, +Y = top of phone) with dip -35 uT:
	 *   North (0 deg):   M_cal = (0, +35, -35)
	 *   East  (90 deg):  M_cal = (-35, 0, -35)
	 *   South (180 deg): M_cal = (0, -35, -35)
	 *   West  (270 deg): M_cal = (+35, 0, -35)
	 */
	const struct {
		float mcal[3];
		float expect_deg;
		float expect_north_body[3];
	} cardinals[4] = {
		{ {   0.0f,  35.0f, -35.0f },   0.0f, {  0.0f,  1.0f, 0.0f } },
		{ { -35.0f,   0.0f, -35.0f },  90.0f, { -1.0f,  0.0f, 0.0f } },
		{ {   0.0f, -35.0f, -35.0f }, 180.0f, {  0.0f, -1.0f, 0.0f } },
		{ {  35.0f,   0.0f, -35.0f }, 270.0f, {  1.0f,  0.0f, 0.0f } },
	};
	for (unsigned c = 0; c < 4u; c++) {
		float raw_c[3] = {
			cardinals[c].mcal[0] + mag_bias[0],
			cardinals[c].mcal[1] + mag_bias[1],
			cardinals[c].mcal[2] + mag_bias[2],
		};
		input26_motion_fusion_reset(&fusion9);
		assert(input26_motion_fusion_feed_accel(&fusion9, flat));
		input26_motion_fusion_feed_mag(&fusion9, raw_c, mag_bias, 6u);
		assert(input26_motion_fusion_feed_gyro_spu9(&fusion9, still, 2000000000ULL, &report9));
		assert(report9.bytes[0] == 2 && report9.bytes[1] == 6u);
		float rmag[3], rbias[3];
		memcpy(rmag, report9.bytes + 0x10, sizeof(rmag));
		memcpy(&qx, report9.bytes + 0x1c, sizeof(qx));
		memcpy(&qy, report9.bytes + 0x20, sizeof(qy));
		memcpy(&qz, report9.bytes + 0x24, sizeof(qz));
		memcpy(&qw, report9.bytes + 0x28, sizeof(qw));
		memcpy(&hdg, report9.bytes + 0x44, sizeof(hdg));
		memcpy(&hdg_acc, report9.bytes + 0x48, sizeof(hdg_acc));
		memcpy(rbias, report9.bytes + 0x4c, sizeof(rbias));
		for (unsigned k = 0; k < 3u; k++) {
			assert(fabsf((rmag[k] - rbias[k]) - cardinals[c].mcal[k]) < 0.01f);
		}
		float err_deg = fabsf(hdg - cardinals[c].expect_deg);
		if (err_deg > 180.0f) err_deg = 360.0f - err_deg;
		assert(err_deg < 0.1f);
		assert(fabsf(hdg_acc - 10.0f) < 0.01f);
		/* Verify CoreMotion XMagneticNorthZVertical quaternion: gravity=(0,0,-1), Row0=North_body. */
		gx = 2.0f * (qy * qw - qx * qz);
		gy = -2.0f * (qx * qw + qy * qz);
		gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
		assert(fabsf(gx) < 0.001f && fabsf(gy) < 0.001f && fabsf(gz + 1.0f) < 0.001f);
		float nx = 1.0f - 2.0f * (qy * qy + qz * qz);
		float ny = 2.0f * (qx * qy - qz * qw);
		float nz = 2.0f * (qx * qz + qy * qw);
		assert(fabsf(nx - cardinals[c].expect_north_body[0]) < 0.001f);
		assert(fabsf(ny - cardinals[c].expect_north_body[1]) < 0.001f);
		assert(fabsf(nz - cardinals[c].expect_north_body[2]) < 0.001f);
	}

	/* Tilt compensation: upright portrait (+Y = Up, -Z = forward facing East -> North = -X_body). */
	{
		const float raw_upright_east[3] = { -35.0f + mag_bias[0], -35.0f + mag_bias[1], mag_bias[2] };
		input26_motion_fusion_reset(&fusion9);
		assert(input26_motion_fusion_feed_accel(&fusion9, upright));
		input26_motion_fusion_feed_mag(&fusion9, raw_upright_east, mag_bias, 4u);
		assert(input26_motion_fusion_feed_gyro_spu9(&fusion9, still, 3000000000ULL, &report9));
		memcpy(&hdg, report9.bytes + 0x44, sizeof(hdg));
		memcpy(&hdg_acc, report9.bytes + 0x48, sizeof(hdg_acc));
		assert(fabsf(hdg - 90.0f) < 0.1f);
		assert(fabsf(hdg_acc - 20.0f) < 0.01f);
	}
	return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="input26-motion-") as tmp:
    src = Path(tmp) / "check.c"
    exe = src.with_suffix("")
    src.write_text(CHECK)
    subprocess.run(["cc", "-Os", "-fblocks", "-I", str(SOURCE), "-Wl,-dead_strip",
                    "-Wl,-undefined,dynamic_lookup", "-framework", "CoreFoundation",
                    "-framework", "IOKit", str(SOURCE / "input26_motion_fusion.c"),
                    str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=10)
print("PASS: input26 motion ReportInterval gating")
