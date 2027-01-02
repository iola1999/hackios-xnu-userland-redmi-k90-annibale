#ifndef ANNIBALE_INPUT26_MOTION_FUSION_H
#define ANNIBALE_INPUT26_MOTION_FUSION_H

#include <stdbool.h>
#include <stdint.h>

struct input26_spu_motion_report {
	uint8_t bytes[52];
};

struct input26_spu9_motion_report {
	uint8_t bytes[100];
};

struct input26_motion_fusion {
	float qx;
	float qy;
	float qz;
	float qw;
	float bias_x;
	float bias_y;
	float bias_z;
	float gravity_x;
	float gravity_y;
	float gravity_z;
	float raw_mag[3];
	float mag_bias[3];
	uint64_t last_gyro_time_ns;
	uint64_t sequence;
	uint8_t mag_accuracy;
	bool have_gravity;
	bool have_mag;
	bool seeded;
	bool yaw_seeded;
};

void input26_motion_fusion_reset(struct input26_motion_fusion *state);
bool input26_motion_fusion_feed_accel(struct input26_motion_fusion *state,
    const int32_t accel_milli_mps2[3]);
void input26_motion_fusion_feed_mag(struct input26_motion_fusion *state,
    const float raw_mag_ut[3], const float mag_bias_ut[3], uint8_t spu_mag_accuracy);
bool input26_motion_fusion_feed_gyro(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns,
    struct input26_spu_motion_report *report);
bool input26_motion_fusion_feed_gyro_spu9(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns,
    struct input26_spu9_motion_report *report);

#endif
