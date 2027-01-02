#include "input26_motion_fusion.h"

#include <math.h>
#include <string.h>

_Static_assert(sizeof(struct input26_spu_motion_report) == 52,
    "CLSensorFusionServiceSPU type-3 report must be 52 bytes");
_Static_assert(sizeof(struct input26_spu9_motion_report) == 100,
    "CLSensorFusionService9AxisSPU type-2 report must be 100 bytes");

#define SPU_REPORT_TYPE_9AXIS         2
#define SPU_REPORT_TYPE_6AXIS         3
#define SPU_REPORT_STATUS_INITIALIZED 0x0100
#define SPU_RAD_TO_DEG                57.29577951308232f

static float
clampf(float value, float low, float high)
{
	if (value < low) {
		return low;
	}
	if (value > high) {
		return high;
	}
	return value;
}

static void
normalize_quaternion(struct input26_motion_fusion *state)
{
	float norm = sqrtf(state->qx * state->qx + state->qy * state->qy +
	    state->qz * state->qz + state->qw * state->qw);
	if (!(norm > 1.0e-6f) || !isfinite(norm)) {
		state->qx = 0.0f;
		state->qy = 0.0f;
		state->qz = 0.0f;
		state->qw = 1.0f;
		return;
	}
	float scale = 1.0f / norm;
	state->qx *= scale;
	state->qy *= scale;
	state->qz *= scale;
	state->qw *= scale;
}

static void
gravity_from_quaternion(const struct input26_motion_fusion *state,
    float gravity[3])
{
	float qx = state->qx;
	float qy = state->qy;
	float qz = state->qz;
	float qw = state->qw;

	gravity[0] = 2.0f * (qy * qw - qx * qz);
	gravity[1] = -2.0f * (qx * qw + qy * qz);
	gravity[2] = 2.0f * (qx * qx + qy * qy) - 1.0f;
}

/* Row 0 of R_body_to_ref: reference +X (Magnetic North in 9-axis mode) expressed in body frame. */
static void
north_from_quaternion(const struct input26_motion_fusion *state,
    float north[3])
{
	float qx = state->qx;
	float qy = state->qy;
	float qz = state->qz;
	float qw = state->qw;

	north[0] = 1.0f - 2.0f * (qy * qy + qz * qz);
	north[1] = 2.0f * (qx * qy - qz * qw);
	north[2] = 2.0f * (qx * qz + qy * qw);
}

/* Row 1 of R_body_to_ref: reference +Y (Magnetic West in 9-axis mode) expressed in body frame. */
static void
west_from_quaternion(const struct input26_motion_fusion *state,
    float west[3])
{
	float qx = state->qx;
	float qy = state->qy;
	float qz = state->qz;
	float qw = state->qw;

	west[0] = 2.0f * (qx * qy + qz * qw);
	west[1] = 1.0f - 2.0f * (qx * qx + qz * qz);
	west[2] = 2.0f * (qy * qz - qx * qw);
}

static bool
measured_horizontal_north(const struct input26_motion_fusion *state,
    const float up[3], float north_out[3])
{
	float mcal[3], dot_mu, mh[3], norm2;

	if (!state->have_mag || state->mag_accuracy == 0) {
		return false;
	}
	for (unsigned i = 0; i < 3; i++) {
		mcal[i] = state->raw_mag[i] - state->mag_bias[i];
	}
	dot_mu = mcal[0] * up[0] + mcal[1] * up[1] + mcal[2] * up[2];
	for (unsigned i = 0; i < 3; i++) {
		mh[i] = mcal[i] - dot_mu * up[i];
	}
	norm2 = mh[0] * mh[0] + mh[1] * mh[1] + mh[2] * mh[2];
	if (!isfinite(norm2) || norm2 < 9.0f || norm2 > 40000.0f) {
		return false;
	}
	float inv = 1.0f / sqrtf(norm2);
	north_out[0] = mh[0] * inv;
	north_out[1] = mh[1] * inv;
	north_out[2] = mh[2] * inv;
	return true;
}

/* Align reference +X directly with horizontal Magnetic North around vertical Up. */
static void
seed_yaw_if_ready(struct input26_motion_fusion *state)
{
	float gravity[3], up[3], nm[3], np[3], cross[3];

	if (!state->seeded || state->yaw_seeded) {
		return;
	}
	gravity_from_quaternion(state, gravity);
	up[0] = -gravity[0];
	up[1] = -gravity[1];
	up[2] = -gravity[2];
	if (!measured_horizontal_north(state, up, nm)) {
		return;
	}
	north_from_quaternion(state, np);
	cross[0] = nm[1] * np[2] - nm[2] * np[1];
	cross[1] = nm[2] * np[0] - nm[0] * np[2];
	cross[2] = nm[0] * np[1] - nm[1] * np[0];
	float sin_d = up[0] * cross[0] + up[1] * cross[1] + up[2] * cross[2];
	float cos_d = np[0] * nm[0] + np[1] * nm[1] + np[2] * nm[2];
	float half = 0.5f * atan2f(sin_d, cos_d);
	float sh = sinf(half);
	float ch = cosf(half);
	float dx = up[0] * sh, dy = up[1] * sh, dz = up[2] * sh;
	float qx = state->qw * dx + state->qx * ch + state->qy * dz - state->qz * dy;
	float qy = state->qw * dy - state->qx * dz + state->qy * ch + state->qz * dx;
	float qz = state->qw * dz + state->qx * dy - state->qy * dx + state->qz * ch;
	float qw = state->qw * ch - state->qx * dx - state->qy * dy - state->qz * dz;
	state->qx = qx;
	state->qy = qy;
	state->qz = qz;
	state->qw = qw;
	normalize_quaternion(state);
	state->yaw_seeded = true;
}

static void
seed_attitude(struct input26_motion_fusion *state, float norm)
{
	float inverse = 1.0f / norm;
	float ux = state->gravity_x * inverse;
	float uy = state->gravity_y * inverse;
	float uz = state->gravity_z * inverse;
	float w = 1.0f - uz;

	if (w < 1.0e-4f) {
		state->qx = 1.0f;
		state->qy = 0.0f;
		state->qz = 0.0f;
		state->qw = 0.0f;
	} else {
		state->qx = -uy;
		state->qy = ux;
		state->qz = 0.0f;
		state->qw = w;
	}
	normalize_quaternion(state);
	state->seeded = true;
}

void
input26_motion_fusion_reset(struct input26_motion_fusion *state)
{
	memset(state, 0, sizeof(*state));
	state->qw = 1.0f;
}

bool
input26_motion_fusion_feed_accel(struct input26_motion_fusion *state,
    const int32_t accel_milli_mps2[3])
{
	float gravity[3];
	float norm2;

	for (unsigned i = 0; i < 3; i++) {
		gravity[i] = -(float)accel_milli_mps2[i] / 1000.0f / 9.80665f;
	}
	norm2 = gravity[0] * gravity[0] + gravity[1] * gravity[1] + gravity[2] * gravity[2];
	if (!isfinite(norm2) || norm2 < 0.25f || norm2 > 4.0f) {
		return false;
	}
	state->gravity_x = gravity[0];
	state->gravity_y = gravity[1];
	state->gravity_z = gravity[2];
	state->have_gravity = true;
	if (!state->seeded) {
		seed_attitude(state, sqrtf(norm2));
	}
	return true;
}

void
input26_motion_fusion_feed_mag(struct input26_motion_fusion *state,
    const float raw_mag_ut[3], const float mag_bias_ut[3], uint8_t spu_mag_accuracy)
{
	if (state == NULL || raw_mag_ut == NULL || mag_bias_ut == NULL) {
		return;
	}
	for (unsigned i = 0; i < 3; i++) {
		if (!isfinite(raw_mag_ut[i]) || !isfinite(mag_bias_ut[i])) {
			return;
		}
	}
	for (unsigned i = 0; i < 3; i++) {
		state->raw_mag[i] = raw_mag_ut[i];
		state->mag_bias[i] = mag_bias_ut[i];
	}
	if (spu_mag_accuracy == 0) {
		state->mag_accuracy = 0;
		state->have_mag = false;
		state->yaw_seeded = false;
		return;
	}
	state->mag_accuracy = spu_mag_accuracy <= 6u ? spu_mag_accuracy : 6u;
	state->have_mag = true;
}

static bool
motion_fusion_step_gyro(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns, bool use_mag,
    float rate_out[3], float gravity_predicted[3])
{
	float omega[3];
	float gravity_measured[3];
	float measured_norm = 0.0f;
	float dt = 0.0f;

	if (!state->seeded) {
		return false;
	}
	if (use_mag) {
		seed_yaw_if_ready(state);
	}
	for (unsigned i = 0; i < 3; i++) {
		rate_out[i] = (float)gyro_milli_rad_s[i] / 1000.0f;
	}
	if (state->last_gyro_time_ns != 0 && timestamp_ns > state->last_gyro_time_ns) {
		dt = (float)((double)(timestamp_ns - state->last_gyro_time_ns) * 1.0e-9);
		dt = clampf(dt, 0.001f, 0.25f);
	}
	state->last_gyro_time_ns = timestamp_ns;

	gravity_from_quaternion(state, gravity_predicted);
	omega[0] = rate_out[0] - state->bias_x;
	omega[1] = rate_out[1] - state->bias_y;
	omega[2] = rate_out[2] - state->bias_z;
	if (state->have_gravity && dt > 0.0f) {
		gravity_measured[0] = state->gravity_x;
		gravity_measured[1] = state->gravity_y;
		gravity_measured[2] = state->gravity_z;
		measured_norm = sqrtf(gravity_measured[0] * gravity_measured[0] +
		    gravity_measured[1] * gravity_measured[1] +
		    gravity_measured[2] * gravity_measured[2]);
	}
	if (measured_norm > 0.0f && fabsf(measured_norm - 1.0f) < 0.15f) {
		float error[3];
		float inverse = 1.0f / measured_norm;
		for (unsigned i = 0; i < 3; i++) {
			gravity_measured[i] *= inverse;
		}
		error[0] = gravity_measured[1] * gravity_predicted[2] -
		    gravity_measured[2] * gravity_predicted[1];
		error[1] = gravity_measured[2] * gravity_predicted[0] -
		    gravity_measured[0] * gravity_predicted[2];
		error[2] = gravity_measured[0] * gravity_predicted[1] -
		    gravity_measured[1] * gravity_predicted[0];
		state->bias_x = clampf(state->bias_x - 0.02f * error[0] * dt, -0.1f, 0.1f);
		state->bias_y = clampf(state->bias_y - 0.02f * error[1] * dt, -0.1f, 0.1f);
		state->bias_z = clampf(state->bias_z - 0.02f * error[2] * dt, -0.1f, 0.1f);
		omega[0] += error[0];
		omega[1] += error[1];
		omega[2] += error[2];
	}
	if (use_mag && state->yaw_seeded && dt > 0.0f) {
		float up[3] = { -gravity_predicted[0], -gravity_predicted[1], -gravity_predicted[2] };
		float nm[3], np[3], cross[3];
		if (measured_horizontal_north(state, up, nm)) {
			north_from_quaternion(state, np);
			cross[0] = nm[1] * np[2] - nm[2] * np[1];
			cross[1] = nm[2] * np[0] - nm[0] * np[2];
			cross[2] = nm[0] * np[1] - nm[1] * np[0];
			float yaw_err = 1.5f * (up[0] * cross[0] + up[1] * cross[1] + up[2] * cross[2]);
			omega[0] += yaw_err * up[0];
			omega[1] += yaw_err * up[1];
			omega[2] += yaw_err * up[2];
		}
	}
	if (dt > 0.0f) {
		float half_dt = 0.5f * dt;
		float qx = state->qx + half_dt * (state->qw * omega[0] +
		    state->qy * omega[2] - state->qz * omega[1]);
		float qy = state->qy + half_dt * (state->qw * omega[1] +
		    state->qz * omega[0] - state->qx * omega[2]);
		float qz = state->qz + half_dt * (state->qw * omega[2] +
		    state->qx * omega[1] - state->qy * omega[0]);
		float qw = state->qw - half_dt * (state->qx * omega[0] +
		    state->qy * omega[1] + state->qz * omega[2]);
		state->qx = qx;
		state->qy = qy;
		state->qz = qz;
		state->qw = qw;
		normalize_quaternion(state);
	}
	gravity_from_quaternion(state, gravity_predicted);
	return true;
}

bool
input26_motion_fusion_feed_gyro(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns,
    struct input26_spu_motion_report *report)
{
	float rate[3], gravity_predicted[3];

	if (!motion_fusion_step_gyro(state, gyro_milli_rad_s, timestamp_ns, false,
	    rate, gravity_predicted)) {
		return false;
	}

	struct {
		uint8_t type;
		uint16_t status;
		uint8_t reserved;
		uint64_t client_id;
		float qx;
		float qy;
		float qz;
		float qw;
		float rate_x;
		float rate_y;
		float rate_z;
		float accel_x;
		float accel_y;
		float accel_z;
	} __attribute__((packed)) packet;

	memset(&packet, 0, sizeof(packet));
	packet.type = SPU_REPORT_TYPE_6AXIS;
	packet.status = SPU_REPORT_STATUS_INITIALIZED;
	packet.client_id = ++state->sequence;
	packet.qx = state->qx;
	packet.qy = state->qy;
	packet.qz = state->qz;
	packet.qw = state->qw;
	packet.rate_x = rate[0] - state->bias_x;
	packet.rate_y = rate[1] - state->bias_y;
	packet.rate_z = rate[2] - state->bias_z;
	if (state->have_gravity) {
		packet.accel_x = state->gravity_x - gravity_predicted[0];
		packet.accel_y = state->gravity_y - gravity_predicted[1];
		packet.accel_z = state->gravity_z - gravity_predicted[2];
	}
	_Static_assert(sizeof(packet) == sizeof(report->bytes),
	    "local SPU report layout must match public report");
	memcpy(report->bytes, &packet, sizeof(packet));
	return true;
}

static float
compute_portrait_heading_deg(const struct input26_motion_fusion *state)
{
	float north[3], west[3];

	north_from_quaternion(state, north);
	west_from_quaternion(state, west);
	/*
	 * In portrait orientation across flat, tilted, and vertical pitches, +X_body points
	 * right (90 deg clockwise of forward heading), giving forward (North, East) = (-west[0], -north[0]).
	 * Fall back to +Y_body (north[1], -west[1]) only when rolled onto the lateral edge.
	 */
	float fn = -west[0];
	float fe = -north[0];
	if (fn * fn + fe * fe < 1.0e-4f) {
		fn = north[1];
		fe = -west[1];
	}
	if (fn * fn + fe * fe < 1.0e-8f) {
		return 0.0f;
	}
	float deg = atan2f(fe, fn) * SPU_RAD_TO_DEG;
	if (deg < 0.0f) {
		deg += 360.0f;
	}
	if (deg >= 360.0f) {
		deg -= 360.0f;
	}
	return deg;
}

static float
base_heading_accuracy_for_spu(uint8_t mag_accuracy)
{
	if (mag_accuracy >= 5u) {
		return 10.0f;
	}
	if (mag_accuracy >= 3u) {
		return 20.0f;
	}
	if (mag_accuracy >= 1u) {
		return 35.0f;
	}
	return -1.0f;
}

bool
input26_motion_fusion_feed_gyro_spu9(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns,
    struct input26_spu9_motion_report *report)
{
	float rate[3], gravity_predicted[3];

	if (!motion_fusion_step_gyro(state, gyro_milli_rad_s, timestamp_ns, true,
	    rate, gravity_predicted)) {
		return false;
	}

	struct {
		uint8_t type;
		uint8_t mag_accuracy;
		uint16_t status;
		uint64_t client_id;
		uint32_t reserved;
		float raw_mag[3];
		float qx;
		float qy;
		float qz;
		float qw;
		float rate_x;
		float rate_y;
		float rate_z;
		float accel_x;
		float accel_y;
		float accel_z;
		float heading;
		float heading_accuracy;
		float mag_bias[3];
		float mag_bias_var[3];
	} __attribute__((packed)) packet;

	memset(&packet, 0, sizeof(packet));
	packet.type = SPU_REPORT_TYPE_9AXIS;
	packet.mag_accuracy = state->yaw_seeded ? state->mag_accuracy : 0u;
	packet.status = SPU_REPORT_STATUS_INITIALIZED;
	packet.client_id = ++state->sequence;
	for (unsigned i = 0; i < 3; i++) {
		packet.raw_mag[i] = state->raw_mag[i];
		packet.mag_bias[i] = state->mag_bias[i];
		packet.mag_bias_var[i] = packet.mag_accuracy != 0u ? 1.0f : 25.0f;
	}
	packet.qx = state->qx;
	packet.qy = state->qy;
	packet.qz = state->qz;
	packet.qw = state->qw;
	packet.rate_x = rate[0] - state->bias_x;
	packet.rate_y = rate[1] - state->bias_y;
	packet.rate_z = rate[2] - state->bias_z;
	if (state->have_gravity) {
		packet.accel_x = state->gravity_x - gravity_predicted[0];
		packet.accel_y = state->gravity_y - gravity_predicted[1];
		packet.accel_z = state->gravity_z - gravity_predicted[2];
	}
	if (packet.mag_accuracy != 0u) {
		packet.heading = compute_portrait_heading_deg(state);
		packet.heading_accuracy = base_heading_accuracy_for_spu(packet.mag_accuracy);
	} else {
		packet.heading = -1.0f;
		packet.heading_accuracy = -1.0f;
	}
	_Static_assert(sizeof(packet) == sizeof(report->bytes),
	    "local 9-axis SPU report layout must match public report");
	memcpy(report->bytes, &packet, sizeof(packet));
	return true;
}
