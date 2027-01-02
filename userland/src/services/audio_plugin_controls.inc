/*
 * Built-in speaker and receiver volume/mute controls, VPIO reference loopback, and dual-output
 * route arbitration for AnnibaleAudio.driver (included by audio_plugin.c).
 *
 * CoreAudio's HALS_PlugInControl exposes mute controls returned in kAudioObjectPropertyControlList
 * via kAudioMuteControlClassID ('mute'), base class kAudioBooleanControlClassID ('togl'), and
 * kAudioBooleanControlPropertyValue ('bcvl'). OBJECT_RECEIVER supports main (0), built-in receiver
 * ('prec', element 3), and independent Hearing Aid Compliance ('phac', element 5), while keeping
 * non-receiver elements (1, 2, 4 'pspk') excluded.
 */

static Float32
scalar_to_db(Float32 scalar)
{
	if (isnan(scalar)) {
		return (Float32)(-VOLUME_RANGE_DB);
	}
	scalar = scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
	return (Float32)(-VOLUME_RANGE_DB * (1.0 - scalar));
}

static Float32
db_to_scalar(Float32 db)
{
	if (isnan(db)) {
		return 0.0f;
	}
	Float32 scalar = (Float32)(1.0 + db / VOLUME_RANGE_DB);

	return scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
}

static inline bool
audio_is_volume_control(AudioObjectID object)
{
	return object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME;
}

static inline bool
audio_is_mute_control(AudioObjectID object)
{
	return object == OBJECT_SPEAKER_MUTE || object == OBJECT_RECEIVER_MUTE;
}

static void
audio_volume_control_property(AudioObjectID object, UInt32 selector, struct value *v)
{
	bool receiver = object == OBJECT_RECEIVER_VOLUME;
	Float32 level = receiver ? receiver_volume : volume;

	switch (selector) {
	case kAudioObjectPropertyBaseClass:
		v->u.words[0] = kAudioLevelControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyClass:
		v->u.words[0] = kAudioVolumeControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwner:
		v->u.words[0] = receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwnedObjects:
		v->empty = true;
		break;
	case kAudioControlPropertyScope:
		v->u.words[0] = kAudioObjectPropertyScopeOutput;
		v->size = sizeof(UInt32);
		break;
	case kAudioControlPropertyElement:
		v->u.words[0] = 0;
		v->size = sizeof(UInt32);
		break;
	case kAudioLevelControlPropertyScalarValue:
		v->u.decimal = level;
		v->size = sizeof(Float32);
		break;
	case kAudioLevelControlPropertyDecibelValue:
		v->u.decimal = scalar_to_db(level);
		v->size = sizeof(Float32);
		break;
	case kAudioLevelControlPropertyDecibelRange:
		v->u.range.mMinimum = -VOLUME_RANGE_DB;
		v->u.range.mMaximum = 0;
		v->size = sizeof(AudioValueRange);
		break;
	case kAudioLevelControlPropertyConvertScalarToDecibels:
	case kAudioLevelControlPropertyConvertDecibelsToScalar:
		v->u.decimal = 0;       /* converts in place in get_property_data() */
		v->size = sizeof(Float32);
		break;
	}
}

static void
audio_mute_control_property(AudioObjectID object, UInt32 selector, struct value *v)
{
	bool receiver = object == OBJECT_RECEIVER_MUTE;
	UInt32 muted = receiver ? receiver_muted : speaker_muted;

	switch (selector) {
	case kAudioObjectPropertyBaseClass:
		v->u.words[0] = kAudioBooleanControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyClass:
		v->u.words[0] = kAudioMuteControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwner:
		v->u.words[0] = receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwnedObjects:
		v->empty = true;
		break;
	case kAudioControlPropertyScope:
		v->u.words[0] = kAudioObjectPropertyScopeOutput;
		v->size = sizeof(UInt32);
		break;
	case kAudioControlPropertyElement:
		v->u.words[0] = 0;
		v->size = sizeof(UInt32);
		break;
	case kAudioBooleanControlPropertyValue:
		v->u.words[0] = muted;
		v->size = sizeof(UInt32);
		break;
	}
}

static OSStatus
audio_set_volume_value(bool receiver, bool hac_elem, UInt32 selector, UInt32 size, const void *data)
{
	AudioObjectPropertyAddress changed[2] = {
		{ kAudioLevelControlPropertyScalarValue, kAudioObjectPropertyScopeGlobal, 0 },
		{ kAudioLevelControlPropertyDecibelValue, kAudioObjectPropertyScopeGlobal, 0 },
	};
	Float32 wanted;

	if (size != sizeof(Float32)) {
		return kAudioHardwareBadPropertySizeError;
	}
	wanted = *(const Float32 *)data;
	if (isnan(wanted)) {
		return kAudioHardwareIllegalOperationError;
	}
	wanted = (selector == kAudioLevelControlPropertyDecibelValue ||
	    selector == kAudioDevicePropertyVolumeDecibels) ? db_to_scalar(wanted) :
	    wanted < 0 ? 0 : wanted > 1 ? 1 : wanted;
	pthread_mutex_lock(&lock);
	Float32 *level = !receiver ? &volume : (hac_elem ? &hac_volume : &receiver_volume);
	bool did_change = *level != wanted;
	*level = wanted;
	volume_to_kernel(receiver ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER, did_change);
	pthread_mutex_unlock(&lock);
	if (did_change && host != NULL) {
		if (receiver && hac_elem) {
			AudioObjectPropertyAddress hac_changed[3] = {
				{ kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, HAC_ELEMENT },
				{ PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, HAC_ELEMENT },
				{ kAudioDevicePropertyVolumeDecibels, kAudioObjectPropertyScopeOutput, HAC_ELEMENT },
			};
			host->PropertiesChanged(host, OBJECT_RECEIVER, 3, hac_changed);
		} else {
			AudioObjectPropertyAddress dev_changed[6] = {
				{ kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 },
				{ PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, 0 },
				{ kAudioDevicePropertyVolumeDecibels, kAudioObjectPropertyScopeOutput, 0 },
				{ kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
				{ PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
				{ kAudioDevicePropertyVolumeDecibels, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
			};
			host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER_VOLUME : OBJECT_SPEAKER_VOLUME, 2, changed);
			host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER, receiver ? 6 : 3, dev_changed);
		}
	}
	return 0;
}

static OSStatus
audio_set_mute_value(bool receiver, bool hac_elem, UInt32 size, const void *data)
{
	AudioObjectPropertyAddress ctrl_changed = {
		kAudioBooleanControlPropertyValue, kAudioObjectPropertyScopeGlobal, 0
	};
	AudioObjectPropertyAddress mute_changed[2] = {
		{ kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, 0 },
		{ kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
	};
	UInt32 muted;

	if (size != sizeof(UInt32)) {
		return kAudioHardwareBadPropertySizeError;
	}
	muted = *(const UInt32 *)data != 0 ? 1u : 0u;
	pthread_mutex_lock(&lock);
	UInt32 *state = !receiver ? &speaker_muted : (hac_elem ? &hac_muted : &receiver_muted);
	bool did_change = *state != muted;
	*state = muted;
	volume_to_kernel(receiver ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER, did_change);
	pthread_mutex_unlock(&lock);
	if (did_change && host != NULL) {
		if (receiver && hac_elem) {
			AudioObjectPropertyAddress hac_mute = {
				kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, HAC_ELEMENT
			};
			host->PropertiesChanged(host, OBJECT_RECEIVER, 1, &hac_mute);
		} else {
			host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER_MUTE : OBJECT_SPEAKER_MUTE, 1, &ctrl_changed);
			host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER, receiver ? 2 : 1, mute_changed);
		}
	}
	return 0;
}

/* ---- VPIO reference loopback (OBJECT_SPEAKER_INPUT 'pstp') ----------------------------------- */

#define REF_RING_FRAMES         8192u
#define REF_RING_MASK           (REF_RING_FRAMES - 1u)

static int16_t ref_ring[REF_RING_FRAMES * ANNIBALE_AUDIO_CHANNELS];
static uint32_t ref_write_pos;
static uint32_t ref_read_pos;
static atomic_flag ref_lock = ATOMIC_FLAG_INIT;

static inline void
ref_lock_acquire(void)
{
	while (atomic_flag_test_and_set_explicit(&ref_lock, memory_order_acquire)) {
	}
}

static inline void
ref_lock_release(void)
{
	atomic_flag_clear_explicit(&ref_lock, memory_order_release);
}

static void
ref_loopback_reset(void)
{
	ref_lock_acquire();
	ref_read_pos = 0;
	ref_write_pos = 0;
	ref_lock_release();
}

static void
ref_loopback_write(const int16_t *pcm, UInt32 frames)
{
	const struct device *spk = device_of(OBJECT_SPEAKER);

	if (pcm == NULL || frames == 0 || spk == NULL ||
	    atomic_load_explicit(&spk->running, memory_order_acquire) == 0u ||
	    atomic_load_explicit(&inactive[OBJECT_SPEAKER_INPUT], memory_order_acquire)) {
		return;
	}
	if (frames > REF_RING_FRAMES) {
		pcm += (size_t)(frames - REF_RING_FRAMES) * ANNIBALE_AUDIO_CHANNELS;
		frames = REF_RING_FRAMES;
	}
	ref_lock_acquire();
	uint32_t w = ref_write_pos;
	uint32_t r = ref_read_pos;
	if (w - r > REF_RING_FRAMES - frames) {
		/* Evict the oldest unread frames so VPIO AEC always receives the freshest reference PCM. */
		ref_read_pos = w + frames - REF_RING_FRAMES;
	}
	for (uint32_t i = 0; i < frames; i++) {
		uint32_t idx = ((w + i) & REF_RING_MASK) * ANNIBALE_AUDIO_CHANNELS;
		ref_ring[idx] = pcm[i * ANNIBALE_AUDIO_CHANNELS];
		ref_ring[idx + 1] = pcm[i * ANNIBALE_AUDIO_CHANNELS + 1];
	}
	ref_write_pos = w + frames;
	ref_lock_release();
}

static void
ref_loopback_read(int16_t *dst, UInt32 frames)
{
	ref_lock_acquire();
	uint32_t r = ref_read_pos;
	uint32_t w = ref_write_pos;
	uint32_t avail = w - r;
	uint32_t take = avail < frames ? avail : frames;

	for (uint32_t i = 0; i < take; i++) {
		uint32_t idx = ((r + i) & REF_RING_MASK) * ANNIBALE_AUDIO_CHANNELS;
		dst[i * ANNIBALE_AUDIO_CHANNELS] = ref_ring[idx];
		dst[i * ANNIBALE_AUDIO_CHANNELS + 1] = ref_ring[idx + 1];
	}
	ref_read_pos = r + take;
	ref_lock_release();
	if (take < frames) {
		memset(dst + (size_t)take * ANNIBALE_AUDIO_CHANNELS, 0,
		    (size_t)(frames - take) * ANNIBALE_AUDIO_CHANNELS * sizeof(int16_t));
	}
}

/* ---- Dual-active-stream output route arbitration (Speaker vs Receiver) ----------------------- */

#define OUTPUT_HOLD_FRAMES      24000u  /* 500 ms signal hold at 48 kHz */
#define OUTPUT_SIGNAL_THRESHOLD 4

static _Atomic uint32_t speaker_hold_frames;
static _Atomic uint32_t receiver_hold_frames;
static _Atomic UInt64 speaker_hold_until;
static _Atomic UInt64 receiver_hold_until;

static bool
pcm_has_signal(const int16_t *samples, UInt32 count)
{
	for (UInt32 i = 0; i < count; i++) {
		if (samples[i] > OUTPUT_SIGNAL_THRESHOLD || samples[i] < -OUTPUT_SIGNAL_THRESHOLD) {
			return true;
		}
	}
	return false;
}

static bool
other_output_running(AudioObjectID obj)
{
	AudioObjectID other_dev = obj == OBJECT_RECEIVER ? OBJECT_SPEAKER : OBJECT_RECEIVER;
	AudioObjectID other_stm = obj == OBJECT_RECEIVER ? OBJECT_SPEAKER_OUTPUT : OBJECT_RECEIVER_OUTPUT;
	const struct device *other = device_of(other_dev);

	return other != NULL &&
	    atomic_load_explicit(&other->running, memory_order_acquire) != 0u &&
	    !atomic_load_explicit(&inactive[other_stm], memory_order_acquire);
}

static void
output_clear_hold(AudioObjectID obj)
{
	if (obj == OBJECT_SPEAKER) {
		atomic_store_explicit(&speaker_hold_frames, 0, memory_order_release);
		atomic_store_explicit(&speaker_hold_until, 0, memory_order_release);
	} else if (obj == OBJECT_RECEIVER) {
		atomic_store_explicit(&receiver_hold_frames, 0, memory_order_release);
		atomic_store_explicit(&receiver_hold_until, 0, memory_order_release);
	}
}

static bool
output_has_hold(AudioObjectID obj, UInt64 now)
{
	_Atomic uint32_t *frames_ptr = obj == OBJECT_RECEIVER ? &receiver_hold_frames : &speaker_hold_frames;
	_Atomic UInt64 *until_ptr = obj == OBJECT_RECEIVER ? &receiver_hold_until : &speaker_hold_until;

	return atomic_load_explicit(frames_ptr, memory_order_acquire) > 0u &&
	    now < atomic_load_explicit(until_ptr, memory_order_acquire);
}

static void
output_record_signal(AudioObjectID obj, bool has_signal, UInt32 frames, UInt64 now)
{
	_Atomic uint32_t *frames_ptr = obj == OBJECT_RECEIVER ? &receiver_hold_frames : &speaker_hold_frames;
	_Atomic UInt64 *until_ptr = obj == OBJECT_RECEIVER ? &receiver_hold_until : &speaker_hold_until;

	if (has_signal) {
		UInt64 hold_ticks = ticks_per_frame > 0.0 ?
		    (UInt64)((Float64)OUTPUT_HOLD_FRAMES * ticks_per_frame) : OUTPUT_HOLD_FRAMES;
		atomic_store_explicit(until_ptr, now + hold_ticks, memory_order_release);
		atomic_store_explicit(frames_ptr, OUTPUT_HOLD_FRAMES, memory_order_release);
	} else {
		uint32_t prev = atomic_load_explicit(frames_ptr, memory_order_relaxed);
		uint32_t next = prev > frames ? prev - frames : 0u;
		atomic_store_explicit(frames_ptr, next, memory_order_release);
		if (next == 0u) {
			atomic_store_explicit(until_ptr, 0, memory_order_release);
		}
	}
}

static void
output_stream_deactivated(AudioObjectID stream)
{
	if (stream == OBJECT_SPEAKER_OUTPUT) {
		output_clear_hold(OBJECT_SPEAKER);
	} else if (stream == OBJECT_RECEIVER_OUTPUT) {
		output_clear_hold(OBJECT_RECEIVER);
	} else if (stream == OBJECT_SPEAKER_INPUT) {
		ref_loopback_reset();
	}
}

static void
output_arbitrate_start_locked(AudioObjectID obj)
{
	uint32_t route = obj == OBJECT_RECEIVER ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER;

	/* Reset only the starting output's hold so active Speaker ringtones keep priority across StartIO(Receiver). */
	output_clear_hold(obj);
	if (sink < 0) {
		(void)open_sink_locked(route, false);
	} else if (!other_output_running(obj)) {
		(void)output_route_to_kernel(route);
	}
}

static void
output_arbitrate_stop_locked(AudioObjectID obj)
{
	uint32_t stopping_route = obj == OBJECT_RECEIVER ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER;
	uint32_t other_route = obj == OBJECT_RECEIVER ? ANNIBALE_AUDIO_ROUTE_SPEAKER : ANNIBALE_AUDIO_ROUTE_RECEIVER;

	output_clear_hold(obj);
	if (other_output_running(obj) &&
	    atomic_load_explicit(&output_route, memory_order_relaxed) == stopping_route) {
		(void)output_route_to_kernel(other_route);
	}
}

/* Returns false if a competing stream owns the output and this buffer should be dropped cleanly. */
static bool
output_arbitrate_write(AudioObjectID obj, const int16_t *pcm, UInt32 frames, bool *routed_out)
{
	uint32_t route = obj == OBJECT_RECEIVER ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER;
	uint32_t other_route = obj == OBJECT_RECEIVER ? ANNIBALE_AUDIO_ROUTE_SPEAKER : ANNIBALE_AUDIO_ROUTE_RECEIVER;
	AudioObjectID other_obj = obj == OBJECT_RECEIVER ? OBJECT_SPEAKER : OBJECT_RECEIVER;
	bool has_signal = pcm_has_signal(pcm, frames * ANNIBALE_AUDIO_CHANNELS);
	UInt64 now = mach_absolute_time();

	if (other_output_running(obj)) {
		uint32_t cur_route = atomic_load_explicit(&output_route, memory_order_acquire);
		bool other_hold = output_has_hold(other_obj, now);

		if (!has_signal) {
			output_record_signal(obj, false, frames, now);
			if (cur_route == other_route || other_hold) {
				*routed_out = true;
				return false;
			}
		} else if (obj == OBJECT_RECEIVER && other_hold) {
			/* Speaker holds priority while actively playing ringtone or media audio. */
			*routed_out = true;
			return false;
		} else {
			output_record_signal(obj, true, frames, now);
		}
	} else {
		output_record_signal(obj, has_signal, frames, now);
	}
	*routed_out = true;
	if (atomic_load_explicit(&output_route, memory_order_acquire) != route) {
		pthread_mutex_lock(&lock);
		*routed_out = output_route_to_kernel(route);
		pthread_mutex_unlock(&lock);
	}
	return true;
}
