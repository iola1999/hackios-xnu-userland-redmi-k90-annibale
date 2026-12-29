/* Listen for local control requests and termination even when there is no periodic work. */
#include <poll.h>
#include <sys/event.h>

#define ANN_SETTINGSD_JBD_TICK_MS 250

static int
settings_events(int sfd)
{
	int queue = kqueue();
	if (queue < 0) return -1;
	struct kevent changes[3];
	EV_SET(&changes[0], sfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&changes[1], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	EV_SET(&changes[2], SIGINT, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	if (fcntl(queue, F_SETFD, FD_CLOEXEC) < 0 || kevent(queue, changes, 3, NULL, 0, NULL) < 0) {
		close(queue);
		return -1;
	}
	return queue;
}

static int
ann_settingsd_serve_fd(struct ann_daemon_ctx *ctx, int sfd)
{
	const struct timespec tick = { .tv_nsec = ANN_SETTINGSD_JBD_TICK_MS * 1000000L };
	int queue = settings_events(sfd);
	while (!ctx->stop_flag || !*ctx->stop_flag) {
		/* An outstanding package request may change the tracked set while we wait. */
		bool timed = __atomic_load_n(&ctx->package_busy, __ATOMIC_ACQUIRE) || ann_jbd_needs_tick(&ctx->jbd);
		bool readable;
		if (queue >= 0) {
			struct kevent event;
			int n = kevent(queue, NULL, 0, &event, 1, timed ? &tick : NULL);
			if (n < 0) {
				if (errno != EINTR) {
					close(queue);
					queue = -1;
				}
				continue;
			}
			if (n && event.filter == EVFILT_SIGNAL) break;
			readable = n && event.filter == EVFILT_READ;
		} else {
			/* Poll must bound shutdown latency if another thread takes the signal. */
			struct pollfd listener = { .fd = sfd, .events = POLLIN };
			int n = poll(&listener, 1, ANN_SETTINGSD_JBD_TICK_MS);
			if (n < 0) continue;
			readable = n && (listener.revents & POLLIN);
		}
		if (ctx->stop_flag && *ctx->stop_flag) break;
		if (timed) {
			bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
			ann_jbd_supervise(&ctx->jbd, &ctx->jb_paths, ctx->boot_safemode, crash_sm,
			    ann_jbd_monotonic_ms());
		}
		if (!readable) continue;
		int cfd = accept(sfd, NULL, NULL);
		if (cfd < 0) continue;
		serve_client(ctx, cfd);
		close(cfd);
	}
	if (queue >= 0) close(queue);
	if (ctx->package_joinable) {
		(void)pthread_join(ctx->package_thread, NULL);
		ctx->package_joinable = false;
	}
	return 0;
}
