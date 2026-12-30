/* Replay the rear camera's LockAFNow → FocusNow sequence. A change in
 * illumination must only trigger another search in continuous mode. */
static void
check_focus_lock(CMBaseObjectRef rear)
{
    struct stream *s = stream_of(rear);
    struct annibale_camera_frame frame = {
        .sensor = 1, .width = 64, .height = 64, .stride = 80,
        .focus = 464, .gain = 256, .gain_unity = 256,
    };
    uint8_t grid[64 * 80] = {0};
    int lens[2];
    assert(pipe(lens) == 0);
    assert(fcntl(lens[0], F_SETFL, O_NONBLOCK) == 0);
    assert(stream_set_property(rear, CFSTR("LockAFNow"), NULL) == 0);
    assert(s->af_locked);
    for (int hold = 1; hold >= 0; hold--) {
        CFMutableDictionaryRef command = (CFMutableDictionaryRef)new_dict();
        put(command, "CommandID", number_i32(4 - hold));
        put(command, "LockAfterFocus", CFRetain(hold ? kCFBooleanTrue : kCFBooleanFalse));
        assert(stream_set_property(rear, CFSTR("FocusNow"), command) == 0);
        CFRelease(command);
        assert(s->af_now && s->focus_cmdid == 4 - hold);
        struct af af = { .state = AF_STEADY, .now = s->af_now, .search = s->af_search };
        unsigned initial = 0, subsequent = 0;
        bool settled = false;
        for (unsigned i = 0; i < 100; i++) {
            /* All four RAW10 sites in a group have the same high byte. */
            for (unsigned x = 0; x < sizeof(grid); x += 5) {
                int level = (x / 10) % 2 ? 48 : 24;
                memset(grid + x, settled ? 2 * level : level, 4);
            }
            frame.sequence++;
            af_frame(lens[1], &af, &frame, grid, NULL, s->af_window, s->af_locked);
            struct annibale_camera_command move;
            ssize_t count = read(lens[0], &move, sizeof(move));
            if (count > 0) {
                assert(count == sizeof(move) && move.command == ANNIBALE_CAMERA_FOCUS);
                frame.focus = move.a;
                if (settled) subsequent++;
                else initial++;
            } else {
                assert(count == -1 && errno == EAGAIN);
            }
            if (af.state == AF_WATCH) settled = true;
        }
        assert(settled && initial > 0);
        assert(hold ? subsequent == 0 : subsequent > 0);
    }
    close(lens[0]);
    close(lens[1]);
}
