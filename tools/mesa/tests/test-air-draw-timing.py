#!/usr/bin/env python3
"""Exercise the AIR counters with and without the linked freedreno driver."""

import os
from pathlib import Path
import subprocess
import tempfile

AIR = Path(__file__).resolve().parents[1] / "air"


def section(text, start, end):
    first = text.index(start)
    return text[first:text.index(end, first)]


def main():
    bind = (AIR / "air_metal_bind.inc").read_text()
    draw = (AIR / "air_metal_render_draw.inc").read_text()
    state = (AIR / "air_metal_state.inc").read_text()
    source = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned ticks, step, flushes;
static uint64_t device_us(void) { ticks += step; return ticks; }
struct pipe_context { void (*draw_vbo)(void), (*flush)(void); };
static void draw_stub(void) {}
static void flush_stub(void) {}
#ifdef GALLIUM_FREEDRENO
void *fd_perf_draw_vbo_symbol = draw_stub;
void *fd_perf_context_flush_symbol = flush_stub;
unsigned fd_perf_batch_cuts;
#endif
#define fflush(file) ((void)(file), ++flushes)
'''
    source += section(state, "static bool\nrwa_draw_timing(void)", "static unsigned\nstate_stage(")
    source += section(bind, "static uint64_t\ndraw_mark(void)", "/* What bind_stage bound")
    source += section(bind, "enum { BIND_PHASE_TOTAL", "static int\nbind_stage(")
    source += section(draw, "static uint64_t draw_phase_us", '#include "air_metal_clear.inc"')
    source += r'''
int main(void) {
    bool enabled = getenv("FD_PERF_DRAW") && getenv("FD_PERF_DRAW")[0] == '1';
    struct pipe_context pipe = {draw_stub, flush_stub};
    step = getenv("TEST_SLOW_CLOCK") ? 2 : 1;
    for (unsigned i = 0; i < 513; ++i) {
        uint64_t began = draw_mark();
        bind_phase_done(began);
        draw_phase_add(0, began);
#ifdef GALLIUM_FREEDRENO
        if (i == 80 || i == 250 || i == 400)
            __atomic_add_fetch(&fd_perf_batch_cuts, 1, __ATOMIC_RELAXED);
#endif
        draw_phase_done(began, &pipe);
    }
    assert(flushes == (enabled ? 3u : 0u));
    assert((ticks != 0) == enabled);
    assert(draw_phase_count == (unsigned)enabled && bind_phase_calls == (unsigned)enabled);
    for (unsigned i = 0; i < 4097; ++i)
        state_count_draw();
    assert(state_count.draws == (unsigned)enabled);
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "timing"
        for driver in (False, True):
            flags = ["-DGALLIUM_FREEDRENO"] if driver else []
            subprocess.run(["clang", "-std=c11", "-O2", "-Wall", "-Werror", *flags, "-x", "c", "-", "-o", exe],
                           input=source, text=True, check=True)
            for flag, slow in ((None, False), ("0", False), ("1", False), ("1", True)):
                env = os.environ.copy()
                env.pop("FD_PERF_DRAW", None)
                env.pop("TEST_SLOW_CLOCK", None)
                if flag is not None:
                    env["FD_PERF_DRAW"] = flag
                if slow:
                    env["TEST_SLOW_CLOCK"] = "1"
                lines = subprocess.check_output([exe], env=env, text=True).splitlines()
                if flag != "1":
                    assert not lines
                    continue
                if driver:
                    message = lines.pop(0)
                    assert " is the timed fd_draw_vbo " in message and " is the timed fd_context_flush " in message
                    if slow:
                        assert "phase marks off" in lines.pop(0)
                assert [line.split(":")[0] for line in lines] == ["rwa draw", "rwa bind", "rwa draw", "rwa state"]
                assert ("batch cuts 2," if driver else "batch cuts 0,") in lines[0]
                assert ("batch cuts 1," if driver else "batch cuts 0,") in lines[2]
                assert ("checks 0 us," in lines[2]) == (driver and slow)
    print("PASS AIR draw and binding timing windows")


if __name__ == "__main__":
    main()
