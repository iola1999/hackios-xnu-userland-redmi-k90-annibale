#!/usr/bin/env python3
"""Build and inspect the mobileactivationd activation-state injection.

Compiles the production target through compile_targets.py into a temporary
object directory and checks the thin arm64e dylib's links and strings. The
build/inject configuration must wire the library into mobileactivationd by
default. This checks the shipped artifacts; it does not run mobileactivationd
or claim runtime activation behavior on a device.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
BUILD_SH = ROOT / "userland/build.sh"
COMPILE_TARGETS = ROOT / "userland/compile_targets.py"
PACKAGE_PY = WORKSPACE / "tools/k90auto/package.py"


def main() -> None:
    if sys.platform != "darwin":
        print("SKIP: host build inspection requires macOS xcrun")
        return
    build_text = BUILD_SH.read_text()
    assert "/annibale/lib/libannibale-mad.dylib mobileactivationd" in build_text
    assert "\t\tlibannibale-fairplay.dylib libannibale-mad.dylib libannibale-hwinfo.dylib libannibale-app.dylib" in build_text
    assert "/annibale/lib/libannibale-hwinfo.dylib mobile_diagnostics_relay lockdownd" in build_text
    assert "libannibale-mad.dylib libannibale-hwinfo.dylib libannibale-app.dylib" in build_text
    package_text = PACKAGE_PY.read_text()
    assert '"/annibale/lib/libannibale-mad.dylib mobileactivationd\\n" if MAD else ""' in package_text
    assert 'shutil.copy2(mad, dest / "lib/libannibale-mad.dylib")' in package_text
    assert 'MAD = os.environ.get("MAD", "1") == "1"' in package_text
    assert '"/annibale/lib/libannibale-hwinfo.dylib mobile_diagnostics_relay lockdownd\\n" if HWINFO else ""' in package_text
    assert 'shutil.copy2(hwinfo, dest / "lib/libannibale-hwinfo.dylib")' in package_text
    assert 'HWINFO = os.environ.get("HWINFO", "1") == "1"' in package_text

    with tempfile.TemporaryDirectory(prefix="annibale-mad-test-") as td:
        objdir = Path(td)
        subprocess.run(
            [sys.executable, str(COMPILE_TARGETS), "--target", "libannibale-mad.dylib",
             "--obj-dir", str(objdir), "--force", "--jobs", "1"],
            check=True,
        )
        dylib = objdir / "libannibale-mad.dylib"
        assert dylib.is_file()
        archs = subprocess.check_output(["lipo", "-archs", str(dylib)], text=True).split()
        assert archs == ["arm64e"], archs
        linked = subprocess.check_output(["otool", "-L", str(dylib)], text=True)
        assert "/System/Library/Frameworks/Foundation.framework/Foundation" in linked
        assert "/usr/lib/libobjc.A.dylib" in linked
        strings = subprocess.check_output(["strings", "-a", str(dylib)], text=True)
        for needle in (
            "DeviceType",
            "should_hactivate",
            "MobileActivationDaemon",
            "getActivationStateWithCompletionBlock:",
            "ActivationState",
            "Activated",
            "mobileactivationd",
            "annibale-mad: process=%s hooks=%d/2",
        ):
            assert needle in strings, needle
        subprocess.run(
            [sys.executable, str(COMPILE_TARGETS), "--target", "libannibale-hwinfo.dylib",
             "--obj-dir", str(objdir), "--force", "--jobs", "1"],
            check=True,
        )
        hwinfo = objdir / "libannibale-hwinfo.dylib"
        assert hwinfo.is_file()
        archs = subprocess.check_output(["lipo", "-archs", str(hwinfo)], text=True).split()
        assert archs == ["arm64e"], archs
        linked = subprocess.check_output(["otool", "-L", str(hwinfo)], text=True)
        assert "/usr/lib/libMobileGestalt.dylib" in linked
        assert "IOKit.framework" in linked
        strings = subprocess.check_output(["strings", "-a", str(hwinfo)], text=True)
        for needle in (
            "annibale-hwinfo: loaded in %s expected=%lx",
            "annibale-hwinfo: keys=%ld faked=%d %s",
            "annibale-hwinfo: ioreg class query %s",
            "InternalBuild",
            "BatterySerialNumber",
            "ScreenSn",
            "CFRTM9245WSB7ADYHW",
            "AppleMesa",
            "AppleEmbeddedNVMeController",
        ):
            assert needle in strings, needle
    print("PASS: libannibale-mad.dylib and libannibale-hwinfo.dylib build as thin arm64e and are wired into device daemons")


if __name__ == "__main__":
    main()
