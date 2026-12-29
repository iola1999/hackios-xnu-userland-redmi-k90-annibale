#!/usr/bin/env python3
"""Static checks for the Irisin installer Rootless default."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"


def main() -> int:
    inc = (APPS / "control_app_irisin.inc").read_text()
    init = inc[inc.index("@implementation AnnibaleInstallOptions"):inc.index("- (void)viewDidLoad")]
    assert "_rootless = YES;" in init, "AnnibaleInstallOptions must start with Rootless selected"
    assert "_ownGoal = YES;" in init
    assert "BOOL rootless = index.row == 0;" in inc, "Rootless must be the first layout row"
    assert "_rootless == (index.row == 0)" in inc
    assert "_rootless = index.row == 0;" in inc
    assert 'NSLocalizedString(@"Rootless（推荐）", nil)' in inc
    assert 'NSLocalizedString(@"首次安装或没有特殊要求时选择。", nil)' in inc
    assert 'NSLocalizedString(@"适合明确要求 RootHide 的软件包。", nil)' in inc
    assert "Rootless 是默认布局。部分 Rootless 软件包在新版 iOS 上可能无法使用。" in inc
    assert "RootHide 使用独立前缀，仅适合明确要求该布局的软件包。" in inc
    assert "_rootless ? NSLocalizedString(@\"Rootless（推荐）\", nil) : @\"RootHide\"" in inc

    forbidden = ("RootHide（推荐）", "适合明确要求 Rootless 的软件包。", "默认 RootHide", "默认选择 RootHide")
    jb = (APPS / "control_app_jb_vc.m").read_text()
    zh = (APPS / "control_l10n/zh-Hans.lproj/Localizable.strings").read_text()
    en = (APPS / "control_l10n/en.lproj/Localizable.strings").read_text()
    for text in forbidden:
        for name, body in (("control_app_irisin.inc", inc), ("control_app_jb_vc.m", jb),
                           ("Localizable.strings (en)", en), ("Localizable.strings (zh-Hans)", zh)):
            assert text not in body, f"stale default wording {text!r} in {name}"

    en_lines = en.splitlines()
    assert '"Rootless（推荐）" = "Rootless (Recommended)";' in en_lines
    assert '"适合明确要求 RootHide 的软件包。" = "For packages that explicitly require RootHide.";' in en_lines
    assert '"首次安装或没有特殊要求时选择。" = "Recommended for first-time setup or general use.";' in en_lines
    assert '"Rootless 是默认布局。部分 Rootless 软件包在新版 iOS 上可能无法使用。" = "Rootless is the default layout. Some Rootless packages may not work on newer iOS versions.";' in en_lines
    assert '"RootHide 使用独立前缀，仅适合明确要求该布局的软件包。" = "RootHide uses a separate prefix; choose it only for packages that explicitly require that layout.";' in en_lines

    zh_lines = [line for line in zh.splitlines() if line.strip() and not line.strip().startswith("/*")]
    assert not zh_lines, "zh-Hans remains the key-fallback localization file"
    print("PASS: Irisin defaults to Rootless with updated wording and RootHide still selectable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
