#!/usr/bin/env python3
"""Unit tests for Sparkle auto-update lockdown in wechat_dual_open.py."""

from __future__ import annotations

import importlib.util
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "wechat_dual_open.py"
SPEC = importlib.util.spec_from_file_location("wechat_dual_open", SCRIPT)
assert SPEC and SPEC.loader
dual_open = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dual_open)


def _make_fake_app(app_dir: Path, info_payload: dict) -> Path:
    info_path = app_dir / "Contents" / "Info.plist"
    info_path.parent.mkdir(parents=True, exist_ok=True)
    with info_path.open("wb") as handle:
        plistlib.dump(info_payload, handle, sort_keys=False)
    return app_dir


class SparkleLockdownTests(unittest.TestCase):
    def test_disable_sparkle_info_plist_strips_feed_and_sets_flags_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = _make_fake_app(
                Path(td) / "WeChat-2.app",
                {
                    "CFBundleIdentifier": "com.tencent.xin2",
                    "CFBundleShortVersionString": "4.2.12",
                    "SUFeedURL": "https://dldir1.qq.com/weixin/mac/mac-release.xml",
                    "SUEnableAutomaticChecks": True,
                    "SUAutomaticallyUpdate": True,
                    "SUEnableInstallerLauncherService": True,
                },
            )
            dual_open.disable_sparkle_info_plist(app)
            updated = dual_open.read_plist(dual_open.plist_path(app))
            self.assertNotIn("SUFeedURL", updated)
            self.assertIs(updated["SUEnableAutomaticChecks"], False)
            self.assertIs(updated["SUAutomaticallyUpdate"], False)
            self.assertIs(updated["SUEnableInstallerLauncherService"], False)
            self.assertEqual(updated["CFBundleIdentifier"], "com.tencent.xin2")

    def test_disable_sparkle_defaults_writes_and_preserves_container_prefs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            containers = Path(td) / "Containers"
            bundle = "com.tencent.xinWeChat.test999"
            prefs = dual_open.container_prefs_plist(bundle, containers_root=containers)
            prefs.parent.mkdir(parents=True, exist_ok=True)
            dual_open.write_plist(
                prefs,
                {
                    "SUEnableAutomaticChecks": True,
                    "SUAutomaticallyUpdate": True,
                    "ExistingKey": "keep-me",
                },
            )

            written = dual_open.disable_sparkle_defaults(bundle, containers_root=containers)
            self.assertEqual(written, prefs)
            loaded = dual_open.read_plist(prefs)
            self.assertIs(loaded["SUEnableAutomaticChecks"], False)
            self.assertIs(loaded["SUAutomaticallyUpdate"], False)
            self.assertEqual(loaded["ExistingKey"], "keep-me")

    def test_disable_sparkle_defaults_skips_uninitialized_container(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            containers = Path(td) / "Containers"
            bundle = "com.tencent.xinWeChat.fresh"
            written = dual_open.disable_sparkle_defaults(bundle, containers_root=containers)
            self.assertIsNone(written)
            self.assertFalse((containers / bundle).exists())

    def test_disable_sparkle_defaults_live_invokes_defaults_for_domain_and_container(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            bundle = "com.tencent.xinWeChat.livecheck"
            prefs = (
                fake_home
                / "Library"
                / "Containers"
                / bundle
                / "Data"
                / "Library"
                / "Preferences"
                / f"{bundle}.plist"
            )
            prefs.parent.mkdir(parents=True, exist_ok=True)
            with (
                mock.patch.object(dual_open, "container_prefs_plist", return_value=prefs),
                mock.patch.object(dual_open, "run") as run_mock,
            ):
                result = dual_open.disable_sparkle_defaults(bundle)
            self.assertEqual(result, prefs)
            self.assertEqual(
                [call.args[0] for call in run_mock.call_args_list],
                [
                    ["defaults", "write", bundle, "SUEnableAutomaticChecks", "-bool", "false"],
                    ["defaults", "write", bundle, "SUAutomaticallyUpdate", "-bool", "false"],
                    ["defaults", "write", str(prefs), "SUEnableAutomaticChecks", "-bool", "false"],
                    ["defaults", "write", str(prefs), "SUAutomaticallyUpdate", "-bool", "false"],
                ],
            )

    def test_create_and_repair_apply_sparkle_lockdown_before_codesign(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = _make_fake_app(
                root / "WeChat.app",
                {
                    "CFBundleIdentifier": "com.tencent.xinWeChat",
                    "CFBundleIconName": "AppIcon",
                    "SUFeedURL": "https://example.invalid/appcast.xml",
                    "SUEnableInstallerLauncherService": True,
                },
            )
            target = root / "WeChat-2.app"
            containers = root / "Containers"
            bundle = "com.tencent.xin2"
            prefs = dual_open.container_prefs_plist(bundle, containers_root=containers)
            prefs.parent.mkdir(parents=True, exist_ok=True)
            order: list[str] = []

            def fake_codesign(app: Path) -> None:
                info = dual_open.read_plist(dual_open.plist_path(app))
                self.assertNotIn("SUFeedURL", info)
                self.assertIs(info["SUEnableAutomaticChecks"], False)
                self.assertIs(info["SUAutomaticallyUpdate"], False)
                self.assertIs(info["SUEnableInstallerLauncherService"], False)
                order.append("codesign")

            orig_disable_defaults = dual_open.disable_sparkle_defaults

            with (
                mock.patch.object(dual_open, "set_language"),
                mock.patch.object(dual_open, "codesign", side_effect=fake_codesign),
                mock.patch.object(dual_open, "register_and_refresh"),
                mock.patch.object(
                    dual_open,
                    "disable_sparkle_defaults",
                    side_effect=lambda b: orig_disable_defaults(b, containers_root=containers),
                ),
            ):
                dual_open.create(source, target, bundle, ["zh-Hans", "en"])
                self.assertEqual(order, ["codesign"])
                loaded = dual_open.read_plist(prefs)
                self.assertIs(loaded["SUEnableAutomaticChecks"], False)
                self.assertIs(loaded["SUAutomaticallyUpdate"], False)

                # Re-introduce Sparkle keys and verify repair strips/disables them before codesign.
                info = dual_open.read_plist(dual_open.plist_path(target))
                info["SUFeedURL"] = "https://example.invalid/reintroduced.xml"
                info["SUEnableAutomaticChecks"] = True
                dual_open.write_plist(dual_open.plist_path(target), info)

                dual_open.repair(target, bundle, ["zh-Hans", "en"])
                self.assertEqual(order, ["codesign", "codesign"])


if __name__ == "__main__":
    unittest.main()
