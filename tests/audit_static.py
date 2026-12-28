#!/usr/bin/env python3
"""Static validation for KexProofV6 resources, profiles, and Xcode build list."""

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER_SRC = ROOT / "Tools" / "kphelper.c"
RESOURCES = ROOT / "Resources"
KRW = ROOT / "Sources" / "KRW"
MODULES = ROOT / "Sources" / "Modules"
APP = ROOT / "Sources" / "App"

TEMPLATES = {
    "read_template.hwx": "40105d616b233d7cc629b5ab58f213d419ae00c2840d3d5771ce337b08cb1e24",
    "read_h12_template.hwx": "d877368e572f5f2fb95f4a4597ad199b2cae84e4f7d574418e3272fc045bd20b",
    "write_max_template.hwx": "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280",
    "write_exact6_template.hwx": "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636",
    "zero_template.hwx": "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63",
    "zero_h12_template.hwx": "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc",
    "zero_h18_template.hwx": "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d",
    "sileo_stage.tar.gz": "5b0fb14b5c46746f5aab33d61b1800c296423dd5a47c74857cf97a65b575e368",
}


def main() -> None:
    for name, digest in TEMPLATES.items():
        actual = hashlib.sha256((RESOURCES / name).read_bytes()).hexdigest()
        assert actual == digest, f"Template mismatch for {name}: {actual}"

    profiles = (KRW / "target_profile.m").read_text(encoding="utf-8")
    assert '"iPhone16,1"' in profiles and '"24A446"' in profiles

    pbx = (ROOT / "KexProofV6.xcodeproj" / "project.pbxproj").read_text(encoding="utf-8")
    assert "PRODUCT_BUNDLE_IDENTIFIER = com.stealth.kexproofv6;" in pbx
    assert "name = KexProofV6;" in pbx
    assert "isa = XCConfigurationList;" in pbx
    assert "XCBuildConfigurationList" not in pbx
    assert "PBXBuildConfigurationList" not in pbx

    required_sources = [
        APP / "main.m",
        APP / "KPAppDelegate.m",
        APP / "KPSceneDelegate.m",
        APP / "KPViewController.m",
        MODULES / "KPTerminusKRWModule.m",
        MODULES / "KPStage3BoundaryProbeModule.m",
        MODULES / "KPStage3PAPTCarrierModule.m",
        MODULES / "KPStage3RemoteCallProbeModule.m",
        MODULES / "KPRootRemoteCallModule.m",
        MODULES / "KPJailbreakSpawnModule.m",
        MODULES / "KPSileoLaunchModule.m",
        MODULES / "KPStage3IOSurfaceRaceModule.m",
        MODULES / "KPStage3IOMFBDisplayModule.m",
        MODULES / "KPStage3IOKitSweepModule.m",
        MODULES / "KPStage3VMCompressionModule.m",
        MODULES / "KPStage3XPCServicesModule.m",
        MODULES / "KPDeviceInfoModule.m",
    ]
    for path in required_sources:
        assert path.is_file(), f"Missing {path}"
        assert f"{path.name} in Sources" in pbx, f"Not in PBXSourcesBuildPhase: {path.name}"

    vc = (APP / "KPViewController.m").read_text(encoding="utf-8")
    assert "krwButtonTapped" in vc
    assert "rootButtonTapped" in vc
    assert "spawnButtonTapped" in vc
    assert "sileoButtonTapped" in vc
    assert "KPJailbreakSpawnModule" in vc
    assert "KPSileoLaunchModule" in vc
    assert "sileo_stage.tar.gz in Resources" in pbx
    assert "KPSileoLauncher.swift in Sources" in pbx
    assert "KPSileoUIKitCompat.m in Sources" in pbx
    assert "decompression.c in Sources" in pbx
    assert "SileoMain.storyboard in Resources" in pbx
    assert "libzstd.1.tbd" not in pbx
    assert "liblzma.5.tbd" not in pbx
    assert "KPRootRemoteCallModule" in vc
    assert "KPTerminusKRWModule" in vc
    assert "KPGoalPipelineView" in vc
    assert HELPER_SRC.is_file(), "Missing Tools/kphelper.c"
    wf_text = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
    assert "Tools/kphelper.c" in wf_text, "kphelper build missing in workflow"
    print("PASS")


if __name__ == "__main__":
    main()
