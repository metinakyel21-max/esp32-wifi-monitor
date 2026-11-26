"""Guard tests: prove this firmware is receive-only and ships no credentials.

Run:  python -m pytest tests   (or: python tests/test_no_transmit.py)
These run anywhere - no board, no toolchain needed.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "firmware", "src")


def read(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read()


def test_no_frame_injection_apis():
    """The project must not call any Wi-Fi transmit / injection primitive."""
    code = read("main.cpp")
    banned = [
        "esp_wifi_80211_tx",                    # raw 802.11 frame injection
        "ieee80211_raw_frame_sanity_check",     # the vendor filter an attacker would override
        "sendDeauth", "startAttack",            # offensive helpers that must not exist here
    ]
    hits = [b for b in banned if b in code]
    assert not hits, f"receive-only firmware must not reference: {hits}"


def test_promiscuous_is_rx_only():
    code = read("main.cpp")
    assert "esp_wifi_set_promiscuous_rx_cb" in code      # it listens
    assert "WIFI_MODE_STA" in code                       # station mode, not AP/soft-AP spoofing


def test_no_muldefs_linker_override():
    """-zmuldefs is the trick used to replace a library symbol (the filter); must be gone."""
    with open(os.path.join(ROOT, "platformio.ini"), encoding="utf-8") as f:
        assert "muldefs" not in f.read()


def test_no_real_credentials_committed():
    """config.h (real secrets) is git-ignored; the example must contain only placeholders."""
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as f:
        assert "config.h" in f.read()
    example = read("config.example.h")
    assert "YOUR_WIFI" in example
    for leak in ("Akyel", "A K Y E L"):
        assert leak not in example


def test_detector_logic_present():
    code = read("main.cpp")
    assert "recordThreat" in code and "ALERT_THRESHOLD" in code
    assert "0xC" in code and "0xA" in code               # deauth + disassoc subtypes


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn(); print("PASS", name)
            except AssertionError as e:
                failed += 1; print("FAIL", name, e)
    raise SystemExit(1 if failed else 0)
