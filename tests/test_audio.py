# tests/test_audio.py
import pytest
from fritzbox_mcp.audio import safe_filename, target_path, download_url, AudioError


def test_safe_filename():
    n = safe_filename({"Date": "03.11.26 14:03", "Number": "0711/123 45", "Index": "7"})
    assert n == "ab-261103-1403-0711123-45-7.wav"


def test_no_path_from_box_data():
    n = safe_filename({"Date": "../../etc", "Number": "/x", "Index": "1"})
    assert "/" not in n and ".." not in n


def test_target_requires_dir():
    with pytest.raises(AudioError, match="FRITZ_DOWNLOAD_DIR"):
        target_path(None, "x.wav")


def test_target_inside_dir(tmp_path):
    p = target_path(tmp_path, "ab-1.wav")
    assert p.parent == tmp_path


def test_target_rejects_traversal(tmp_path):
    with pytest.raises(AudioError, match="Ungültiger Dateiname"):
        target_path(tmp_path, "../evil.wav")


def test_download_url_relative_path():
    u = download_url("192.0.2.1", "/download.lua?path=/data/tam/rec/rec.0.001&foo=1", "abc123")
    assert u.startswith("http://192.0.2.1:49000/download.lua?")
    assert "path=%2Fdata%2Ftam%2Frec%2Frec.0.001" in u and "sid=abc123" in u


def test_download_url_plain_path():
    u = download_url("192.0.2.1", "/data/tam/rec.001", "sid9")
    assert "path=%2Fdata%2Ftam%2Frec.001" in u and "sid=sid9" in u


def test_download_url_absolute_passthrough():
    assert download_url("192.0.2.1", "http://x.example/a.wav?sid=1", "s") == "http://x.example/a.wav?sid=1"
