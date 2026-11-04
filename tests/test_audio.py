# tests/test_audio.py
import io
import urllib.request

import pytest
from fritzbox_mcp.audio import safe_filename, target_path, download_url, fetch, AudioError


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


LIST = "http://192.0.2.1:49200/tamcalllist.lua?sid=abc123"


def test_download_url_relative_path():
    u = download_url(LIST, "/download.lua?path=/data/tam/rec/rec.0.001&foo=1", "abc123")
    assert u.startswith("http://192.0.2.1:49200/download.lua?")      # Host/Port aus der Listen-URL
    assert "path=%2Fdata%2Ftam%2Frec%2Frec.0.001" in u and "sid=abc123" in u


def test_download_url_plain_path():
    u = download_url(LIST, "/data/tam/rec.001", "sid9")
    assert "path=%2Fdata%2Ftam%2Frec.001" in u and "sid=sid9" in u


def test_download_url_https_scheme_kept():
    assert download_url("https://192.0.2.1:49443/x?sid=1", "/p", "s").startswith("https://192.0.2.1:49443/download.lua?")


def test_download_url_absolute_same_host_passthrough():
    assert download_url(LIST, "http://192.0.2.1:49200/a.wav?sid=1", "s") == "http://192.0.2.1:49200/a.wav?sid=1"


def test_download_url_absolute_foreign_host_refused():
    with pytest.raises(AudioError, match="fremden Ziel"):
        download_url(LIST, "http://evil.example/a.wav?sid=1", "s")


class _Resp:
    def __init__(self, data):
        self._b = io.BytesIO(data)

    def read(self, n=-1):
        return self._b.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fetch_ok(tmp_path, monkeypatch):
    data = b"RIFF" + b"x" * 1000
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout=0: _Resp(data))
    dest = tmp_path / "a.wav"
    assert fetch("http://x/a", dest) == len(data) and dest.read_bytes() == data


def test_fetch_not_wav_deletes_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout=0: _Resp(b"<html>Login</html>"))
    dest = tmp_path / "a.wav"
    with pytest.raises(AudioError, match="keine WAV-Datei"):
        fetch("http://x/a", dest)
    assert not dest.exists()


def test_fetch_too_big_deletes_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout=0: _Resp(b"RIFF" + b"x" * 5000))
    dest = tmp_path / "a.wav"
    with pytest.raises(AudioError, match="größer"):
        fetch("http://x/a", dest, max_bytes=1000)
    assert not dest.exists()


def test_fetch_default_limit_is_20_mb():
    from fritzbox_mcp import audio
    assert audio.MAX_BYTES == 20 * 1024 * 1024


def test_fetch_file_mode_is_600(tmp_path, monkeypatch):
    import os
    import stat
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout=0: _Resp(b"RIFF" + b"x" * 10))
    dest = tmp_path / "a.wav"
    fetch("http://x/a", dest)
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600


def test_new_download_dir_mode_is_700(tmp_path):
    import os
    import stat
    d = tmp_path / "neu"
    target_path(d, "a.wav")
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
