"""Tests for app.py: argument parsing and dispatch. Nothing real is started: the
server, client and UI entry points are replaced with recorders."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import app  # noqa: E402
from net import client as net_client  # noqa: E402
from net import server as net_server  # noqa: E402
from ui import bridge  # noqa: E402


@pytest.fixture
def calls(monkeypatch):
    """Replace every real entry point; record how each was called."""
    record = []
    monkeypatch.setattr(sys, "argv", ["app.py"])            # restored after the test
    monkeypatch.setattr(net_server, "main", lambda: record.append(("server", sys.argv[:])))
    monkeypatch.setattr(net_client, "main", lambda: record.append(("client", sys.argv[:])))
    monkeypatch.setattr(bridge, "run", lambda **kw: record.append(("ui", kw)))
    return record


def test_server_mode(calls):
    app.main(["server"])
    assert calls == [("server", ["net.server"])]


def test_server_options_are_passed_through(calls):
    app.main(["server", "--port", "6000", "--host", "0.0.0.0"])
    assert calls == [("server", ["net.server", "--port", "6000", "--host", "0.0.0.0"])]


def test_client_mode_passes_options_through(calls):
    app.main(["client", "--port", "6000", "--fingerprint", "ab12"])
    assert calls == [("client", ["net.client", "--port", "6000", "--fingerprint", "ab12"])]


def test_ui_defaults(calls):
    app.main(["ui"])
    assert calls == [("ui", {"port": 8001, "server_host": "127.0.0.1",
                             "server_port": 5000, "open_browser": True})]


def test_ui_options(calls):
    app.main(["ui", "--port", "8002", "--server-host", "10.0.0.5",
              "--server-port", "6000", "--no-browser"])
    assert calls == [("ui", {"port": 8002, "server_host": "10.0.0.5",
                             "server_port": 6000, "open_browser": False})]


def test_reads_sys_argv_when_no_argv_given(calls, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["app.py", "ui", "--port", "8003"])
    app.main()
    assert calls[0][1]["port"] == 8003


def test_help(calls, capsys):
    with pytest.raises(SystemExit) as exc:
        app.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "server" in out and "ui" in out and "client" in out
    assert calls == []


def test_ui_help(calls, capsys):
    with pytest.raises(SystemExit) as exc:
        app.main(["ui", "--help"])
    assert exc.value.code == 0
    assert "--no-browser" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    [],                                  # no mode
    ["bogus"],                           # unknown mode
    ["ui", "--bogus"],                   # unknown ui option
    ["ui", "--port", "not-a-number"],
])
def test_bad_arguments_exit_with_usage_error(calls, capsys, argv):
    with pytest.raises(SystemExit) as exc:
        app.main(argv)
    assert exc.value.code == 2
    assert "usage" in capsys.readouterr().err
    assert calls == []
