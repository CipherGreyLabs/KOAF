from koaf import desktop, windows_app


def test_desktop_default_is_gui_without_command_line_arguments():
    observed = {}

    def launch(**options):
        observed.update(options)
        return 0

    assert desktop.main([], launch=launch) == 0
    assert observed == {
        "external_enabled": False,
        "no_browser": False,
        "redaction_locked": False,
    }


def test_desktop_accepts_harmless_gui_options():
    options = desktop.parse_desktop_args(["--no-browser", "--external", "--redact"])

    assert options.no_browser is True
    assert options.external_enabled is True
    assert options.redaction_locked is True
    assert options.show_version is False


def test_desktop_rejects_cli_only_options_with_a_graphical_message(monkeypatch):
    messages = []
    monkeypatch.setattr(
        windows_app,
        "show_message",
        lambda message, **_kwargs: messages.append(message),
    )

    assert desktop.main(["--audit"], launch=lambda **_kwargs: 0) == 2
    assert messages == [
        "This is the SCOPE desktop application. "
        "Use scope-cli-x64.exe for command-line options."
    ]


def test_browser_launch_failure_is_reported(monkeypatch):
    monkeypatch.setattr(windows_app, "_startfile", lambda _url: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(windows_app.webbrowser, "open", lambda *_args, **_kwargs: False)

    assert windows_app.open_dashboard_url("http://127.0.0.1:1234/session/") is False
