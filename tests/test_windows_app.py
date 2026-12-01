import socket
from types import SimpleNamespace

from koaf.gui import DashboardServer
from koaf.windows_app import ScopeWindow
from koaf.windows_job import CREATE_NO_WINDOW


class Value:
    def __init__(self):
        self.value = ""

    def set(self, value):
        self.value = value


class Root:
    def __init__(self):
        self.window_title = ""

    def title(self, value):
        self.window_title = value


class Button:
    def __init__(self):
        self.options = {}

    def configure(self, **options):
        self.options.update(options)


def _window_with_browser(result: bool) -> ScopeWindow:
    window = object.__new__(ScopeWindow)
    window._server = SimpleNamespace(dashboard_url="http://127.0.0.1:1234/session/")
    window.browser_opener = lambda _url: result
    window.root = Root()
    window._status = Value()
    window._detail = Value()
    window._action_button = Button()
    window._action = "none"
    return window


def test_browser_failure_exposes_retry():
    window = _window_with_browser(False)

    window._open_browser()

    assert window._action == "browser"
    assert window.root.window_title == "SCOPE — Action required"
    assert "default browser did not open" in window._status.value
    assert window._action_button.options["text"] == "Try browser again"


def test_browser_retry_succeeds_without_restarting_the_server():
    window = _window_with_browser(True)

    window._open_browser()

    assert window._action == "open"
    assert window.root.window_title == "SCOPE — Dashboard ready"
    assert window._action_button.options["text"] == "Open dashboard"


def test_startup_failure_exposes_retry():
    window = _window_with_browser(True)

    window._startup_error()

    assert window._action == "retry"
    assert window.root.window_title == "SCOPE — Action required"
    assert window._action_button.options["text"] == "Retry startup"


def test_dashboard_selects_a_free_loopback_port():
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        busy_port = occupied.getsockname()[1]
        server = DashboardServer([], [], port=0)
        try:
            assert server.server_port != busy_port
            assert server.server_address[0] == "127.0.0.1"
        finally:
            server.server_close()


def test_windows_child_process_uses_hidden_console_flag():
    assert CREATE_NO_WINDOW == 0x08000000
