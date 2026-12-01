from __future__ import annotations

import logging
import os
import stat
from pathlib import Path


def setup_logger(
    verbose: bool = False, enable_console: bool = True, enable_file: bool = False
) -> logging.Logger:
    logger = logging.getLogger("koaf")
    logger.setLevel(logging.DEBUG)

    logger.propagate = False
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    if enable_file:
        _add_private_file_handler(logger)

    if enable_console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        console_handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        logger.addHandler(console_handler)

    return logger


class _BoundedLogHandler(logging.StreamHandler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = self.format(record) + self.terminator
            remaining = 500_000 - os.fstat(self.stream.fileno()).st_size
            if len(message.encode("utf-8")) <= remaining:
                self.stream.write(message)
                self.flush()
        except (OSError, ValueError, UnicodeError):
            # Logging must not expose exception details or interrupt the audit.
            pass

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            super().close()


def _open_private_posix_log(directory: Path):
    # Descriptor-relative operations avoid check-then-open symlink races.
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(dir_fd).st_uid != os.getuid():
            raise RuntimeError("SCOPE requires a user-owned log directory")
        os.fchmod(dir_fd, 0o700)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("koaf.log", flags, 0o600, dir_fd=dir_fd)
        try:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_nlink != 1:
                raise RuntimeError("SCOPE requires a private regular log file")
            os.fchmod(fd, 0o600)
            return os.fdopen(fd, "a", encoding="utf-8", newline="")
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(dir_fd)


def _add_private_file_handler(logger: logging.Logger) -> None:
    """File logging requires an explicit opt-in, preserving read-only audits."""
    log_directory = Path("logs")
    log_path = log_directory / "koaf.log"
    if log_directory.is_symlink() or log_path.is_symlink():
        raise RuntimeError("SCOPE refuses to write logs through symbolic links")
    log_directory.mkdir(mode=0o700, exist_ok=True)
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    if os.name == "posix":
        file_handler = _BoundedLogHandler(_open_private_posix_log(log_directory))
    elif os.name == "nt":
        from koaf.winlog import open_private_log

        file_handler = _BoundedLogHandler(open_private_log(log_directory))
    else:
        raise RuntimeError("Private file logging is not supported on this platform")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
