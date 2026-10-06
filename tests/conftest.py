import faulthandler, sys


def pytest_unconfigure(config):
    # Diagnostic guard: if the interpreter has not exited 20 s after the session ends, dump all thread stacks and exit.
    faulthandler.dump_traceback_later(20, exit=True, file=sys.stderr)
