# encoding: utf-8
"""Process status handling for command-line entry points.

Commands report failure through explicit return statuses or exceptions.
Logging is diagnostic only and does not determine the process status.
"""

import logging


def run_cli(main):
    """Preserve command statuses; return 1 on OS/value errors, 130 on interruption.

    A command returning None is treated as successful for compatibility with
    existing examples. Argparse's SystemExit and unexpected exceptions propagate.
    """
    try:
        result = main()
    except KeyboardInterrupt:
        logging.error("Cancelled by the user")
        return 130
    except (OSError, ValueError) as exc:
        logging.error("%s", exc)
        return 1
    return 0 if result is None else result
