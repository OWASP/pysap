Unattended execution
====================

Example scripts demonstrate library and protocol usage. Before running an
example without a terminal, check its documented dependencies, inputs and
execution requirements. Some workflows require a graphical interface or run
until interrupted.

Installed command-line utilities are documented separately, including their
:doc:`exit-status contract <../tools/index>`.

Inputs and results
------------------

Provide explicit arguments and file paths so execution does not depend on the
working directory or environment defaults. Install the optional dependencies
needed by the selected workflow before starting it.

Capture the process exit status and diagnostic output. Failure may leave
partial results or changes already applied; successful exit alone does not
establish application-level success. Example output is human-readable and
should not be treated as a stable machine-readable interface.

Console command files
---------------------

Where a console supports command files, use its script option for unattended
execution. Script mode runs the supplied commands without entering an
interactive prompt. Blank lines and comment lines are ignored.

Unreadable command files, unknown commands and reported console errors cause
a failing exit status. An error does not automatically stop subsequent
commands. Explicit exit commands end the script, and a failed initial
connection prevents command execution. Command files provide no transaction
or rollback guarantee.

Timeouts and cleanup
--------------------

A connection or response timeout bounds an individual wait, not the complete
process. Set an overall deadline in the calling application, particularly for
listeners, repeated operations and command files.

Allow time for orderly shutdown so connections and owned log files can be
closed. Forced termination can interrupt cleanup. After cancellation or a
failure, inspect partial output and any external changes before deciding
whether to repeat an operation.
