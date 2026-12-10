# encoding: utf-8
# pysap - Python library for crafting SAP's network protocols packets
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# Author:
#   Martin Gallo (@martingalloar)
#   Code contributed by SecureAuth to the OWASP CBAS project
#

# Standard imports
from cmd import Cmd
import shlex
# Optional imports
try:
    from tabulate import tabulate
except ImportError:
    tabulate = None


def run_console(console, script=None):
    """Run a console and return its process status, closing owned resources.

    Script mode uses the existing run_script lifecycle; interactive mode uses
    cmdloop. Recorded errors return 1 and keyboard interruption returns 130.
    Unexpected exceptions propagate to the CLI entry point after cleanup.
    """
    try:
        if script:
            return 0 if console.run_script(script) else 1
        console.cmdloop()
    except KeyboardInterrupt:
        print("Cancelled by the user !")
        console.do_exit(None)
        return 130
    finally:
        console.close()
    return 1 if console.error_count else 0


# Base Console
class BaseConsole (Cmd, object):

    # Initialization
    def __init__(self, options):
        super(BaseConsole, self).__init__()
        self.prompt = "pysap's console>"
        self._hist = []
        self.error_count = 0
        self.options = options
        self.runtimeoptions = {}
        self._consolelog = None
        self._owns_consolelog = False

        consolelog = getattr(options, "consolelog", None)
        if hasattr(consolelog, "write"):
            self._consolelog = consolelog
        elif consolelog:
            try:
                self._consolelog = open(consolelog, "a", encoding="utf-8")
                self._owns_consolelog = True
            except OSError as exc:
                self._error("Error opening console log: %s" % exc)

    # Console Command definitions
    def do_history(self, args):
        """Show commands history."""
        self._print(self._hist)

    def do_exit(self, args):
        """Exit console."""
        self.close()
        return -1

    def do_quit(self, args):
        """Exit console."""
        return self.do_exit(args)

    def do_q(self, args):
        """Exit console."""
        return self.do_exit(args)

    def do_EOF(self, args):
        """Exit console on end-of-file."""
        self._print()
        return self.do_exit(args)

    def do_help(self, args):
        """Show help."""
        super(BaseConsole, self).do_help(args)

    def do_options(self, args):
        """Show/set options."""
        # If no args, print the current options
        if not args:
            options_dict = vars(self.options)
            self._print("Configuration options:")
            for option, value in list(options_dict.items()):
                self._print("[" + option + "] = " + str(value))

            self._print("Run-time options:")
            for option in list(self.runtimeoptions.keys()):
                self._print("[" + option + "] = " + str(self.runtimeoptions[option]))
        # Set a run-time option
        else:
            option, separator, value = args.partition(" ")
            if separator:
                if option in list(self.runtimeoptions.keys()):
                    self.runtimeoptions[option] = value
                else:
                    self._error("Invalid or non run-time option.")
            else:
                self._error("Invalid number of parameters.")
                self.do_help("options")

    def complete_options(self, text, line, begidx, endidx):
        if not text:     # Complete list of run-time options
            return list(self.runtimeoptions.keys())
        else:        # Options starting with text
            return [option for option in list(self.runtimeoptions.keys()) if option.startswith(text)]

    @staticmethod
    def _complete_values(text, values):
        """Complete a token from a finite collection of values."""
        return sorted(value for value in (str(item) for item in values)
                      if value.startswith(text))

    @staticmethod
    def _completion_arg(line, begidx):
        """Return the zero-based argument currently being completed."""
        return max(0, len(line[:begidx].split()) - 1)

    def do_script(self, args):
        """Runs a script file."""
        if not args:
            self._error("Invalid number of parameters.")
            self.do_help("script")
        else:
            try:
                with open(args, "r", encoding="utf-8") as scriptfile:
                    for line in scriptfile:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        line = self.precmd(line)
                        stop = self.onecmd(line)
                        stop = self.postcmd(stop, line)
                        if stop:
                            break
            except (OSError, UnicodeError) as exc:
                self._error("Error reading script file: %s" % exc)

    def run_script(self, path):
        """Run a command file with the same lifecycle as interactive mode."""
        try:
            with open(path, "r", encoding="utf-8"):
                pass
        except (OSError, ValueError) as exc:
            self._error("Error reading script file: %s" % exc)
            self.close()
            return False
        try:
            try:
                self.preloop()
                if hasattr(self, "connected") and not self.connected:
                    return False
                self.do_script(path)
            finally:
                try:
                    if getattr(self, "connected", False):
                        self.do_disconnect(None)
                finally:
                    self.postloop()
            return self.error_count == 0
        except (OSError, UnicodeError, ValueError) as exc:
            self._error("Script execution failed: %s" % exc)
            return False

    def _parse_args(self, args):
        """Parse console arguments with shell-like quoting."""
        try:
            return shlex.split(args or "")
        except ValueError as exc:
            self._error("Invalid arguments: %s" % exc)
            return None

    def _require_connection(self):
        """Return whether a command can use the active connection."""
        if not getattr(self, "connected", False):
            self._error("You need to connect to the server first !")
            return False
        return True

    # Console output methods

    def _tabulate(self, table, **args):
        if tabulate:
            tabular = tabulate(table, **args)
            self._print(tabular)
        else:
            self._print("\n".join("\t| ".join([str(col).strip() for col in line]).expandtabs(20) for line in table))

    def _print(self, string=""):
        print(str(string))
        self._log(string)

    def _log(self, string=""):
        if self._consolelog:  # To console file if specified
            self._consolelog.write(str(string) + "\n")
            self._consolelog.flush()

    def _debug(self, string=""):
        if self.options.verbose:
            self._print(string)

    def _error(self, string):
        self.error_count += 1
        self._print("Error: " + string)  # To console if log file specified

    def close(self):
        """Close resources owned by the console."""
        if self._owns_consolelog and self._consolelog:
            self._consolelog.close()
            self._consolelog = None
            self._owns_consolelog = False

    # Override of cmd.Cmd methods and hooks

    def preloop(self):
        super(BaseConsole, self).preloop()
        self._hist = []
        self._debug("Entering console " + self.intro)
        self._log(self.ruler * 24)
        self._log(self.intro)

    def postloop(self):
        super(BaseConsole, self).postloop()
        self._debug("Exiting console " + self.intro)
        self._log(self.ruler * 24)
        self._log()
        self.close()

    def precmd(self, line):
        self._hist += [line.strip()]
        self._debug("Executing console command: " + line)
        self._log(self.prompt + str(line))
        return line

    def postcmd(self, stop, line):
        return super(BaseConsole, self).postcmd(stop, line)

    def default(self, line):
        """Report unknown commands as failures, including in command files."""
        self._error("Unknown command: %s" % line)

    def emptyline(self):
        pass
