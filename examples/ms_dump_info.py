#!/usr/bin/env python3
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
from pysap.utils.cli import run_cli
import logging
from argparse import ArgumentParser
# External imports
from scapy.config import conf
# Custom imports
import pysap
from pysap.SAPRouter import SAPRoutedStreamSocket
from pysap.SAPMS import (SAPMS, SAPMSPayload, ms_dump_command_values,
                         ms_opcode_error_values, ms_domain_values_inv)


# Set the verbosity to 0
conf.verb = 0


# Command line options parser
def parse_options():

    description = "This example script gather information provided by a SAP Netweaver Application Server with the " \
                  "Message Server protocol using the Dump command. Execution of the dump commands require accessing " \
                  "the internal Message Server port."

    usage = "%(prog)s [options] -d <remote host>"

    parser = ArgumentParser(usage=usage, description=description, epilog=pysap.epilog)

    target = parser.add_argument_group("Target")
    target.add_argument("-d", "--remote-host", dest="remote_host",
                        help="Remote host")
    target.add_argument("-p", "--remote-port", dest="remote_port", type=int, default=3900,
                        help="Remote port [%(default)d]")
    target.add_argument("--route-string", dest="route_string",
                        help="Route string for connecting through a SAP Router")
    target.add_argument("--domain", dest="domain", default="ABAP",
                        help="Domain to connect to (ABAP, J2EE or JSTARTUP) [%(default)s]")

    misc = parser.add_argument_group("Misc options")
    misc.add_argument("-v", "--verbose", dest="verbose", action="store_true", help="Verbose output")
    misc.add_argument("-c", "--client", dest="client", default="pysap's-dumper",
                      help="Client name [%(default)s]")
    misc.add_argument("--timeout", dest="timeout", type=float, default=10.0,
                      help="Connection and response timeout in seconds [%(default)s]")

    options = parser.parse_args()

    if not (options.remote_host or options.route_string):
        parser.error("Remote host or route string is required")
    if options.domain not in ms_domain_values_inv.keys():
        parser.error("Invalid domain specified")
    if options.timeout <= 0:
        parser.error("Timeout must be positive")

    return options


# Main function
def main():
    options = parse_options()

    if options.verbose:
        logging.basicConfig(level=logging.DEBUG)

    domain = ms_domain_values_inv[options.domain]

    # Initiate the connection
    conn = SAPRoutedStreamSocket.get_nisocket(options.remote_host,
                                              options.remote_port,
                                              options.route_string,
                                              base_cls=SAPMS,
                                              connect_timeout=options.timeout,
                                              timeout=options.timeout,
                                              max_frame_length=16 << 20)
    print("[*] Connected to the message server %s:%d" % (options.remote_host, options.remote_port))

    client_string = options.client.encode() if isinstance(options.client, str) else options.client

    try:
        # Send MS_LOGIN_2 packet
        p = SAPMS(flag=0x00, iflag=0x08, domain=domain,
                  toname=client_string, fromname=client_string)
        print("[*] Sending login packet:")
        response = conn.sr(p)[SAPMS]
        if response.errorno != 0:
            raise RuntimeError("Message Server login failed with error %d" %
                               response.errorno)

        server_string = response.fromname
        server_name = (server_string.decode("utf-8", errors="replace").strip()
                       if isinstance(server_string, bytes) else server_string)
        print("[*] Login OK, Server string: %s" % server_name)

        # Send a Dump Info packet for each possible Dump.
        for command, command_name in ms_dump_command_values.items():
            if command in (1, 12):
                continue
            p = SAPMS(flag=0x02, iflag=0x01, domain=domain,
                      toname=server_string, fromname=client_string)
            p /= SAPMSPayload(opcode=0x1e, dump_dest=0x02,
                              dump_command=command)
            print("[*] Sending dump info", command_name)
            response = conn.sr(p)[SAPMSPayload]
            if response.opcode_error != 0:
                error = ms_opcode_error_values.get(
                    response.opcode_error,
                    "Unknown error %d" % response.opcode_error)
                print("Error:", error)
                continue
            value = response.dump_response
            if isinstance(value, bytes):
                value = value.rstrip(b'\x00').decode('utf-8',
                                                     errors='replace')
            print(value)
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
