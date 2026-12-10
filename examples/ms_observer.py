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
from socket import error as SocketError, timeout as SocketTimeout
# External imports
from scapy.config import conf
# Custom imports
import pysap
from pysap.SAPRouter import SAPRoutedStreamSocket
from pysap.SAPMS import SAPMS, SAPMSPayload, ms_domain_values_inv


# Set the verbosity to 0
conf.verb = 0


# Command line options parser
def parse_options():

    description = "This example script connects with the Message Server service of a SAP Netweaver Application Server "\
                  "and monitors the clients to identify new application servers. Similar to SAP's msprot tool."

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
    misc.add_argument("-c", "--client", dest="client", default="pysap's-observer",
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

    # Generate a random client string to differentiate our connection
    client_string = options.client.encode() if isinstance(options.client, str) else options.client

    # Send MS_LOGIN_2 packet
    print("[*] Sending login packet")
    p = SAPMS(flag=0x00, iflag=0x08, domain=domain, toname=client_string, fromname=client_string)
    response = conn.sr(p)[SAPMS]
    if response.errorno != 0:
        conn.close()
        raise RuntimeError("Message Server login failed with error %d" % response.errorno)

    server_string = response.fromname
    print("[*] Login performed, server string: %s" % (server_string.decode("utf-8", errors="replace").strip() if isinstance(server_string, bytes) else server_string))

    # Send MS_SERVER_CHG packet
    print("[*] Sending server change packet")
    p = SAPMS(flag=0x02, iflag=0x01, domain=domain,
              toname=server_string, fromname=client_string)
    p /= SAPMSPayload(opcode=0x01, opcode_version=4)
    response = conn.sr(p)[SAPMSPayload]
    if response.opcode_error != 0:
        conn.close()
        raise RuntimeError("Message Server observer subscription failed with error %d" %
                           response.opcode_error)

    # Send MS_SERVER_LONG_LIST packet
    print("[*] Sending server long list packet")
    p = SAPMS(flag=0x01, iflag=0x01, domain=domain,
              toname=server_string, fromname=client_string)
    p /= SAPMSPayload(opcode=0x40, opcode_charset=0x00)
    conn.send(p)

    def decode_field(value):
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace").rstrip("\x00").strip()
        return str(value).strip() if value is not None else ""

    def get_clients(response):
        for field in ("clients_v4", "clients_v3", "clients_v2", "clients"):
            value = getattr(response, field, None)
            if value is not None:
                return value
        return []

    clients = []

    def print_client(msg, client):
        if options.verbose:
            print("[*] %s %s (host=%s, service=%s, port=%d)" % (msg,
                                                                decode_field(client.client),
                                                                decode_field(client.host),
                                                                decode_field(client.service),
                                                                client.servno))

    # Send MS_SERVER_LST packet
    print("[*] Retrieving list of current clients")
    p = SAPMS(flag=0x02, iflag=0x01, domain=domain,
              toname=server_string, fromname=client_string)
    p /= SAPMSPayload(opcode=0x05, opcode_version=0x68)
    response = conn.sr(p)[SAPMSPayload]
    for client in get_clients(response):
        if decode_field(client.client) != decode_field(client_string):
            clients.append(("LIST", client))
            print_client("Client", client)

    print("[*] Current clients:")
    for _, client in clients:
        print("\t%s (host=%s, service=%s, port=%d)" % (decode_field(client.client),
                                                       decode_field(client.host),
                                                       decode_field(client.service),
                                                       client.servno))
    print("[*] Observing changes (press Ctrl+C to stop)...")

    try:
        while (True):
            pkt = conn.recv()
            if SAPMS not in pkt:
                continue
            response = pkt[SAPMSPayload]

            response.show()
            if response.opcode in (0x02, 0x03, 0x04):
                label = {0x02: "ADD", 0x03: "DEL", 0x04: "MOD"}[response.opcode]
                msg = {0x02: "Added client", 0x03: "Deleted client", 0x04: "Modified client"}[response.opcode]
                cl = get_clients(response)
                if cl:
                    clients.append((label, cl[0]))
                    print_client(msg, cl[0])

    except SocketTimeout:
        print("[*] Response timeout reached")
        return 1
    except SocketError:
        print("[*] Connection error")
        return 1
    except KeyboardInterrupt:
        print("[*] Cancelled by the user")
        return 130

    finally:
        print("[*] Observed clients:")
        for action, client in clients:
            print("\t%s\tclient %s (host=%s, service=%s, port=%d)" % (action,
                                                                      decode_field(client.client),
                                                                      decode_field(client.host),
                                                                      decode_field(client.service),
                                                                      client.servno))
        conn.close()


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
