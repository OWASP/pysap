.. HDB example scripts

HANA SQL Command Network Protocol Example scripts
=================================================

``hdb_discovery``
-----------------

This example script can be used to look up HANA database endpoints. It connects to a given SQL
endpoint, usually ``SYSTEMDB``, and sends a ``DBCONNECTINFO`` request for each database name supplied
on the command line or in a file. A successful reply may include a host and port for another endpoint.
``Is Connected`` indicates whether the current endpoint serves that database; a value of false does
not mean that the database is stopped. ``Found: false`` means the lookup did not return connection
information from this endpoint. It does not establish whether the database exists elsewhere.

Example usage:

.. code-block:: console

    $ examples/hdb_discovery.py -d <hana-host> -p 39013 -t SYSTEMDB,TENANT1 -o tenants.json
    $ examples/hdb_discovery.py -d <hana-host> -p 39013 --dictionary tenants.txt --tls --tls-check-hostname


``hdb_auth``
------------

This example script is an experimental implementation of the HANA's ``hdbsql`` tool. It focuses on
the authentication and connection to the HANA server, and it is not meant to implement the full
capabilities offered by ``hdbsql`` or any other HDB client interface.

Use ``--compression`` to advertise LZ4 support. After the server confirms support,
large requests are sent as compressed HDB packets. Compressed server replies are
decoded automatically. The LZ4 block codec uses only the Python standard library.

The supported authentication mechanisms are:

* ``SCRAMSHA256``: username and password should be provided.
* ``SCRAMPBKDF2SHA256``: username and password should be provided.
* ``LDAP``: username and LDAP password should be provided. The example verifies
  the server challenge and encrypts the password before sending it. Verified
  TLS is required by default; ``--ldap-allow-unverified-tls`` is available.
* ``X509``: provide a PEM certificate chain and matching private key with
  ``--certificate`` and ``--private-key``.
* ``JWT``: a JWT can be provided as an input file or a ``JWT`` can be generated if a certificate
  file and an issuer is provided via command line. Generating a ``JWT`` requires the ``PyJWT``
  library to be installed.
* ``SAML``: a SAML bearer assertion can be provided as an input file.
* ``GSS``: a Kerberos principal and an existing ticket cache should be provided.
  This method requires the optional Python ``gssapi`` package. The example uses
  the service principal returned by HANA to obtain a GSS token from the ticket
  cache. Obtain the ticket with ``kinit`` before running the example.
* ``SessionCookie``: a session cookie returned by a previous authentication can be provided.
  Use ``--session-cookie-hex`` for the hexadecimal value printed by this example, or
  ``--session-cookie`` for a text cookie. This authentication method uses an
  ``AUTHENTICATION`` part; the separate ``SESSIONCOOKIE`` part is used by other
  session operations. SCRAM replies contain a server proof, which pysap verifies,
  not a reusable cookie.
* ``SAPLogon``, ``SPNEGO``, and ``X509Internal``: provide an externally issued
  binary token with ``--auth-token``. The library carries these method names
  and token bytes in the authentication part.

In addition, the connection can optionally be established using ``TLS``. When ``TLS`` is enabled,
by default the server's certificate is trusted and hostname validation is not performed. Those
options can be enabled using the ``--tls-no-trust-cert`` and ``--tls-check-hostname`` parameters.
The tool will try to use the operating system certificate store, as available to
Python's ``ssl`` library, but a custom certificate file can be provided via the
``--tls-cert-file`` parameter.

Example usage:

.. code-block:: console

    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m SCRAMSHA256 --username SYSTEM --password <password>
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m JWT --username <user> --jwt-file token.jwt
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m JWT --username <user> --jwt-key private.key --jwt-issuer <issuer>
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m SAML --saml-assertion assertion.xml
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m GSS --username <principal@REALM>
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m LDAP --username <user> --password <password>
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m X509 --certificate client.pem --private-key client.key
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m SAPLogon --username <user> --auth-token logon.ticket
    $ examples/hdb_auth.py -d <hana-host> -p 39015 -m SessionCookie --username <user> --session-cookie-hex <cookie-hex>
    $ examples/hdb_auth.py -d <hana-host> -p 39015 --tls --tls-no-trust-cert --tls-cert-file server.pem --tls-check-hostname -m SCRAMPBKDF2SHA256 --username <user> --password <password>
