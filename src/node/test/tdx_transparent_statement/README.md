# Transparent statements for a TDX configuration identity

Two transparent statements and the certificate of the service that issued their receipts, used by `src/node/test/tdx_admission.cpp`.

| File                      | Contents                                                                                       |
| ------------------------- | ---------------------------------------------------------------------------------------------- |
| `statement.cose`          | Its payload is the SHA-384 of the initdata document in the test, which is a 48-byte MRCONFIGID |
| `statement_32_bytes.cose` | Its payload is the first 32 bytes of the same digest                                           |
| `service_cert.pem`        | The service certificate                                                                        |

`generate.py` makes them on a temporary network of one virtual node.
Run it in a build directory, after `./tests.sh -N` has created the Python environment there:

```bash
source env/bin/activate
PYTHONPATH=../tests python ../src/node/test/tdx_transparent_statement/generate.py
```

All keys were made for that run.
The test does not depend on the current time, so the files keep working after the certificates expire.
