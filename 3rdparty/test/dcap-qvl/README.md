# TDX sample quote

A genuine Intel TDX quote and the Intel collateral that endorses it, used by `src/node/test/tdx_admission.cpp`.

The files are copied unchanged from [Phala-Network/dcap-qvl](https://github.com/Phala-Network/dcap-qvl) at tag `v0.6.2`, directory `sample`.
They are published under the MIT licence in [LICENSE](LICENSE).

| File                        | SHA-256                                                            |
| --------------------------- | ------------------------------------------------------------------ |
| `tdx_quote`                 | `c42f9164325024bca2757bc8819b11879a0a369132ea4e2b7c85df4805ea72db` |
| `tdx_quote_collateral.json` | `b0a5f5fd620a8881b1eda45261fdf30dd930b49aff93231556645c81fcb4c0bc` |

The collateral has expired, so the test verifies the quote as of Unix time 1751624163.

Do not replace these files with a quote from your own machine.
A quote contains the PCK certificate, which identifies the platform.
