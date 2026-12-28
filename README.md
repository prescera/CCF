> **This is a fork by Prescera Labs.** It is CCF 7.0.34 with support for Intel TDX, and the [Nautilus](https://github.com/prescera/nautilus) platform runs on it.
> Our changes are on the `nautilus` branch. You can [compare it with upstream](https://github.com/prescera/CCF/compare/ccf-7.0.34...nautilus).
>
> The build needs a checkout of [tav](https://github.com/prescera/tee-attestation-verifier), which verifies the TDX quotes, in `../tee-attestation-verifier`, at the commit that [cmake/ccf_rs.cmake](cmake/ccf_rs.cmake) names.
> [k8s-tdx/README.md](k8s-tdx/README.md) describes how to build the fork, run a node in a trust domain, and admit other nodes.
>
> The rest of this page is upstream's.

# The Confidential Consortium Framework [![Continuous Integration](https://github.com/microsoft/CCF/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/microsoft/CCF/actions/workflows/ci.yml) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/7808/badge)](https://www.bestpractices.dev/projects/7808)

The Confidential Consortium Framework (CCF) is an open-source framework for building a new category of secure, highly available, and performant applications that focus on multi-party compute and data.</p>

<p align="center">
<img alt="ccf" src="doc/img/ccf_overview.svg" width="700">
</p>

## Get Started with CCF

- Read the [CCF overview](https://microsoft.github.io/CCF/main/overview/index.html) and become familiar with the [core concepts](https://microsoft.github.io/CCF/main/overview/what_is_ccf.html)
- [Install](https://microsoft.github.io/CCF/main/build_apps/install_bin.html) CCF on Linux
- [Build new CCF applications](https://microsoft.github.io/CCF/main/build_apps/index.html) in TypeScript/JavaScript, Rust or C++

## Contribute

- [Contribute](https://microsoft.github.io/CCF/main/contribute) to this repository, following the [contribution guidelines](.github/CONTRIBUTING.md)
- Submit [bugs](https://github.com/microsoft/CCF/issues/new?assignees=&labels=bug&template=bug_report.md&title=) and [feature requests](https://github.com/microsoft/CCF/issues/new?assignees=&labels=enhancement&template=feature_request.md&title=)

## Learn More

- Browse the [documentation](https://microsoft.github.io/CCF/)
- Read the [Research Papers](https://microsoft.github.io/CCF/main/research)

## Third-party components

We rely on several open source third-party components, attributed under [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.txt).

## Contributing

This project welcomes contributions and suggestions. Please see the [Contribution guidelines](.github/CONTRIBUTING.md).
