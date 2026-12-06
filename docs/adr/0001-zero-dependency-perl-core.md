# ADR 0001: Zero-Dependency Perl 5 Core Runtime

- **Status:** Accepted
- **Context:** Hosting servers run AlmaLinux 8/9, Rocky 8/9, CloudLinux, Ubuntu 20/22/24, Debian 11/12, and FreeBSD, frequently with minimal base images and restricted outbound package managers.
- **Decision:** Keep the entire TrapGuard agent, CLI, control panel CGI plugins, and standalone servers strictly within Perl 5 core modules (`JSON::PP`, `HTTP::Tiny`, `Digest::SHA`, `Socket`, `Fcntl`, `POSIX`, `Time::HiRes`), with zero third-party CPAN dependencies.
- **Consequences:** Instant single-tarball deployment, zero supply-chain dependency vulnerabilities (0 external components in CycloneDX SBOM), predictable <25 MiB RSS footprint, and decades-long ABI stability.
