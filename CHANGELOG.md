# Changelog

## Unreleased

## [0.1.3] - 2027-01-01

### Fixed

- DNS readiness now recovers when both listeners bind successfully after a port conflict. ([PR #75](https://github.com/TheDancingDeveloper-org/egressy/pull/75), [9f998a4](https://github.com/TheDancingDeveloper-org/egressy/commit/9f998a464fe1c1140106da9f1076967e4e616a4d))
- Deleted and expired Kubernetes pods now lose their gateway client entries, local DNS names and forwarding leases even when Docker discovery stalls. ([PR #75](https://github.com/TheDancingDeveloper-org/egressy/pull/75), [5c7ad6d](https://github.com/TheDancingDeveloper-org/egressy/commit/5c7ad6d7efb70153250cb35381c1ec4c77dc2a09))
- Each forwarded port now renews independently before its shorter TCP or UDP grant expires. A slow reply no longer delays other ports or changes the selected primary. NAT-PMP now rejects a zero refresh interval. ([PR #75](https://github.com/TheDancingDeveloper-org/egressy/pull/75), [55fc356](https://github.com/TheDancingDeveloper-org/egressy/commit/55fc356c27d478bc1792fde0a56242f086c54085))

### Added

- Gateways running outside Docker can now declare an isolation identity. ([PR #52](https://github.com/TheDancingDeveloper-org/egressy/pull/52), [d522c09](https://github.com/TheDancingDeveloper-org/egressy/commit/d522c09e12b39818421e9c249dd42d20494a8b67))
- The isolation agent now guards the configured gateway address on the shared bridge. ([PR #53](https://github.com/TheDancingDeveloper-org/egressy/pull/53), [95a00c0](https://github.com/TheDancingDeveloper-org/egressy/commit/95a00c017a829cdd34cbe644ae05977f7a0e7d2b))
- The new `kubernetes.isolation_static_clients` allowlist gives selected pods with static addresses outside the normal pod range an isolation identity. ([PR #55](https://github.com/TheDancingDeveloper-org/egressy/pull/55), [36f938b](https://github.com/TheDancingDeveloper-org/egressy/commit/36f938b0397e11bdd8f635a79f2eabbd1e6f5d00), [9d02f52](https://github.com/TheDancingDeveloper-org/egressy/commit/9d02f52b951c7911382ba9cd4da810dc54747f9c))
- The README now shows the overview, clients and VPN server screens and links to the interactive dashboard demo. ([PR #69](https://github.com/TheDancingDeveloper-org/egressy/pull/69), [ae6a229](https://github.com/TheDancingDeveloper-org/egressy/commit/ae6a2299d27568300435831cd7f0e76c41b55e88))

### Changed

- Source builds now require Rust 1.101. The gateway runtime stays on Alpine 3.22. ([PR #58](https://github.com/TheDancingDeveloper-org/egressy/pull/58), [7bb3417](https://github.com/TheDancingDeveloper-org/egressy/commit/7bb3417ff0f8bdd6b7f68effba5c3354f3f07689))
- Dependabot now checks Rust, dashboard, workflow and container dependencies. ([PR #57](https://github.com/TheDancingDeveloper-org/egressy/pull/57), [2c43c72](https://github.com/TheDancingDeveloper-org/egressy/commit/2c43c7226d9939f05ed038b4bf55d4558fdac0a7), [3ad0770](https://github.com/TheDancingDeveloper-org/egressy/commit/3ad0770849fdb02594733645dff444d12bdc1a5e))
- Non-Docker checks now use dedicated CI runners. ([PR #56](https://github.com/TheDancingDeveloper-org/egressy/pull/56), [96bf3d6](https://github.com/TheDancingDeveloper-org/egressy/commit/96bf3d68e235a0d4dc9d305415e96c81d3d6568c))

## [0.1.2] - 2026-11-09

### Added

- Optional read-only Kubernetes discovery enrolls Multus pods by annotation and binds participant addresses to MACs. See `docs/KUBERNETES.md`. ([PR #46](https://github.com/TheDancingDeveloper-org/egressy/pull/46), [1c11a3f](https://github.com/TheDancingDeveloper-org/egressy/commit/1c11a3fbb267cb695e9995b3fc333e800b03fc5a), [76e05f0](https://github.com/TheDancingDeveloper-org/egressy/commit/76e05f0afc6083533078a17413b257085925c00a), [3b9aff5](https://github.com/TheDancingDeveloper-org/egressy/commit/3b9aff5159d413e49300dcf529eace6e602112e9), [c7024df](https://github.com/TheDancingDeveloper-org/egressy/commit/c7024df2ec6a2cac45b340a0c6ff7dd5da56f6b2), [bdd2495](https://github.com/TheDancingDeveloper-org/egressy/commit/bdd249560db0a3b17ed6a8697772818e04990104))
- Optional IPv6 routing sends enrolled IPv6 traffic through the tunnel or fails closed. With IPv6 disabled the host and gateway reject it. See `docs/NETWORKING.md`. ([PR #41](https://github.com/TheDancingDeveloper-org/egressy/pull/41), [1747165](https://github.com/TheDancingDeveloper-org/egressy/commit/1747165d540dc0de429a1b279c3c7fb9c9c1e36e))

### Changed

- **Compatibility** The host IPv6 kill switch applies in both modes. IPv6 port publishing for enrolled clients stops working. Inbound forwarding stays IPv4-only. ([PR #41](https://github.com/TheDancingDeveloper-org/egressy/pull/41), [1747165](https://github.com/TheDancingDeveloper-org/egressy/commit/1747165d540dc0de429a1b279c3c7fb9c9c1e36e))
- `render-host-setup` installs the kill switch in one transaction before enabling forwarding. It adds IPv6 routes, starting with the unreachable route, before the IPv6 source rule. ([PR #41](https://github.com/TheDancingDeveloper-org/egressy/pull/41), [8c84c4d](https://github.com/TheDancingDeveloper-org/egressy/commit/8c84c4dcbca272558da3bb4b3acd20b53de18369))
