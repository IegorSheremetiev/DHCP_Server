# Features and acceptance criteria

QuickDHCP assigns one temporary address to one PC on an isolated Ethernet link. Success means that the PC receives the chosen address and the technician can reach a management service that the PC already provides. The technician configures the static address using that service.

## Configuration

| CLI input | Contract |
| --- | --- |
| `--server` | Selects the unique adapter owning this exact local IPv4 address. Requires an explicit prefix from /1 through /30. The example uses `192.168.50.1/24`. |
| `--address` | Required fixed client IPv4 host address on the same subnet, distinct from the server. Both endpoints must be usable unicast addresses. |
| `--mac` | Optional unicast Ethernet MAC, for example `02:00:00:00:00:01`. Other client MACs receive no offer. |
| `--lease-seconds` | Finite lease duration of 1 through 4,294,967,294 seconds. Default 600. |

## Acceptance

| ID | Observable result | Verification |
| --- | --- | --- |
| A1 | Invalid addressing, subnet endpoints, invalid MACs and out-of-range lease durations fail before the server listens. | Exercise valid and invalid CLI inputs, including both lease limits. |
| A2 | An eligible Ethernet client receives the requested fixed address, mask, server identifier and lease duration. The client identifier is preserved when present. | Check fields in OFFER/ACK, then inspect the target's actual lease. |
| A3 | A competitor cannot take a live offer or binding. With a MAC specified, only the configured target can acquire the slot. | Interleave two client identities and repeat the exchange with a MAC restriction. |
| A4 | A lost reply can be recovered by a retry. The current owner can renew and rebind. Unknown cached addresses, foreign server selections and mismatched requests receive no ACK. | Feed packet sequences to the lease policy and compare reply type, destination and state. |
| A5 | An unanswered offer expires after 60 seconds. An active binding expires at its advertised deadline or becomes available after a matching RELEASE. A matching DECLINE prevents reuse until restart. | Advance the policy clock across each deadline and exercise RELEASE and DECLINE. |
| A6 | A malformed or relayed datagram cannot acquire or change the binding. The server can process a subsequent valid client request. | Send a malformed option, truncated BOOTP header or relayed request before a valid DISCOVER. |
| A7 | The operator sees startup failures, can identify the assigned address, interrupt the foreground process and restart it. | Check help, failure diagnostics, lease events and clean socket closure. |
| A8 | A stock DHCP client accepts the lease on an isolated cable, the technician reaches its enabled management service, changes its static address and stops QuickDHCP. | Perform the physical acceptance procedure for each claimed host OS and record OS, client and result. |
| A9 | Only DHCP arriving on the adapter selected by `--server` can reserve or renew a lease. All replies leave on that adapter, even with a competing default route. Missing or ambiguous addresses and failures to establish interface scoping stop startup. | Exercise two active links, observe the foreign link during a full acquisition, and test startup failures. |

## Deployment assumptions and limits

- Windows, Linux and macOS are portability targets for the standard-library Python implementation. Actual broadcast routing, firewall rules and UDP/67 permissions depend on the host. Record physical and OS-specific results separately from automated tests.
- Use an isolated commissioning segment with one server and one DHCP-capable target. Other interfaces on the service computer may stay active. Reserve both selected host addresses for this setup. The tool assumes the offered address is free and relies on a matching client DECLINE to report a discovered conflict.
- The operator owns adapter configuration and access to the target's management service. The tool runs in the foreground, keeps one in-memory allocation and supplies IPv4 subnet configuration. DHCPv6, relay service, pools, persistent leases, router/DNS provisioning and remote configuration of the PC are outside scope.

See the [architecture](architecture.md), [verification procedure](testing.md) and [implementation tasks](tasks.md).
