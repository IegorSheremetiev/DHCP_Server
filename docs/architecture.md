# Architecture

A technician connects a service laptop to a DHCP-enabled Ethernet port on the target PC. The laptop already has a static IPv4 address on that link. QuickDHCP gives the PC one known address so the technician can reach its existing management service and set its permanent configuration.

## Deployment

```text
Service laptop                         Isolated Ethernet        Target PC
192.168.50.1/24                        direct or switch         DHCP client
python -m quickdhcp  UDP 67  <----------------------------->   UDP 68
                                                                192.168.50.10/24
```

```sh
python -m quickdhcp --server 192.168.50.1/24 --address 192.168.50.10
```

Use a direct cable or an isolated switch containing only these two endpoints. The operator selects its Ethernet adapter by supplying the local IPv4 address on that link. Startup requires a unique match and reports the adapter name and index. Other IPv4 interfaces may stay up. A MAC filter can further restrict which client is eligible on the commissioning segment. Restart QuickDHCP if you remove, recreate or reconfigure the selected interface during a session.

## Components

| Responsibility | Inputs and outputs |
| --- | --- |
| CLI and configuration | Parse the server address/prefix, fixed lease address, optional target MAC and lease duration. Validate before listening. |
| Adapter and transport | Resolve the local IPv4 to one OS interface. Establish ingress and egress restrictions before serving. Accept client requests from port 68 and send from port 67 to port 68. A setup failure closes the socket and exits. |
| Wire codec | Decode the Ethernet BOOTP header, DHCP magic cookie and length-delimited options. Build a BOOTREPLY carrying the client's transaction ID and Ethernet hardware address. |
| Lease policy | Process one event at a time against one in-memory offer or binding. The event's monotonic time determines expiry. Decisions produce a reply and its destination, a silent state transition, or no action. |

The OS provides Ethernet encapsulation and UDP delivery. The bootstrap path broadcasts to `255.255.255.255:68` while the client's address is unconfigured. A portable UDP socket cannot direct an Ethernet unicast to the hardware address in `chaddr` before ARP works, so the server uses the broadcast fallback even if the client clears the broadcast flag. An ACK for a known client renewing or rebinding its lease goes to its populated `ciaddr:68`. [RFC 2131 §4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1)

### Interface isolation

Clients initially broadcast from `0.0.0.0:68` to `255.255.255.255:67`. Selecting an interface by local address therefore requires an interface-level receive restriction. DHCP client fields never determine which interface a reply uses.

| Host | Request input | Reply output |
| --- | --- | --- |
| Linux | A route-netlink address dump maps the local IPv4 to its interface index, including secondary addresses. `SO_BINDTODEVICE` restricts the UDP socket before the wildcard port bind. | The same device-bound socket sends from the server port with the selected source address and interface in `IP_PKTINFO`. |
| Windows | IP Helper enumerates local unicast addresses. Winsock enables `IP_IFLIST`, adds exactly the selected interface and verifies the list before binding UDP/67. | `WSASendMsg` supplies the selected source address and interface index in `IN_PKTINFO` for both broadcast and unicast. |
| macOS | `getifaddrs` identifies the adapter. The system libpcap opens a non-promiscuous, inbound-only BPF handle on that Ethernet device. A filter selects IPv4 DHCP requests addressed to the server or its broadcast destinations. | A UDP socket bound to the server IPv4 and port 67 uses `IP_BOUND_IF` for interface scope and selects the source address for each reply. |

On macOS, Ethernet capture provides device-specific delivery of broadcasts. The reader accepts unfragmented Ethernet/IPv4/UDP requests and validates lengths and checksums. Capture takes place at the link layer, before the host's UDP input firewall. The service requires BPF device permissions and an interface that presents Ethernet frames. Use an isolated commissioning segment even when other adapters are active. [Apple BPF backend](https://github.com/apple-oss-distributions/libpcap/blob/main/libpcap/pcap-bpf.c) and [XNU broadcast delivery](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/udp_usrreq.c)

Platform API references include [Linux socket options](https://man7.org/linux/man-pages/man7/socket.7.html), [Darwin IPv4 socket options](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in.h), [Winsock interface lists](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) and [Winsock IN_PKTINFO](https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-in_pktinfo).

## Lease policy

The client key includes its Ethernet hardware address and its DHCP client identifier when supplied. The optional MAC restriction applies before the first offer. Otherwise the first eligible client holds the single slot. Transaction IDs identify exchanges within that client relationship. Pending offers last 60 seconds from the first DISCOVER. A retry updates the pending transaction ID and keeps the original deadline. A binding lasts the duration advertised in its latest ACK.

| Event | Decision |
| --- | --- |
| DISCOVER from an eligible client while available | Reserve the configured address and broadcast an OFFER. Another client must wait for the reservation or lease to end. |
| REQUEST selecting this server | For a pending offer, the owner, latest transaction and requested address must match. The ACK establishes the binding. A client with a live binding can select the same address again and recover a lost ACK. |
| REQUEST in INIT-REBOOT | The client supplies its remembered address in option 50 and omits the server identifier. ACK the matching active binding. Stay silent for an unknown or expired binding so the client can restart discovery. |
| REQUEST in RENEWING or REBINDING | The client supplies its current address in `ciaddr` and omits options 50 and 54. ACK the matching live binding and renew its deadline. |
| RELEASE from the bound owner | A release identifying this server and carrying the leased address in `ciaddr` frees the slot. |
| DECLINE matching this allocation | Quarantine the address for the rest of the run. Check the link for an address conflict before restarting. |
| Expiration | An expired offer or lease ceases to reserve the slot. |

Malformed messages, relays and requests outside this server's allocation policy receive no reply. This includes requests selecting another DHCP server and requests for a different address. This deliberately small server sends only OFFER and ACK. Sending a NAK could invalidate a client's existing configuration. [RFC 2131 §4.3.2](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.2)

Replies identify this server (option 54), advertise the lease duration in seconds (51) and include the subnet mask (1). An incoming client identifier (61) is echoed byte-for-byte. The isolated link uses on-link routing and needs no advertised router or DNS resolver. [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132.html) and [RFC 6842 §3](https://www.rfc-editor.org/rfc/rfc6842.html#section-3)

## Shutdown and restart

The operator stops the foreground process after assigning the static configuration. Shutdown closes the DHCP socket and discards the in-memory state. A PC still using DHCP can keep its previous address until lease expiry. Before reusing the service address for a different PC, disconnect the previous target, move it to its permanent address or wait for expiry. A new process has no record of leases issued by an earlier run.
