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

Use a direct cable or an isolated switch containing only these two endpoints. The laptop must have only the commissioning link active for IPv4 networking. A wildcard socket can receive broadcasts on other interfaces, and broadcast delivery depends on the host's interfaces. A Wi-Fi adapter, VPN, bridge or virtual NIC can therefore change both who receives an offer and where the server hears requests. A MAC filter selects a client inside a DHCP packet and supplies no interface isolation.

## Components

| Responsibility | Inputs and outputs |
| --- | --- |
| CLI and configuration | Parse the server address/prefix, fixed lease address, optional target MAC and lease duration. Validate before listening. |
| UDP transport | Check that the configured server IPv4 can be bound locally. Open an IPv4 datagram socket on wildcard port 67 with broadcast enabled. Receive client datagrams from port 68 and send replies from the same socket to port 68. |
| Wire codec | Decode the Ethernet BOOTP header, DHCP magic cookie and length-delimited options. Build a BOOTREPLY carrying the client's transaction ID and Ethernet hardware address. |
| Lease policy | Process one event at a time against one in-memory offer or binding. The event's monotonic time determines expiry. Decisions produce a reply and its destination, a silent state transition, or no action. |

The OS provides Ethernet encapsulation and UDP delivery. The bootstrap path broadcasts to `255.255.255.255:68` while the client's address is unconfigured. A portable UDP socket cannot direct an Ethernet unicast to the hardware address in `chaddr` before ARP works, so the server uses the broadcast fallback even if the client clears the broadcast flag. An ACK for a known client renewing or rebinding its lease goes to its populated `ciaddr:68`. [RFC 2131 §4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1)

Linux and macOS attach the configured source IPv4 to each outgoing message using `IP_PKTINFO`. On a gatewayless Linux link, a plain wildcard-socket broadcast can fail with `ENETUNREACH`. The Linux integration test exercises this topology. Winsock sends a limited broadcast on the active IPv4 interfaces using `SO_BROADCAST`. [Linux IP_PKTINFO](https://man7.org/linux/man-pages/man2/IP_PKTINFO.2const.html), [Darwin socket ABI](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in.h) and [Winsock sendto](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-sendto)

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
