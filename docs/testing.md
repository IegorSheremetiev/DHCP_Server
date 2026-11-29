# Verification

## Portable tests

From the repository root with Python 3.10 or later, run

```sh
python -m unittest discover -s tests -v
python -m quickdhcp --help
```

The suite constructs Ethernet DHCP datagrams independently of the server codec. It checks wire fields, destinations, lease timers and identity across retransmissions, foreign clients, release, decline and invalid packets. CLI tests cover invalid configuration, socket failures, client port handling, interruption and closure. Platform-specific tests exercise native address resolution, scoped sockets and reply source ports on loopback, plus explicit scoping failures. The suite runs without DHCP port privileges.

## Linux Ethernet integration

From the repository root on Linux, run

```sh
bash tests/linux-ethernet.sh
```

Requirements are Python 3, Bash, util-linux (`unshare`, `nsenter`), iproute2, GNU coreutils, curl and BusyBox with the `udhcpc` applet. The script creates fresh network and process namespaces and two virtual Ethernet pairs. Each pair connects the service computer to a separate client namespace. It needs permission to create user and network namespaces. On hosts that restrict unprivileged namespaces, use an authorized root shell or the Linux CI job.

The test launches the production CLI on UDP/67 with static `192.168.50.1/24`. The competing adapter carries the default route. Stock BusyBox sends a DISCOVER on that foreign link first. A packet monitor confirms it arrived and checks the link for any DHCP server traffic throughout the test. Stock BusyBox obtains a lease over Ethernet. Its event hook applies the IPv4 address and mask received on the wire and checks the server identifier and lease length. The test fetches a page by TCP at the leased address, verifies the server log and exercises Ctrl+C shutdown. Startup checks also exercise a missing local address and an address assigned to both adapters. Namespace teardown removes all virtual endpoints.

## macOS Ethernet integration

On macOS, run `sudo -n "$(command -v python3)" -m tests.macos-ethernet` from the checkout. The test creates two temporary pairs of native `feth` interfaces. Peer observations verify that the receiver accepts valid DHCP broadcasts on the selected link and ignores requests on the foreign one. The selected peer must see a UDP/67 limited broadcast to port 68 while the foreign peer sees none. For the synthetic service link, the test adds the same interface-scoped broadcast host route that the macOS network service normally installs. It removes the disposable interfaces at exit. [Apple network service route setup](https://github.com/apple-oss-distributions/configd/blob/main/Plugins/IPMonitor/ip_plugin.c#L2773-L2784)

## Results

| Environment | Evidence | Result |
| --- | --- | --- |
| Debian 13, Python 3.13.5 | Portable suite | 37 passed, 2 Windows-native tests skipped |
| Linux 6.12.118, BusyBox udhcpc 1.37.0 | Isolated virtual Ethernet with real UDP ports 67 and 68 | Foreign DISCOVER observed, zero DHCP replies on the foreign link, selected client acquired `192.168.50.10/24` for 300 seconds, TCP request succeeded |
| GitHub-hosted Linux, Windows and macOS | Portable suite, native loopback UDP and CLI help. The Linux and macOS jobs additionally run the respective two-link Ethernet checks. | See the [test workflow runs](https://github.com/IegorSheremetiev/DHCP_Server/actions/workflows/test.yml) for the revision under test. |
| Physical Ethernet, target login and permanent configuration | Field procedure below | Pending operator validation |

## Physical acceptance (A8 and A9)

1. Record service OS, Python version, target OS or firmware, target MAC and management protocol. Use the isolated adapter setup in the [operator guide](../README.md).
2. Start the server, request a lease from the target's real DHCP stack and record the OFFER/ACK and the address and prefix displayed by the target.
3. From the service computer, sign in to the target by the leased IP. Apply the desired static configuration through that session.
4. Stop the server with Ctrl+C. Reconnect the service computer to the final subnet and log in at the permanent address. Verify the target retains its static configuration after a link reconnect.
5. Record the observed result for that host/target pair. For physical interface isolation, attach a second controlled link and verify that its DHCP client cannot reserve the lease and sees no replies while the selected client acquires or renews. Repeat for each host platform being qualified.
