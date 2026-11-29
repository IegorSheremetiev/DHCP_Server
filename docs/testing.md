# Verification

## Portable tests

From the repository root with Python 3.10 or later, run

```sh
python -m unittest discover -s tests -v
python -m quickdhcp --help
```

The suite constructs Ethernet DHCP datagrams independently of the server codec. It checks wire fields, destinations, lease timers and identity across retransmissions, foreign clients, release, decline and invalid packets. CLI tests cover invalid configuration, socket failures, client port handling, interruption and closure. One test sends an ordinary UDP reply between two ephemeral loopback ports using the native OS transport. The suite runs without DHCP port privileges.

## Linux Ethernet integration

From the repository root on Linux, run

```sh
bash tests/linux-ethernet.sh
```

Requirements are Python 3, Bash, util-linux (`unshare`, `nsenter`), iproute2, GNU coreutils, curl and BusyBox with the `udhcpc` applet. The script creates fresh network and process namespaces and a virtual Ethernet pair. It needs permission to create user and network namespaces. On hosts that restrict unprivileged namespaces, use an authorized root shell or the Linux CI job.

The test launches the production CLI on UDP/67 with static `192.168.50.1/24` and **no default route**. Stock BusyBox obtains a lease over Ethernet. Its event hook applies the IPv4 address and mask received on the wire and checks the server identifier and lease length. The test fetches a page by TCP at the leased address, verifies the server log and exercises Ctrl+C shutdown. Namespace teardown removes both virtual endpoints.

## Results

| Environment | Evidence | Result |
| --- | --- | --- |
| Debian 13, Python 3.13.5 | Portable suite | 23 tests passed |
| Linux 6.12.118, BusyBox udhcpc 1.37.0 | Isolated virtual Ethernet with real UDP ports 67 and 68 | Client acquired `192.168.50.10/24` for 300 seconds, TCP request succeeded, server stopped cleanly |
| GitHub-hosted Linux, Windows and macOS | Portable suite, native loopback UDP and CLI help. Linux additionally runs the virtual Ethernet integration. | See the [test workflow runs](https://github.com/IegorSheremetiev/DHCP_Server/actions/workflows/test.yml) for the revision under test. |
| Physical Ethernet, target login and permanent configuration | Field procedure below | Pending operator validation |

## Physical acceptance (A8)

1. Record service OS, Python version, target OS or firmware, target MAC and management protocol. Use the isolated adapter setup in the [operator guide](../README.md).
2. Start the server, request a lease from the target's real DHCP stack and record the OFFER/ACK and the address and prefix displayed by the target.
3. From the service computer, sign in to the target by the leased IP. Apply the desired static configuration through that session.
4. Stop the server with Ctrl+C. Reconnect the service computer to the final subnet and log in at the permanent address. Verify the target retains its static configuration after a link reconnect.
5. Record the observed result for that host/target pair. Repeat on each physical platform being qualified.
