# QuickDHCP

Give a DHCP-only PC one known IPv4 address, log in to its existing management service and set its permanent static address. QuickDHCP runs in a terminal on the service computer. It uses Python 3.10 or later and the standard library.

## Commission a PC

1. Connect the service computer and target PC by Ethernet, directly or through an isolated switch. Other adapters, including Wi-Fi, can stay active. QuickDHCP serves only the adapter that owns the local IPv4 address in `--server`.
2. Give the service Ethernet adapter a static address, for example `192.168.50.1/24` (mask `255.255.255.0`). Leave the gateway and DNS empty. Choose a different, free address on the same subnet for the target, for example `192.168.50.10`. The server address must belong to exactly one adapter. The prefix supplies the subnet mask advertised to the target.
3. From the repository directory, run the appropriate command below. On Linux or macOS, use privileges for UDP/67 and adapter binding. macOS reads incoming DHCP from the selected Ethernet device using the system packet capture library. This requires BPF device access and operates before the host’s UDP input firewall. Windows requires Winsock interface lists (Windows 10 version 1803 or later, or a compatible Windows Server release).

   **Linux or macOS**

   ```sh
   sudo python3 -m quickdhcp --server 192.168.50.1/24 --address 192.168.50.10
   ```

   **Windows PowerShell**

   ```powershell
   py -3 -m quickdhcp --server 192.168.50.1/24 --address 192.168.50.10
   ```

4. Verify the adapter name in the `Listening on UDP/67` line. Connect the target or renew DHCP on its Ethernet adapter. Wait for a line such as `ACK 192.168.50.10 for 02:00:00:00:00:01`. Open the target's usual management service at `192.168.50.10` (for example SSH, HTTPS or Remote Desktop) and sign in with its existing credentials.
5. Set the permanent static configuration on the target. Applying it can disconnect the session. Stop QuickDHCP with **Ctrl+C**, put the service computer on the target's final subnet if needed, and reconnect at the permanent address. Restore the service adapter's previous settings when finished.

The default lease is **600 seconds**. To target a known device, append `--mac 02:00:00:00:00:01`. To adjust the duration, append e.g. `--lease-seconds 300`. Without a MAC filter, the first eligible client's offer reserves the address for 60 seconds. Once that client accepts, it holds the address until release or lease expiry. The server advertises the subnet mask and leaves router and DNS options absent.

## Adapter setup and troubleshooting

| Situation | Action |
| --- | --- |
| Configure the service adapter | In Windows, edit the Ethernet adapter's IPv4 properties. In macOS, open the Ethernet service's TCP/IP settings and choose manual IPv4 configuration. On Linux, select manual IPv4 in the Ethernet connection profile. Write down the original settings first. |
| Address missing or assigned to multiple adapters | Verify the address and prefix on the service interface with `ip -4 address` (Linux), `ifconfig` (macOS), or `ipconfig` (Windows). |
| Cannot scope the DHCP socket or open DHCP input | Check the reported adapter, platform support and process privileges. The server exits if it cannot restrict service to that adapter. |
| Cannot bind UDP/67 | Check privileges and whether another DHCP service, Internet Sharing or a hotspot already owns the port. |
| Listening, but no OFFER or ACK | Check link status, IPv4 DHCP on the target, the optional MAC filter and the isolated adapter. Verify that the service adapter's firewall permits incoming UDP/67 and outgoing UDP/68. A target trying an old cached lease may take time to restart discovery. |
| macOS reports no broadcast route | Set the manual IPv4 address in the Ethernet network service in System Settings. Alongside the subnet route, macOS installs a per-interface route to `255.255.255.255`. |
| ACK, but login fails | Verify the address reported by the target, its local firewall and management service, and the service computer's route to the target. An ACK confirms the server sent a reply. A successful management connection confirms reachability. |
| Client declined the address | Resolve the address conflict or choose another free address, then restart. A matching DECLINE suspends all offers for the rest of the run. |

## Project documentation

- [Features and acceptance criteria](docs/requirements.md)
- [Architecture and DHCP behavior](docs/architecture.md)
- [Implementation tasks](docs/tasks.md)
- [Tests, interoperability evidence and field acceptance](docs/testing.md)

Run `python -m quickdhcp --help` to see the CLI options and `python -m unittest discover -s tests -v` to run the portable suite from the checkout. The [license](LICENSE) is GPLv3.
