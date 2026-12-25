# pcap-path

[日本語](README.ja.md)

Give it packet captures (pcap / pcapng) and it writes **one self-contained HTML file that draws the network path of the traffic and replays the packets on it**.

![Screenshot](docs/screenshot.png)

- One Python file, standard library only. Copy `pcap-path.py` and run it. If `tshark` is installed, its Info column is used too.
- Captures taken at several places at the same time are matched packet by packet, and clock skew between hosts is corrected.
- Works from the command line or as a small upload page for a team.
- Never sends captured packets to the network, and never changes the input files.

## Quick start

```bash
# One file
python3 pcap-path.py capture.pcapng -o out.html

# Several capture points (HOST:POINT=FILE). Use the same host name for files taken on the same host
python3 pcap-path.py esx2:vm1=a.pcapng esx2:vmnic1=b.pcapng fw1:inside=c.pcapng -o out.html \
    --name 00:50:56:00:00:01=gw1 --name 10.20.0.11=vm1

# A directory. Names such as esx1 or fw1 in a file name are used as the host name
python3 pcap-path.py captures/ --ip 10.40.0.100

# Upload page on http://127.0.0.1:8080
python3 pcap-path.py --serve 8080
```

Written for Python 3.7 or later; so far tested only on Python 3.14 on Linux.

## What it shows

- The devices passed, addresses before and after NAT, tunnel sections (GENEVE / VXLAN / GRE / IPIP), MPLS labels, and the time spent in each section
- Packets that disappear on the way, unanswered requests, retransmissions, RST, ICMP errors (such as MTU too small)
- MAC changes of an IP (failover or duplicate address), and which back-end connection belongs to which load balancer connection
- TLS and DNS failures, BGP and BFD sessions going down

| | Detected |
|---|---|
| TLS | Alert reason (expired certificate, unknown CA, version or cipher mismatch, ...) and who sent it; connection cut or no answer after the ClientHello; an answer that is not TLS. The server name (SNI) is shown |
| DNS | SERVFAIL, REFUSED, NXDOMAIN and so on. Misses of reverse lookups and of names with a search suffix are listed as Info |
| BGP | Reason and sender of a NOTIFICATION; close without one; sessions that went quiet and were replaced; time until established again |
| BFD | Reason, which side noticed first, time since the last packet of the peer, time to recovery. BFD inside GENEVE is read as well |

- In TLS 1.3 the reason a client refuses is encrypted ("refused by the client"). Look at the log of the client. A monitoring check can look the same.
- The TLS server name may be unreadable when the ClientHello is split over two packets. DNS inside DoH / DoT is not visible.
- BGP is read on TCP 179 and BFD on UDP 3784 / 4784 / 6784 / 7784 only.

## Options

| Option | Use |
|---|---|
| `--ip` / `--port` | Only the traffic involving this address or port, including its form after NAT |
| `--from TIME` / `--to TIME` | Only this time range: `14:05`, `14:05:30.5`, `"2026-01-31 14:05"`, or seconds from the start of the capture (`90`) |
| `--tz +09:00` | Time zone of `--from` / `--to` and of the page (default: that of this machine) |
| `--name IP_or_MAC=NAME` / `--names FILE` | Names in the diagram. MACs given the same name become one device |
| `--max-packets N` | Maximum packets stored in the HTML (default 40000). The analysis always uses all |
| `--no-tshark` / `--no-clock` | Do not use tshark / do not correct clock skew |
| `--good [HOST:POINT=]FILE` | Capture taken while it worked (repeatable, directory accepted). Lists what differs |
| `--extract FILE` / `--around SEC` | Write the original packets around the problems (default 2 seconds) to a pcapng |
| `--anonymize` | Replace addresses and names. The key goes to `OUT.key.txt` |
| `--serve [ADDR:]PORT` | Run the upload page |

**Time range.** Packets outside the range are skipped, so large captures become fast and need less memory. Times are those written in the file, before clock correction. Without a date, the day the capture starts is assumed. `--good` captures are always used whole.

## Reading the diagram

The numbered circles are capture points, the places where packets were captured. Their names are listed under the diagram. The replay follows the numbers in order. It is slowed down so that you can see it; the real elapsed time is shown at the top left of the diagram and in the table.

Click a device to name it. "Names" at the top right edits, loads and saves all names. The saved file works with `--names`, and "Save page with names" saves the HTML with the names in it.

**Packet comments** in a pcapng are kept, listed under "Packet comments", and searchable in the filter. The `CAPPT ...` metadata that VMware's pktcap-uw adds to every packet is not counted; show it with "Show pktcap-uw metadata".

**TCP tab.** Round trip on the client and server side, server response time without the network, retransmissions, time stopped by a zero window, and MSS for each connection. It reports slow servers (0.5 s or more), MSS rewritten on the way, and suspected MTU black holes. Round trips need the SYN in the capture.

## Comparing with a good run

```bash
python3 pcap-path.py bad/ --good ok/ -o diff.html
```

Lists differences in path, loss, missing answers, NAT, tunnels, RST, retransmissions, response time and the MAC that holds an IP. Capture at the same places with the same file names for the best result. Conversations are paired by peer and service port. Times count as worse only when they are at least twice as long and at least 0.3 ms longer (2 ms between hosts with different clocks). Paths are not judged when the capture points differ.

## Sharing results

**The HTML holds IP and MAC addresses, HTTP paths, DNS names and packet comments.** It does not hold payload or the part of a URL after `?`. Check it before passing it on.

- `--anonymize` replaces IP addresses, MAC addresses (the vendor part stays), DNS and TLS names, host, point and device names, and file names. It drops URLs, comments and tshark details. **Times, ports, VLANs, VNIs and the text of `--title` stay.** Do not pass on `*.key.txt`.
- `--extract` writes the original packets, **payload included**. The findings are added as packet comments; find them in Wireshark with `frame.comment contains "pcap-path"`. It cannot be combined with `--anonymize`.

Inputs are opened read-only. If an output would overwrite an input, the tool stops with an error. Other existing files, such as an earlier HTML, are overwritten without asking.

## Upload page

```bash
python3 pcap-path.py --serve 8080                                   # this machine only
python3 pcap-path.py --serve 0.0.0.0:8080 --password-file pw.txt    # other people too
```

Drop captures in the browser, then open the diagram or save it as one HTML file. Time range, good run, problem pcapng and anonymizing can be chosen on the page. To run it as a service, use [`pcappath/pcap-path.service`](pcappath/pcap-path.service) (steps at the top of the file; not yet tested on a real VM).

| Option | Use |
|---|---|
| `--password-file FILE` | Ask for the password on the first line of FILE (any user name) |
| `--max-upload MB` | Largest upload per analysis (default 500) |
| `--keep HOURS` | Delete results after this time (default 24) |
| `--timeout SEC` | Stop an analysis after this time (default 900) |

- **Traffic is plain HTTP.** Put a reverse proxy with TLS in front of it if the network is not trusted. Do not expose it to the internet as it is.
- Uploaded captures are deleted right after the analysis. Results are deleted when their time is up or the server stops.
- Result URLs cannot be guessed, but **anyone who has the URL can open the result** (the password is also needed if set).
- Analyses run one at a time in the order they came. The page shows how many are ahead.
- A time range does not reduce the upload: the whole file is sent.
- Memory is about 2 to 4.5 KB per packet (measured: 0.45 GB for 100,000 packets, 2.1 GB for 1,000,000). An analysis stops at 3/4 of the physical memory. 2 cores, 8 GB of memory and 20 GB of free disk are a reasonable start.

## Uploading from the command line

`pcap-upload.py` sends captures to the upload page, waits, and prints the findings and the link to the diagram. It is one file as well, so copy it to the machine that holds the captures.

```bash
cp .env.example .env && chmod 600 .env                  # then write the address and password into it
python3 pcap-upload.py capture.pcapng
python3 pcap-upload.py esx1:vmnic1=a.pcapng esx2:vmnic1=b.pcapng --title "Case 1234" --extract --save results/
URL=$(python3 pcap-upload.py -q capture.pcapng)         # only the link
```

```
Server    https://pcap.example.com/
Captures  a.pcapng  12.3 MB  as esx1:vmnic1
Done      uploaded 12.3 MB in 1.9 s, analyzed in 2.4 s

Findings (2)
  [HIGH] 10 packets disappear after esx1 vmnic1  [at 7.185 s]
  ...

Download            https://pcap.example.com/r/...?download
Available until     2026-01-31 14:05, or until the server restarts
Anyone who has the link and the password can open the result.

Open in a browser:  https://pcap.example.com/r/...
```

- Run on the server itself with `--server http://localhost:PORT`, it prints the link with the address of the machine, so that others can open it.
- Results sent this way are not listed under "Earlier results from this browser"; keep the link.
- Capture points, `--good`, `--ip`, `--port`, `--from`, `--to`, `--name`, `--title`, `--extract`, `--anonymize` and so on work as in `pcap-path.py`.
- The server and its password can be given in three ways. Options come first, then the environment, then the file:

  | | Server | Password |
  |---|---|---|
  | Option | `--server URL` | `--password-file FILE`, or `--password PASSWORD` (visible in the process list) |
  | Environment | `PCAP_PATH_SERVER` | `PCAP_PATH_PASSWORD` |
  | `.env` | `PCAP_PATH_SERVER=...` | `PCAP_PATH_PASSWORD=...` |

  `.env` is read from the current directory. If there is none with these settings and no server is given, the one next to `pcap-upload.py` is used, so several people can share one copy of the script; they need read access to both files. Use `--env-file FILE` for another place. If the server needs a password and none is set, you are asked.
- `--save DIR` also downloads the result, `--open` opens it in the browser, `--full` prints the path of each conversation.
- For a certificate of your own CA, use `--cacert FILE`. With plain HTTP to another machine, a warning is shown.
- Ctrl-C during the upload removes what was sent. During the analysis, the analysis goes on and the link is printed.
- The exit code is 0 when the analysis was done, whether or not problems were found.
- A reverse proxy must allow large uploads. In nginx, set `client_max_body_size 500m;` (the default is 1 MB).

## Supported traffic

Any Ethernet / IP capture works, wherever it was taken.

| | |
|---|---|
| Decoded to the inside | VLAN / QinQ, GENEVE, VXLAN, VXLAN-GPE, GRE, IPIP / 6in4, MPLS (L3VPN and pseudowire), PPPoE, IPv4 / IPv6, `tcpdump -i any`, raw IP (tun), unencrypted Wi-Fi data frames |
| ERSPAN (II / III) | The mirrored frames are decoded, and each session becomes its own capture point |
| EVPN | Anycast gateways of symmetric IRB (same MAC on every leaf) are found and drawn as one device per leaf. Name VTEPs with `--name 9.9.9.1=leaf1` |
| VMware NSX | The distributed router, which has the same MAC on every host, is drawn per host |
| Not decoded | IPsec (ESP), encrypted Wi-Fi |
| Not in the diagram | Devices that do not change the MAC (L2 switches, transparent firewalls). Underlay routers that carry a tunnel are drawn as the tunnel line |

## Limits

- **"Disappear" means "not seen at the next capture point".** The tool cannot tell a drop from a packet that the capture missed. Capture before and after the suspected device.
- Devices are told apart by MAC address. A router with a different MAC on each interface may appear as two devices unless both sides were captured. Give both the same `--name` to join them.
- Clock skew is estimated from traffic in both directions. With one direction only it is approximate.
- Without uplink captures, EVPN leaves are told apart by host name, so give one.
- Load balancer connections are paired by the HTTP request or the first data. Connections that the load balancer re-encrypts with TLS cannot be paired.

## Samples

GitHub shows these as source. Download one and open it in a browser. They come from a throwaway Linux lab and from synthetic data.

| File | Content |
|---|---|
| [`linux-routed.html`](samples/linux-routed.html) | SNAT, drops inside a router, MTU too small, RST, 60 ms of delay; captured at 5 places |
| [`linux-evpn.html`](samples/linux-evpn.html) | EVPN symmetric IRB: leaf1, VXLAN, leaf2, and VXLAN dropped at leaf2 |
| [`linux-mpls.html`](samples/linux-mpls.html) | PE1, P, PE2 with label swapping |
| [`linux-erspan.html`](samples/linux-erspan.html) | One file from an ERSPAN collector, split into the two mirrored ports |
| [`linux-bgp-bfd.html`](samples/linux-bgp-bfd.html) | Loss in one direction takes BFD and BGP down, then recovery |
| [`linux-tls.html`](samples/linux-tls.html) | Six kinds of TLS failure |
| [`synthetic-fw-drop.html`](samples/synthetic-fw-drop.html) | Packets disappear inside a firewall |

## Development

`pcap-path.py` is generated. Edit `pcappath/src/`, then:

```bash
python3 pcappath/build.py
python3 pcappath/tests/run_tests.py
```

`pcappath/tests/linux-lab.sh` and `control-lab.sh` build the lab behind the samples with network namespaces in one container. Tests that need those captures are skipped when `pcap-evidence/linux-lab/` is missing.

```bash
mkdir -p pcap-evidence/linux-lab
docker run -d --name pcaplab --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$PWD/pcap-evidence/linux-lab:/out" nicolaka/netshoot sleep 3600
docker cp pcappath/tests/linux-lab.sh pcaplab:/lab.sh
for s in routed evpn mpls gre ipip; do docker exec pcaplab /lab.sh $s; done
docker exec pcaplab chown -R "$(id -u):$(id -g)" /out; docker rm -f pcaplab
```

This loads kernel modules such as veth, vxlan, mpls_router and sch_netem on the host until the next reboot.
