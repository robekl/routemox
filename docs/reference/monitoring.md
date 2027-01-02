# Monitoring: Prometheus, Home Assistant, Suricata, scripts and syslog

What other programs can read from the routers, and how the routers send their logs to another machine.

## Reading the state

Programs can only read: nothing can be changed this way.

| Address | Format | What it says |
|---|---|---|
| `/metrics` | Prometheus text format 0.0.4 | Health of both routers, traffic, CAKE's tins, number of devices |
| `/api/v1/status` | JSON | Health of both routers, traffic |
| `/api/v1/devices` | JSON | Every device with its name, IPv4 and IPv6 addresses, MAC address and network, and whether it is here |
| `/api/v1/connection` | JSON | Which device has a connection that a sensor saw at the WAN. See [Which device was it?](#which-device-was-it) |

Ask at the gateway address of a network that may open the web page, for example `https://10.10.10.1/metrics`, or at any name that leads there.
The active router then answers, also after a failover, and tells about both routers. Each router answers at its own address too, for which the
built-in certificate is not valid. The idle router leaves out the traffic, because its WAN is down, and its list of devices is up to <!-- idle_list -->5 minutes old.

### Keys

- **Each program gets a key of its own.** An admin makes it on the page "Monitoring", after entering their password. The
  page shows it once. There can be <!-- most_keys -->20 keys.
- **A key can read the state, the traffic, and how many devices are in each network.** Whether it can also read the list of devices is a choice, because that
  list tells who is at home. Looking up connections is another choice, because the answer tells who talked to whom.
- **It is sent in the header** `Authorization: Bearer KEY` (RFC 6750).
- **Only over HTTPS.** Over HTTP, the router refuses every key, also a right one (403). If you turned HTTPS off, nothing can be read.
- **Removing a key** counts at once on a router that is running. A router that is off fetches the new list after it has started.
- **The page shows when each key was used last,** to the hour, so that you notice one that nobody needs any more. The timeline tells who made or removed a key, not
  each use.
- **The routers keep only a hash of each key** (SHA-256), in `/etc/routemox/keys.json` on both. Keys are not in the history of the settings or in
  the backup file.

Errors come as plain text: 400 if a lookup is not complete, 401 without a right key, 403 if the key may not read that address, 429 after more than 120 requests a minute from one device (20 a second for lookups),
and 503 while the router does not know the answer, for example in the first seconds after its start.

### Prometheus

[Prometheus](https://prometheus.io) is an excellent open-source monitoring system. This is what it needs to read from the routers:

```yaml
scrape_configs:
  - job_name: routemox
    scrape_interval: 30s
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/routemox-key
    tls_config:
      ca_file: /etc/prometheus/routemox.crt
    static_configs:
      - targets: ["routemox.home.arpa:443"]
```

`ca_file` is for the built-in certificate, which Prometheus does not know. This command saves it on the computer with Prometheus:

```sh
openssl s_client -connect routemox.home.arpa:443 </dev/null | openssl x509 >/etc/prometheus/routemox.crt
```

Compare its fingerprint (`openssl x509 -noout -fingerprint -sha256 -in /etc/prometheus/routemox.crt`) with the one on the router
(`openssl x509 -noout -fingerprint -sha256 -in /etc/routemox/tls/built-in.crt`). With a certificate from
Let's Encrypt, leave out `tls_config` and use the name in the certificate.

| Name | Labels | What it says |
|---|---|---|
| `routemox_info` | `router`, `container`, `version` | Always 1. The labels are the information |
| `routemox_router_answers` | `router` | 1 if the router answers |
| `routemox_router_active` | `router` | 1 for the active router |
| `routemox_router_maintenance` | `router` | 1 while the router is in maintenance |
| `routemox_router_fault` | `router`, `fault` | 1 while this is wrong: `firewall`, `dhcp`, `dns`, `inside-network`, `settings`, `backup`, `public-name`, `wireguard`, `certificate`, `logs` |
| `routemox_internet_up` | | 1 while the active router has internet access |
| `routemox_leases_synced` | | 1 while both DHCP servers have the same leases. Only with two routers |
| `routemox_settings_waiting` | | 1 while a change of the settings waits to be confirmed |
| `routemox_wan_receive_bytes_total` | `router` | Bytes that came in through the WAN |
| `routemox_wan_transmit_bytes_total` | `router` | Bytes that left through the WAN |
| `routemox_internet_delay_seconds` | | Delay of the pings that check internet access |
| `routemox_internet_loss_ratio` | | Share of these pings without an answer, from 0 to 1 |
| `routemox_cake_delay_seconds` | `router`, `direction`, `tin` | How long packets wait in a CAKE tin. Missing while no packet goes through it |
| `routemox_cake_arrived_bytes_total` | `router`, `direction`, `tin` | Bytes that came into the tin, those of dropped packets too |
| `routemox_cake_dropped_packets_total` | `router`, `direction`, `tin` | Packets that the tin dropped |
| `routemox_devices` | `network` | Devices with a valid DHCP lease |

- **Each router counts its own traffic,** and only the active one tells its numbers. For the traffic of the internet connection, also across a failover, add them up:
  `sum without (router) (rate(routemox_wan_receive_bytes_total[5m]))`.
- **`direction`** is `up` or `down`. Uploads have the tins `voice`, `video`, `best` (Best Effort) and `bulk`. Downloads have one, `all`. The values for CAKE are there while
  [traffic shaping](web-page.md#graphs) is on.
- **How new the values are:** the state is up to a second old, the traffic up to 10 seconds, the number of devices up to <!-- list_new -->30 seconds. While the DHCP server does not answer, the number of devices goes missing
  after <!-- list_ends -->11 minutes, because nobody knows it.

Two alerts as a start:

```yaml
groups:
  - name: routemox
    rules:
      - alert: RouterFault
        expr: routemox_router_fault == 1
        for: 5m
      - alert: NoStandbyRouter
        expr: routemox_router_answers == 0
        for: 5m
```

### Home Assistant

[Home Assistant](https://www.home-assistant.io) is the wonderful open-source center of many smart homes. The [RESTful integration](https://www.home-assistant.io/integrations/rest/) makes several sensors from one request. In `configuration.yaml`:

```yaml
rest:
  - resource: https://10.10.10.1/api/v1/status
    headers:
      Authorization: !secret routemox_key
    verify_ssl: false
    scan_interval: 30
    sensor:
      - name: "Active router"
        value_template: "{{ value_json.active }}"
        availability: "{{ value_json is defined }}"
      - name: "Download"
        value_template: "{{ value_json.internet.download_bits_per_second }}"
        availability: "{{ value_json is defined and value_json.internet.download_bits_per_second is not none }}"
        device_class: data_rate
        unit_of_measurement: bit/s
    binary_sensor:
      - name: "Internet"
        value_template: "{{ value_json.internet.up }}"
        availability: "{{ value_json is defined }}"
        device_class: connectivity
  - resource: https://10.10.10.1/api/v1/devices
    headers:
      Authorization: !secret routemox_key
    verify_ssl: false
    scan_interval: 60
    binary_sensor:
      - name: "Kim's phone"
        value_template: >
          {{ value_json.devices | selectattr("mac", "eq", "02:00:00:00:00:52") | selectattr("here") | list | count > 0 }}
        availability: "{{ value_json is defined }}"
        device_class: connectivity
```

In `secrets.yaml`, the line is `routemox_key: "Bearer routemox_…"`, with the word `Bearer`.

- **`availability`** matters. While the router answers with an error, for example right after its start, Home Assistant otherwise counts a `binary_sensor` as off: a phone
  would seem to have left.
- **`verify_ssl: false`** is for the built-in certificate. Somebody in the same network who poses as the router could then read the key. With a certificate from
  Let's Encrypt, leave the line out and use the name in the certificate.
- **A device with a DHCP lease counts as here until the lease ends.** So a phone that leaves is noticed up to one lease time later. A shorter
  lease time for its network makes that quicker.
- **Phones may change their MAC address.** Turn that off on the phone for your own Wi-Fi, or make a reservation for the address that it uses there.

### Which device was it?

Suricata and Zeek, two excellent open-source sensors, can watch the cable between the router and the modem. There, every device at home has the same IPv4 address, because of NAT. This tells which one it was:

```sh
curl --cacert routemox.crt -H "Authorization: Bearer $KEY" \
  "https://routemox.home.arpa/api/v1/connection?protocol=tcp&outside=192.0.2.7&outside_port=443&wan_port=41003"
```

`routemox.crt` is the built-in certificate, see [Prometheus](#prometheus). With one from Let's Encrypt, leave `--cacert` out.

| In the request | What it is |
|---|---|
| `protocol` | `tcp` or `udp` |
| `outside`, `outside_port` | IP address and port of the other side on the internet |
| `wan_port` | Port on your side, as the sensor saw it |
| `wan` | Address on your side, as the sensor saw it. For IPv6 it is needed, and is the device's own address. For IPv4, the router takes its present public address without it |

| In the answer | What it says |
|---|---|
| `found` | Whether the active router knows this connection. If not, everything else is `null` |
| `inside_address`, `inside_port` | The side at home, before NAT |
| `opened_from` | `inside`, or `internet` for a connection through a port forward |
| `mac`, `name`, `network` | The device, as in the list of devices. A WireGuard device has its name, the network `(vpn)`, and no MAC address |
| `router` | `a` or `b` if it was a connection of a router itself, such as DNS. The devices ask the router, and the router asks the internet: so an alert about a DNS query leads here |

- **The right covers every connection that the router knows,** also one between two of your networks, if the key's owner asks with its addresses and ports.
- **Ask at once,** and keep the answer. A connection that ended is known for about <!-- connection_known -->2 minutes more, and Routemox keeps no record of it after that. A connection that is open can be looked up at any time.
- **A late answer can name another device:** once a connection is forgotten, another device can get the same port to the same server.
- **The name comes from the list of devices,** and a device can claim the address of another one. So the answer helps to find a device, and proves nothing.
- **Ask at the gateway address.** Only the active router knows the connections. The other one answers with 503, and not with `"found": false`.
- **From an alert to the request:** in Suricata's EVE records, `proto`, `src_ip`, `src_port`, `dest_ip` and `dest_port` have all of it. Which side is yours depends on who sent the packet.
  In Zeek, a script can ask with `ActiveHTTP::request`, and Wazuh, a great open-source SIEM, can do it with an integration of your own.

### The JSON

Later versions may add fields. They do not remove or rename any at these addresses.

`/api/v1/status`:

| Field | What it says |
|---|---|
| `active` | `a` or `b`, or `null` if no router says that it is active |
| `internet.up` | Whether the active router has internet access |
| `internet.download_bits_per_second`, `.upload_bits_per_second` | Traffic of the last 6 seconds measured. `null` right after a failover |
| `internet.delay_ms`, `.loss_percent` | From the pings that check internet access |
| `routers.a`, `routers.b` | `answers`, `active`, `maintenance`, `faults` (a list, see `routemox_router_fault`), `version`, `container` |
| `leases_synced` | Whether both DHCP servers have the same leases. `null` with a single router |
| `settings_waiting` | Whether a change of the settings waits to be confirmed |

`/api/v1/devices` has `at`, when the list was made, and `devices`. Each MAC address is there once, also devices that left and reservations that nobody uses:

| Field | What it says |
|---|---|
| `mac` | MAC address |
| `name` | Name of its reservation, or the one that it sent to the DHCP server. Can be empty |
| `address`, `network` | IP address and network, or the last ones known |
| `here` | Whether its DHCP lease is valid. Without one: whether it began a connection within the last lease time of its network, and not only while it still had a lease |
| `lease` | Whether it has a valid DHCP lease. A device without one that is `here` has a static address, or only IPv6 |
| `last_renewal` | When it last asked for its address. `null` if it never did |
| `ipv6` | The IPv6 addresses that it used in the last <!-- seen_days -->2 days, the newest first, as a list of `address`, `network` and `last_seen`. At most <!-- seen_most -->20 in each network |

Times are in seconds since 1970, UTC. What is not known is `null`.

**Where the IPv6 addresses come from:** devices choose them by themselves, and most change one of them every day (RFC 8981). The firewall notes the address and the MAC address of
each new connection to the router or through it, and of each question whether a new address is free (RFC 4862, section 5.4.2). So a new address is usually known before
its first use. A device with a static address that keeps one connection open for hours and begins no other one seems to have left. What devices send to each other within one network does not pass the router, and the router does not learn from it. A device can claim any address of its
network, and any MAC address, so the list helps to find a device, and proves nothing. What is claimed in one network changes nothing in the address lists of the others. For a device without a lease, the network where its MAC address was seen last counts as its place. The list keeps addresses that a device no longer uses, to find out later who had one.

### How it is built

A small program of its own answers, `routemox-monitor`. nginx handles HTTPS and passes on only the address, the values after it, the key, and whether HTTPS was used (SCGI).
The program runs as a user that exists only while it runs, without access to the network, and reads what the watch service writes down
for the web page anyway. So neither the watch service, which decides about failovers, nor the program that changes settings ever gets such a request.

systemd starts this program with the first request, and it ends after <!-- page_ends -->10 minutes without one. It uses [6 MB of memory](measurements.md#memory-disk-and-processor).

**Looking up a connection** needs the right to administer the network (`CAP_NET_ADMIN`), because the kernel has no smaller one for reading its connections. Another program has it, `routemox-connection`, which only
`routemox-monitor` can reach. It takes a protocol, two addresses and two ports, asks the kernel for this one connection, and reads nothing else. It starts and ends like the first one.

## Logs to a syslog server

Off after the installation. Each router then sends its systemd journal to a syslog server, as messages in the format of RFC 5424, over TLS (RFC 5425). Many good programs can receive that: Graylog,
Grafana Alloy for Loki, rsyslog, syslog-ng and many NAS devices.

Turn it on on the page "Monitoring": enter the server, press "Show its certificate", compare the fingerprint with the one on the server, press "It is the same: use it", and save.

```yaml
logs:
  enabled: true
  server: logs.home.arpa
  port: 6514
  protocol: tls      # or tcp, without encryption
  certificate: |     # leave out for one that a public certificate authority signed
    -----BEGIN CERTIFICATE-----
    ...
  least: info        # or error, warning, notice, debug
  leave_out: [kea-dhcp4]
  framing: length    # or line
```

- **What is sent:** the time, the router's name, the program, its process ID, the level and the text. The texts have MAC addresses, IP addresses and host names of your
  devices (Kea), sign-ins over SSH, senders and recipients if the routers pass on email (Postfix), and, with the [firewall log](firewall.md#firewall-log) on, where devices tried to connect in vain. DNS queries are not in the journal, and neither are command lines
  of programs, which are left out.
- **Both routers send,** each from its own address and under its own name, such as `routemox-a.home.arpa`. A failover interrupts nothing if the server is in one of your
  networks.
- **It begins with what happens after you turn it on.** Older messages stay in the router's journal.
- **While the server is away,** the journal keeps the messages, and the routers send them when it is back. They try again after a second,
  then less and less often, and at least every <!-- logs_wait -->60 seconds. If the server was away for so long that the journal has already removed older messages, the first message says so.
- **A message can arrive twice,** or, rarely, not at all, when a connection breaks: syslog has no receipt for a message (RFC 5425, section 6.3). A router goes on from the last place where
  the other machine's kernel had confirmed everything and had then kept the connection for <!-- trial_seconds -->3 seconds. If a proxy in front of the server takes
  the messages for longer than that while the server is off, they are lost.
- **A fault:** after <!-- logs_fault -->15 minutes without success it is in the timeline and in the email alerts. The page shows at once whether each router is sending, and if not, why.

**The server's certificate is always checked.** Accepted is:

- One that a public certificate authority signed for the name or address that you entered.
- The very one whose fingerprint you compared, whatever name is in it. Many devices make a certificate for a name that nobody uses.
- One for the right name that was signed with the one that you compared, if that one is a certificate authority.

If the server gets another certificate, the routers stop sending until you have compared the new one.

**Without TLS** (`protocol: tcp`), others on the way can read and change the messages. The server must then be an IP
address in one of your networks, or the messages would leave through the WAN.

**How messages are separated** (`framing`): by their length before each message, which RFC 5425 requires, or by a line feed after it. Most servers recognize both.

### rsyslog as the server

In `/etc/rsyslog.d/routemox.conf` on Debian, with the packages `rsyslog` and `rsyslog-openssl`, and a certificate with its key in `/etc/rsyslog.d/tls/`:

```
global(
  DefaultNetstreamDriver="ossl"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/server.crt"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/server.crt"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/server.key"
)
module(load="imtcp" StreamDriver.Name="ossl" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
input(type="imtcp" port="6514" ruleset="routemox")
template(name="routemox" type="string" string="/var/log/routemox/%HOSTNAME:::secpath-replace%.log")
ruleset(name="routemox") {
  action(type="omfile" dynaFile="routemox")
}
```

Everyone who can reach the port can then write to these files, so let only the routers reach it. `secpath-replace` keeps the name in a message from leading to another
folder. This command makes such a certificate for 10 years:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=logs.home.arpa \
  -addext subjectAltName=DNS:logs.home.arpa -keyout server.key -out server.crt
```

### How it is built

A program of its own sends the messages, `routemox-logs`. It runs all the time while logs are on, as a user that exists only while it runs. It may read the
journal, and cannot change files of the router. Debian has good programs for this too. Routemox needs something else in addition (read in January 2027): messages that are separated over TLS, and a check of
the server's name, which `systemd-netlogd` 1.4.4 leaves out; a way to read the journal that its makers support, which rsyslog's module is not; and a protocol that most servers know, while `systemd-journal-upload` has one of its own.
