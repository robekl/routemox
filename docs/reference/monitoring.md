# Monitoring: Prometheus, Home Assistant and scripts

What other programs can read from the routers, and how. They can only read: nothing can be changed this way.

| Address | Format | What it says |
|---|---|---|
| `/metrics` | Prometheus text format 0.0.4 | Health of both routers, traffic, CAKE's tins, number of devices |
| `/api/v1/status` | JSON | Health of both routers, traffic |
| `/api/v1/devices` | JSON | Every device with its name, IP address, MAC address and network, and whether it is here |

Ask at the gateway address of a network that may open the web page, for example `https://10.10.10.1/metrics`, or at any name that leads there.
The active router then answers, also after a failover, and tells about both routers. Each router answers at its own address too, for which the
built-in certificate is not valid. The idle router leaves out the traffic, because its WAN is down, and its list of devices is up to <!-- idle_list -->5 minutes old.

## Keys

- **Each program gets a key of its own.** An admin makes it on the page "Access", under "Monitoring", after entering their password. The
  page shows it once. There can be <!-- most_keys -->20 keys.
- **A key can read the state, the traffic, and how many devices are in each network.** Whether it can also read the list of devices is a choice, because that
  list tells who is at home.
- **It is sent in the header** `Authorization: Bearer KEY` (RFC 6750).
- **Only over HTTPS.** Over HTTP, the router refuses every key, also a right one (403). If you turned HTTPS off, nothing can be read.
- **Removing a key** counts at once on a router that is running. A router that is off fetches the new list after it has started.
- **The page shows when each key was used last,** to the hour, so that you notice one that nobody needs any more. The timeline tells who made or removed a key, not
  each use.
- **The routers keep only a hash of each key** (SHA-256), in `/etc/routemox/keys.json` on both. Keys are not in the history of the settings or in
  the backup file.

Errors come as plain text: 401 without a right key, 403 if the key may not read that address, 429 after more than 120 requests a minute from one device,
and 503 while the router does not know the answer, for example in the first seconds after its start.

## Prometheus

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
| `routemox_router_fault` | `router`, `fault` | 1 while this is wrong: `firewall`, `dhcp`, `dns`, `inside-network`, `settings`, `backup`, `public-name`, `wireguard`, `certificate` |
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

## Home Assistant

The [RESTful integration](https://www.home-assistant.io/integrations/rest/) makes several sensors from one request. In `configuration.yaml`:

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
- **A device counts as here until its DHCP lease ends.** So a phone that leaves is noticed up to one lease time later. A shorter
  lease time for its network makes that quicker.
- **Phones may change their MAC address.** Turn that off on the phone for your own Wi-Fi, or make a reservation for the address that it uses there.

## The JSON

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
| `here` | Whether its DHCP lease is valid |
| `last_renewal` | When it last asked for its address |

Times are in seconds since 1970, UTC. What is not known is `null`.

## How it is built

A small program of its own answers, `routemox-monitor`. nginx handles HTTPS and passes on only the address, the key, and whether HTTPS was used (SCGI).
The program runs as a user that exists only while it runs, without access to the network, and reads what the watch service writes down
for the web page anyway. So neither the watch service, which decides about failovers, nor the program that changes settings ever gets such a request.

systemd starts it with the first request, and it ends after <!-- page_ends -->10 minutes without one. It uses [6 MB of memory](measurements.md#memory-disk-and-processor).
