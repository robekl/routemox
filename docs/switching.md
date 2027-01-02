# Coming from another router

From the router you have now to Routemox: what to check, what to write down, and what to do when you change over. The
[install guide](install.md) explains the installation itself. Your existing router keeps working until you change over in step 5, and you can
go back to it afterward.

## 1. Look at what you have

| You have | What to do |
|---|---|
| A modem, and a router of your own | Routemox takes the place of the router. The modem stays as it is |
| A router from your provider that is also modem and Wi-Fi | If it has a bridge mode, see "Your provider's router has a bridge mode". If not, see "Behind another router" |
| Internet access that needs a user name and a password (PPPoE) | PPPoE will be supported in a future version. Until then, Routemox would have to run behind another router, which is not recommended, see "Behind another router" |
| A provider that names a VLAN ID for the internet connection | Make the WAN bridge VLAN-aware, and enter that ID when the script asks for the VLAN ID of the WAN |
| A router of your own that is also your Wi-Fi or your switch | Keep it for that, see "Keep the existing router for Wi-Fi" |
| A mesh Wi-Fi system that is also your router | Set the mesh system to access point mode, which its makers often call bridge mode, see "Keep the existing router for Wi-Fi". Several Google Nest Wifi or Google Wifi devices together do not have that mode, see ["Before you choose access point mode"](#before-you-choose-access-point-mode) |
| A router from your provider that also does your telephone or TV | Ask the provider what works in bridge mode, see ["Telephone and TV of your provider"](#telephone-and-tv-of-your-provider). If in doubt, let your provider's router stay a router |
| A router in a virtual machine on this Proxmox host | See "The existing router is a virtual machine" |
| Only one network port in the Proxmox host | A managed switch is required, see "Requirements" in the [install guide](install.md#requirements) |

**Change nothing yet.** Each of these sections says what to do when you change over. Until then, the existing router stays as it is, because the
installation needs its internet access.

## 2. Write down what the existing router does

Take screenshots of its pages, and save its settings to a file if it can do that. These are useful later:

- **The internet connection:** DHCP (often called "automatic" or "dynamic"), or a static address with its gateway.
- **Its own address in your network,** such as `192.168.1.1`, and its DHCP range.
- **Port forwards:** the port, the device and the port on that device.
- **Networks of their own** for guests or smart-home devices, with their VLAN IDs.
- **Devices that it keeps from the internet,** with their MAC addresses. Routemox does not know them, so after you connect it, they have internet access
  until you block them on the page "Devices".
- **What else it does for you,** such as a VPN, dynamic DNS or blocked websites.
- **Connections to other places** that it joins into one network with yours, for example with the clever ZeroTier (a layer 2 bridge). Routemox cannot replace such a bridge.
  Keep a small device for it, or a container on your Proxmox host.
- **The MAC address of its WAN,** if your provider only accepts a device that it knows.

Wi-Fi names and passwords belong to the access point and stay as they are.

**If its DHCP range begins below `.10`,** let it begin at `.10`, if you can change that. Routemox needs `.1`, `.2` and `.3`, and otherwise a phone
may have one of them just when you connect.

## 3. Choose the devices that keep their address

Most devices need nothing: they ask for an address and take the one they get. Servers, printers, cameras, and devices that a port forward
or another device looks for by address should keep theirs. On the Proxmox host, in Routemox's folder:

```sh
./install devices >devices.txt
nano devices.txt
```

The first command lists the devices that answer in the host's network now, and the host itself. Turn on those that are off, and run it again if one is
missing. Remove the lines of all devices that need no fixed address. You can also add lines, or use a list from the existing router: each line needs
a MAC address, and an IPv4 address if the device should keep it. The first other word becomes the name.

A device whose address is set on the device itself keeps it anyway. It still belongs on the list, so that no other device gets that address.

A device with several addresses is marked in the list. An access point, for example, can have its own address and one that it shares with others. Keep the one that it got from
DHCP. If you reserve the other one, the device gets that by DHCP too, and both are the same. The other one must lie
outside the DHCP range, or some other device may get it.

## 4. Install, while the existing router works

```sh
./install --devices devices.txt
```

- **Use the network you have now** as the first network. Then nothing with a fixed address has to change.
- **Choose the range `large`** if devices should also keep the addresses above `.99` that the existing router gave them.
- **If a device has an address that the routers need,** the script says which one, and asks for other addresses.

Everything else is under [Install](install.md#install). The new routers stay disconnected, and your network works as before.

## 5. Change over

**Before you begin:**

- **Make sure that you can reach the Proxmox host without the existing router.** Until the new router is connected, no device gets an address, and an existing
  router that was also your switch or Wi-Fi may be gone. Use a screen and a keyboard on the host. Or connect a computer by cable to the
  same switch as the host, and give it a static address that no device has, such as `192.168.1.5`.
- **Open this page and the install guide on a phone** with mobile data. There is no internet access until the end.

**Then follow [Connect](install.md#connect) in the install guide.** Where it says to turn off the existing router, do this instead if one of these is
yours:

| You have | Instead of turning it off |
|---|---|
| A router that stays as Wi-Fi or switch | "Keep the existing router for Wi-Fi" |
| A router from your provider with a bridge mode | "Your provider's router has a bridge mode" |
| A router from your provider that stays a router | "Behind another router" |
| A virtual machine | "The existing router is a virtual machine" |

**Afterward,** make the port forwards and the other networks again, on the pages "Port forwards" and "Networks". Then check:

- **Block again** the devices that the existing router kept from the internet, on the page "Devices".
- **The overview** says that every service works and that there is internet access.
- **A phone on Wi-Fi and a computer on a cable** open a website. If one does not, turn its Wi-Fi off and on, or unplug its cable for a moment: it
  then asks for an address again. That also helps a device that opens no website although it has an address: if the existing router used IPv6, the device may go on
  asking it for names.
- **The page "Devices"** lists your printer, servers and cameras with the addresses you chose.
- **A port forward** works from outside, for example from a phone with mobile data.

**For fixed public IPv6 addresses,** see [IPv6 addresses after the change](#ipv6-addresses-after-the-change). Most homes do well without them.

**If something important does not work,** go back and look for the reason in peace: do what "To go back to your existing router" says under
[Connect](install.md#connect), and undo what you changed on the existing router. Each section below says how.

## IPv6 addresses after the change

This matters only if something needs the public IPv6 address of a device: a DNS record, or a firewall rule or an allow list somewhere else.

Your provider gives your home a range of public IPv6 addresses. It can become another one when you change the router, and the provider can
also change it later. Devices get addresses from the new range by themselves. Correct such records and rules afterward. Inside your home, use names
or the local IPv6 addresses, which stay the same.

Routemox asks for a /56, which is enough for 256 networks. The provider may give less. To ask for another size, open the page "Internet" and choose
"IPv6 prefix length to request" under "Advanced options":

| Size | What it means |
|---|---|
| /56, recommended | Room for 256 networks with IPv6, such as a guest network beside your own |
| /60 | Room for 16 networks. Worth a try if your provider gives nothing for a /56 |
| /64 | One network has IPv6, with more than enough addresses for any home. All others have only IPv4 |

Another size can give you another range at once.

## Keep the existing router for Wi-Fi

Routemox replaces only the router. Your existing router can stay as access point and switch.

### Before you choose access point mode

- **The separate guest Wi-Fi may be gone.** In this mode, many of [Netgear's popular routers](https://kb.netgear.com/26765) (January 2027), for example, have no guest network, and other makers' devices may put guests into the same network as
  everybody else. Look up what the maker says. Guests in a network of their own require an access point that can put each Wi-Fi name into a VLAN.
- **Google Nest Wifi and Google Wifi,** two popular systems that are easy to set up, have this mode only with a single device: "If you want to create a mesh network with multiple
  devices, your router or primary Wifi point cannot be in bridge mode" ([Google](https://support.google.com/googlehome/answer/6240987), January 2027). With several, use only one of them, get other access
  points, or leave them a router behind Routemox. Their devices then share one address, so Routemox sees them as a single device, and port forwards need an entry on both.
- **Other functions of the existing router** may end too. Netgear's list names parental controls, the VPN and its protection against attacks, among others.

### Change over

When you change over:

1. **Unplug the modem from it.**
2. **Give it another address** in the same network that no other device has, outside the DHCP range and not `.1`, `.2` or `.3`, such as `192.168.1.4`.
   Do this before the next step, because its page may no longer open afterward.
3. **Turn on its access point mode.** If it has none, turn off its DHCP server. Otherwise devices would sometimes get the existing router as their gateway
   and have no internet access.
4. **Connect it to your switch** or to the LAN port of the Proxmox host. Without an access point mode, use one of its LAN ports and leave its WAN port
   empty.

**If `./install connect` says that something still has the gateway's address,** unplug the existing router and run the command again. If the existing router is in
access point mode and gets its address automatically, plug it in again afterward: it then gets one from Routemox. Otherwise give it another address
first, or it will be in the way of the gateway.

**To go back:** first look up the existing router's present address on the page "Devices", if it got one from Routemox. After `./install disconnect`, open its
page from the computer with the static address, turn off access point mode or turn its DHCP server on again, and give it its previous address. If you cannot
reach its page, reset it to factory settings and load the settings that you saved.

## Your provider's router has a bridge mode

In bridge mode, sometimes called modem mode, your provider's router is only a modem. Its Wi-Fi and most of its network ports usually stop working then. An
access point and a switch of your own take their place.

1. **Before you change over,** find out how to turn bridge mode on, and how to turn bridge mode off again without internet access.
2. **When you change over,** turn bridge mode on and unplug every cable from your provider's router. Then connect only one cable: from the port that the provider names for bridge mode
   to the WAN port of the Proxmox host, or to the switch in setups 3 and 4.
3. **Restart your provider's router.**

**To go back:** turn bridge mode off, and plug the cables in as before.

## Behind another router

Avoid running Routemox behind another router if your provider's router has a bridge mode or IP passthrough. Two routers one behind the other usually mean double NAT for IPv4:

- Port forwards and WireGuard work only with settings on both routers.
- Routemox's dynamic DNS does not work over IPv4, because Routemox has no public address.
- Direct connections between two homes, as in some online games and calls, can fail.

**With IP passthrough,** your provider's router gives the public address to Routemox, which avoids double NAT. Turn on IP passthrough if your
provider's router has it. The steps below for the networks, the cable and the Wi-Fi still apply, and the step for port forwards does not.

If your provider's router has to stay a router, set up both routers like this:

- **The two networks must be far apart:** the first two numbers of their addresses must differ. If you keep `192.168.1.0/24` at home, your provider's router
  cannot use any network that begins with `192.168`. Change the network of your provider's router when you change over, for example to `172.31.255.0/24`.
  Before that, your devices are still in that network.
- **Only one cable goes from your provider's router to your network:** from a LAN port of your provider's router to the WAN port of the Proxmox host, or to the switch in setups 3 and 4. Move all
  other cables to your own switch. Otherwise two routers give out addresses in one network, and some devices go around Routemox. The provider's TV box and telephone can
  stay connected to your provider's router.
- **Turn off the Wi-Fi of your provider's router,** and use an access point of your own. Devices in the Wi-Fi of your provider's router would be outside Routemox's networks.
- **For port forwards and WireGuard,** your provider's router must pass the ports on to Routemox. Some routers can pass on everything ("exposed host" or "DMZ host").

**To go back:** connect a computer directly to your provider's router, which gives the computer an address. Give your provider's router its previous network, turn its Wi-Fi on, and plug the cables in
as before. If you cannot reach its page, reset it to factory settings.

### Telephone and TV of your provider

Some providers send TV to their TV box as multicast (IGMP), in a VLAN of its own, or only through their own router. Such a TV box stays connected to your provider's router:

- **Ask the provider** before you change over: "Does the TV box need multicast, a VLAN of its own, or your router? Does the telephone work if your router is in bridge mode?"
- **If the TV box or the telephone needs one of these,** let your provider's router stay a router, and leave the TV box and the telephone connected to your provider's router. Everything else moves behind Routemox.
- **TV over the internet,** such as the app of a streaming service, needs nothing of this.

## The existing router is a virtual machine

- **Leave it on while you install.** The new router downloads its packages through it.
- **The WAN bridge** can be the one that the existing router uses. The script points out that both are on it.
- **If the virtual machine has the WAN network card itself** (PCI passthrough), the host cannot use that card yet. Make the WAN bridge without a port
  for the installation. When you change over, turn the virtual machine off, remove the card from it, and add the card to the bridge. The host may
  have to restart before it sees the card.
- **When you change over,** shut it down and keep it from starting with the host. Otherwise you have two routers after the next restart of the host:

  ```sh
  qm shutdown NUMBER
  qm set NUMBER --onboot 0
  ```

  For a container, the commands are `pct shutdown` and `pct set`. If Proxmox HA looks after it, remove it there first.

**To go back:** give the virtual machine its network card again if you took it away, and start it with `qm set NUMBER --onboot 1` and
`qm start NUMBER`.
