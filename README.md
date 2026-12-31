# hotspot-probe

Turns a Windows PC into a Wi-Fi hotspot and shows what the devices on it connect to. For finding out why an
app or a smart device does not work, what it talks to, and what limits the speed.

It needs a Wi-Fi card and one more connection, such as a cable. It installs no network adapter and leaves no
driver behind.

## What it is for, and what not

This is a tool for **your own devices, and for people who know and agree**.

- It only sees devices that join the hotspot it starts, with the password it shows. It cannot look into other
  networks.
- **Each device is asked first.** Until its user agrees, or you allow a device of your own that has no screen,
  you only see its name and that it is there, not what it connects to. Someone can also use the internet without being shown, or change their mind
  later, which deletes what was saved.
- By default it shows names and ports, such as `example.com:443`. The contents of secure traffic stay secret.
- Full web addresses need a certificate that the device's owner installs, and a button that the owner taps.
  Nothing on this side can turn that on for them.
- It does not hide itself, and it does not try to get around apps that refuse its certificate.

Watching other people's traffic without their consent is illegal in many countries. Do not use it for that.

## Use

```powershell
hotspot-probe share    # a hotspot to use, with a fixed name and password
hotspot-probe test     # a temporary hotspot, measured with a phone
hotspot-probe check    # look at the hardware and settings, change nothing
hotspot-probe stop     # turn off a hotspot that was left on
hotspot-probe forget   # delete everything that was saved
```

Windows 11 on x64 is what it is tested on.

## See what devices connect to

Add one of these to `share` or `test`. All three show the device, the site and the port.

| | `--names` | `--redirect` | `--proxy` |
|---|---|---|---|
| Administrator | yes | yes | no |
| Setting on the device | none | none | proxy, in its Wi-Fi settings |
| Extra driver | WinDivert, only while it runs | WinDivert, only while it runs | none |
| How | gets a copy of every packet | all traffic goes through this program | devices send it their traffic |
| Shows | every site and port, pings, failed connections and lookups | every site and port, failed connections and lookups | only apps that respect the proxy setting |
| Full addresses with `--urls` | no | yes | yes |

With `--redirect` a device has no internet until its user chooses, and most phones and laptops open the page for
that by themselves, like on hotel Wi-Fi. With the other two you open the page through a QR code. A choice is
remembered per device. `test` is for one phone in your own hand: it does not ask, and saves nothing.

Known gap: Windows' internet sharing also sends the packets of a device out by itself. With `--redirect` the
answers to those are stopped, so nothing loads before the user chooses, but sites can see the attempts.

### Look through it

`share` keeps what it sees for 7 days, on this PC only (`--no-log` turns that off). Older days are deleted while the
hotspot is on and whenever you look at the log. None of this needs
administrator, and it works while the hotspot is on in another window:

```powershell
hotspot-probe show                              # a page in the browser, with filters
hotspot-probe log --device tv --since 12h       # the same in the terminal
hotspot-probe log --failed --each               # every failed connection, with its time
hotspot-probe session                           # start fresh: log --session shows only what comes after this
hotspot-probe devices
hotspot-probe device 1a2b --name "TV" --user "Living room"
```

The page has a button for a new session too. That keeps what was there before, under the other periods. To delete it,
use "Delete log" on the page or `hotspot-probe session --delete-log`; devices keep their names and choices.

Sites are grouped by whom they belong to. How much data they took is only known with `--redirect` and
`--proxy`. The log is found by the Windows user that started the hotspot, so if you become administrator with
another account, use that account to read it.

**For AI assistants**, everything has `--json`, and [skills/hotspot-probe](skills/hotspot-probe/SKILL.md) explains
how to use it. It only takes up context when it is needed. Copy that folder to `~/.claude/skills` for Claude Code.

### Have a site answered elsewhere

Some devices stop working when their maker switches a service off. `divert` sends a site, or only some requests
to it, to a server of your own, or answers right away:

```powershell
hotspot-probe divert add api.vendor.com http://192.168.1.5:8080           # web requests, to another server
hotspot-probe divert add https://api.vendor.com/v1/status 'reply:200:{"ok":true}'   # one request, answered here
hotspot-probe divert add mqtt.vendor.com:8883 192.168.1.5:8883            # anything else, byte for byte
hotspot-probe divert remove api.vendor.com
```

It works with `--redirect` and `--proxy`, for devices that are shown, and rules can change while the hotspot is on.
The log shows every request to such a site, which tells you what a replacement has to answer. The limits:

- **Secure requests** only work if the device accepts this PC's certificate: because you installed it, or because
  the device does not check. If it does check, the log says so, and nothing can be done from outside.
  `host:port` targets pass secure traffic on untouched, so there the target needs a certificate the device accepts.
- With `--redirect`, the name has to be looked up in the ordinary way. With Private DNS or another encrypted lookup,
  the rule is not noticed.
- Only TCP is sent elsewhere.

### How names are found

Names come from the start of each connection, which is readable in TLS, QUIC and plain HTTP. If there is
none, the name the device looked up just before is used, or else the address. A site can hide its name
(Encrypted Client Hello), and with Private DNS on the phone there is no lookup to fall back on. Only
IPv4 is covered.

An iPhone, iPad or Mac with iCloud Private Relay hides the sites opened in Safari: you only see `mask.icloud.com`.
To see them, turn off "Limit IP Address Tracking" on the device, for this network only: Settings > Wi-Fi > (i).

With `--proxy` on the Windows hotspot, a device without the setting still has internet, but is not shown.
With `--mode direct --proxy` there is no other way out. The proxy uses port 8888 if that is free, so the
setting on the device can stay. Remove it before using the device without this program.

`--names` and `--redirect` need `WinDivert.dll` and `WinDivert64.sys` (2.2.2-A) in `vendor/windivert`, or in a
`windivert` folder next to the program. They are not included here: get them from
[WinDivert](https://github.com/basil00/WinDivert/releases), which has its own licence. `tools/try-windivert.ps1` checks whether Windows accepts the driver.

### Full web addresses

`--urls` adds addresses such as `https://tweakers.net/pricewatch`, without what follows a `?`. Those are
encrypted, so this PC has to decrypt them, and that needs its certificate on the device. It is off
unless you ask for it, and even then nothing is shown or changed for a device until its owner:

1. opens the page behind the second QR code and installs the certificate, and
2. taps "Check and start", which only works if the device really trusts the certificate.

Everything else is passed on untouched: other devices, apps that refuse the certificate, sites that ask
the visitor for a certificate, and sites whose own certificate is not in order. An app that refuses loses
that one connection; after that it is left alone. Expect full addresses from browsers and little from
Android apps, which ignore certificates that a user installed. While a device takes part, its
browser uses HTTP/1.1 instead of HTTP/2 or QUIC. `--all-urls` also shows images, scripts and the like.
"Stop" on the same page ends it at once, including connections that are already open.

Taking part counts for the whole phone, not for one browser. So each app that does not accept the certificate
loses its first connection to each site, and once an app has refused a site, that site's addresses are not shown
for other apps either, until this program restarts. Firefox for Android ignores installed certificates by default.

Two limits. This PC judges the websites' certificates, so a site that only this PC trusts, for example through a
company's certificate, looks fine to the device too. And some older sites ask for a visitor's certificate halfway
through a visit; those pages fail while the device takes part.

**Whoever has the certificate's key can read the secure traffic of every device that trusts it.** The key
is made on this PC, stored encrypted for your Windows account, and valid for 90 days. When you are
done, remove the certificate from the device and run `hotspot-probe forget`.

## Measure

`test` runs two rounds:

1. **Windows' own hotspot**, measuring phone to PC and phone to internet.
2. **Wi-Fi Direct**, which starts an access point without Windows' internet sharing. Phone to PC only.

If phone to PC is slow, the radio or its driver is the limit. If only phone to internet is
slow, Windows' connection sharing is the likely limit, and software can replace that.

It uses the same network name and password as `share` and leaves Windows' own hotspot settings alone.
The internet test uses Cloudflare's public speed test; `--no-internet` skips it. Results go to
`hotspot-probe-report.json` in the current folder, without network names, passwords or addresses.

## When devices get no internet

With WSL's `networkingMode=mirrored`, Windows drops traffic from hotspot devices to every port that a
container publishes, also when it is meant for a website. A container on port 443 therefore blocks all
secure websites. `check` warns about that. Publishing the container on another port solves it. `--proxy`
works around it; `--redirect` does not, because the traffic is gone before it can be caught.

Both only reach public addresses, not this PC, the local network or a VPN. The one exception is your router's
own public IPv4 address, because this PC cannot tell which one that is.
`tools/capture-hotspot.ps1` records where Windows drops hotspot traffic, using the built-in pktmon.

## Building

Needs Rust and the Visual Studio C++ Build Tools: `cargo build --release`. Some tests need more and are
skipped by default. Run them by name with `-- --ignored --nocapture`:

- `page_in_browser`: try the phone page without a hotspot
- `full_addresses_of_real_websites`: visit real websites through the decryption
- `full_addresses_in_firefox`: the same in Firefox, with a temporary profile

## Licence

Apache 2.0, see [LICENSE](LICENSE).
