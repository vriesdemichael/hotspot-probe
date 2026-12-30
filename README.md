# hotspot-probe

Turns a Windows PC into a Wi-Fi hotspot and shows what the devices on it connect to. For finding out why an
app or a smart device does not work, what it talks to, and what limits the speed.

It needs a Wi-Fi card and one more connection, such as a cable. It installs no network adapter and leaves no
driver behind.

## What it is for, and what not

This is a tool for **your own devices, and for people who know and agree**.

- It only sees devices that join the hotspot it starts, with the password it shows. It cannot look into other
  networks.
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
hotspot-probe forget   # delete the saved name, password and certificate
```

Windows 11 on x64 is what it is tested on.

## See what devices connect to

Add one of these to `share` or `test`. All three show the device, the site and the port, each
combination once, on screen only.

| | `--names` | `--redirect` | `--proxy` |
|---|---|---|---|
| Administrator | yes | yes | no |
| Setting on the device | none | none | proxy, in its Wi-Fi settings |
| Extra driver | WinDivert, only while it runs | WinDivert, only while it runs | none |
| How | gets a copy of every packet | all traffic goes through this program | devices send it their traffic |
| Shows | every site and port, pings, failed connections | every site and port, failed connections | only apps that respect the proxy setting |
| Full addresses with `--urls` | no | yes | yes |

Names come from the start of each connection, which is readable in TLS, QUIC and plain HTTP. If there is
none, the name the device looked up just before is used, or else the address. A site can hide its name
(Encrypted Client Hello), and with Private DNS on the phone there is no lookup to fall back on. Only
IPv4 is covered.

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

It uses a temporary network name and password and leaves your saved hotspot settings alone.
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
