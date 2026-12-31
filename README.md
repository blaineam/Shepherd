<p align="center">
  <a href="https://wemiller.com/apps/shepherd/"><img src="docs/readme/icon.png" width="128" height="128" alt="Shepherd's icon, a black sheep in a fluffy teal coat"></a>
</p>

<h1 align="center">Shepherd</h1>

<p align="center"><b>The guardian your home network never had.</b></p>

<p align="center">
  <a href="https://github.com/blaineam/Shepherd/releases"><img src="docs/readme/download.png" height="44" alt="Download Shepherd"></a>&nbsp;
  <a href="https://wemiller.com/apps/shepherd/demo/index.html"><img src="docs/readme/open.png" height="44" alt="Try the live demo"></a>&nbsp;
  <a href="https://wemiller.com/apps/shepherd/"><img src="docs/readme/website.png" height="44" alt="See more on the website"></a>
</p>

<p align="center">
  <img src="docs/readme/hero.webp" width="100%" alt="Shepherd's map, with made-up demo data: a dark globe with glowing teal arcs from home to places around the world, and a live list of what each device looked up">
</p>

Your light bulb has friends in three countries. Your TV is up at 3 a.m., talking to someone. It's probably fine. Wouldn't you like to know, though?

Shepherd watches the whole flock: every phone, TV, camera and thermostat at home. You run it yourself, on a computer inside your own network. There's no cloud, no account and no telemetry.

## What it does

- **Shows you what's going on.** A globe lights up with where your devices are talking to, live. Drag the timeline back to see what happened last Tuesday.
- **Blocks the junk.** Ads, trackers and known bad domains, for every device that uses it, even the ones that can't run an ad blocker. Block one app, one device or a whole country from the same screen.
- **Knows your devices by name.** New ones wait in quarantine until you say who they are.
- **Speaks up.** You get an alarm when a device looks up a known bad address, starts acting unlike itself, or pokes at a decoy.
- **Leaves the smart home alone.** Thread, Matter and IPv6 are protected by hard rules in the code.

One honest word: Shepherd is a good sheepdog, not a force field. It mostly works through the addresses your devices look up, so a device that goes its own way can slip past, and no list knows every bad site. Keep updating your things.

## Get it

Shepherd is free, with no paid plans. [Download it](https://github.com/blaineam/Shepherd/releases) for Linux, macOS or Windows. An old laptop, a NAS or a [Raspberry Pi 3 or newer](docs/RASPBERRY-PI.md) will do.

Start it and it prints a link. Open that, answer a few questions in your browser, and it's running. Try it beside what you use now, and only then [point your router at it](docs/SETUP.md).

Just looking? The [live demo](https://wemiller.com/apps/shepherd/demo/index.html) is the real thing with made-up devices.

## Build it yourself

You need Go 1.26 or newer, and nothing else.

```sh
git clone https://github.com/blaineam/Shepherd.git
cd Shepherd
make build
bin/shepherd
```

## Docs

[How it all works](docs/HOW-IT-WORKS.md) has the full list of what's done, what's still alpha and what's next. Then there's [setup](docs/SETUP.md), [devices](docs/DEVICES.md), [blocking](docs/POLICY.md), [alarms](docs/ALARMS.md), [connecting your router](docs/BACKENDS.md), the [roadmap](docs/ROADMAP.md), and [a page for nearly everything else](docs/).

## Join the flock

Bugs, ideas and pull requests are all welcome. [Open an issue](https://github.com/blaineam/Shepherd/issues), or read [how to contribute](CONTRIBUTING.md) first. Please leave your own network's addresses and device names out of it. We keep things friendly here, and the [code of conduct](CODE_OF_CONDUCT.md) says how. For a security problem, please use **Report a vulnerability** on the Security tab.

## License

Shepherd's code is free software under the [GNU AGPL, version 3 or later](LICENSE). Read it, learn from it, change it and share it, as long as you pass the same freedoms on, even if you only run it as a service for others.

The name, icon and artwork stay with Shepherd, and [TRADEMARKS.md](TRADEMARKS.md) explains what that means for a fork. Parts made by other people keep [their own licenses](docs/THIRD-PARTY.md).

<p align="center"><sub>Made by <a href="https://wemiller.com">Blaine Miller</a>, along with <a href="https://wemiller.com/apps/">a whole family of apps</a>.</sub></p>
