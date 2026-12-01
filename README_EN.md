# ProxyLane Fork

[简体中文](README.md) · English

This project extends [threatexpert/ProxyLane](https://github.com/threatexpert/ProxyLane). See the [upstream GitHub README](https://github.com/threatexpert/ProxyLane/blob/main/README_EN.md) for the original features, usage, compatibility, and build instructions.

## What's new

- **Mihomo, VMess, and subscriptions.** Configure VMess manually, manage multiple Clash-format subscriptions, refresh their node lists, and switch subscription nodes while the proxy is running. ProxyLane manages the Mihomo engine and connects to it through local SOCKS5.
- **Profile and launch controls.** Save a profile for later or save and apply it immediately. The Apps & Processes page lets you switch profiles and nodes, check node latency, relaunch recent apps, and view process trees. Supported proxied browsers can show the active node in a badge.
- **Third-party TUN detection and system proxy isolation.** ProxyLane detects other TUN services and warns about conflicts at startup or during a session, with options to stop or continue. System proxy isolation reduces interference from Windows proxy settings and environment variables in target apps.
- **Per-process time zones.** Use the system default, detect the time zone from the proxy exit, or choose one manually. The selection applies to subsequently launched apps that load the ProxyLane hook.
- **Per-process language override.** Leave the system default, follow the proxy exit, or pick a language manually. Automatic mode uses Simplified Chinese for mainland China exits and English for other recognized exits. The override applies to subsequently launched apps that load the hook. Browsers manage their saved website language preferences separately.

## Demo

The demo uses a fictional subscription, sample nodes, and a local test configuration.

![Demo of the new ProxyLane features](demo.gif)
