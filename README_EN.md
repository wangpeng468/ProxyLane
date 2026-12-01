# ProxyLane Fork

[简体中文](README.md) · English

ProxyLane is a per-process proxy tool for Windows. **mofan** maintains this fork, which adds Mihomo subscriptions and VMess, proxy-chain groups and diagnostics, and per-app launch and environment controls. The upstream documentation covers the original features, compatibility, and build instructions.

[Current repository: wangpeng468/ProxyLane](https://github.com/wangpeng468/ProxyLane) · [Upstream: threatexpert/ProxyLane](https://github.com/threatexpert/ProxyLane) · [MIT license](LICENSE)

> **Use notice**　This project is for learning and technical research only. Users must follow applicable laws and the rules of the platforms and services they use. Users are responsible for any consequences arising from their use, including account bans, service restrictions, and data loss.

## Demo

Red boxes highlight added or changed controls. The demo uses a separate test configuration and sample nodes. Exit Check shows how the app reports an unverified exit in the local test environment.

![ProxyLane fork demo with added and changed controls outlined in red](demo.gif)

## Features, usage, and implementation

### Subscriptions and manual VMess

- **Use**　Create a profile from **Proxy Profiles → Actions**. For a subscription, select **Subscription**, paste a Clash-format URL into the field to the right, click **Update**, and choose a node. For a manual VMess server, select **VMESS** and enter the host, port, UUID, and transport settings. Save multiple subscriptions and use **Apps & Processes** to switch profiles and nodes.
- **Implementation**　ProxyLane manages Mihomo's configuration and lifecycle. The per-process proxy hands traffic to Mihomo via local SOCKS5. Each subscription stores its node list and selected node. Its nodes share the profile's basic settings and rules. ProxyLane can switch between nodes in the same subscription at runtime through Mihomo's control API.

### Proxy-chain groups, editing, and recovery

- **Use**　Open **Manage proxy chain groups** in **Proxy Profiles** to create or rename groups or move chains between them. Select a group in the top profile list and use the **Chain** row below to select, create, rename, or delete a chain. Add at least two hops. Find nodes by name, source, or protocol, drag to reorder them, or replace the exit directly. Hops run from entry to exit. Use **Save Only** to store edits or **Save & Apply** to update the active profile. When the proxy is stopped, save the profile and select **Enable Profile**.
- **Switch or recover**　Use the top controls in **Apps & Processes** to switch groups and chains. **Browse groups** shows the hops before you apply a chain with **Use this chain**. If a running chain loses a node, the sidebar and tray show the failure. Replace the node and apply the chain, or retry after the original node comes back.
- **Implementation**　Groups and chain profiles are stored separately. A chain references saved custom profiles or specific subscription nodes in order. All-native chains use the existing per-process chaining path. For chains with managed hops such as subscription nodes or VMess, Mihomo dials each hop through its predecessor. The last hop connects to the destination. Chains carry TCP traffic. An unavailable active chain blocks new connections from bypassing it.

### Exit check, full-chain tests, and window badge

- **Exit check**　Enable a chain and select **Check exit** in **Apps & Processes**. The app looks up the public exit IP and its location through the running chain. The dialog shows the chain, final hop, public IP, region, time zone, and check time.
- **Full-chain tests**　Use the speed icon in the same toolbar. **Test current chain latency** tests one chain. **Test group latency** checks each valid chain in the selected group. **Download test** starts a bounded sample download through the selected chain. Latency and download results have separate timestamps. Results remain available across dialogs and groups during the session. A route change invalidates its previous results.
- **Implementation**　Exit checks use the active route. Tests use independent requests through the complete route under test, while apps keep their active profile. Latency updates the number next to the chain selector. On a proxied app window, the `[Chain]` chain badge shows the final exit node. Hover to see all hops. The optional live rate comes from active traffic counters.

### App launch and process capture

- **Use**　In **Apps & Processes**, drop an executable or shortcut or choose **Choose App to Launch**. You can relaunch a recent app or select an existing process in the tree and choose **Proxy selected**. Use the empty-state action to return to the full process list.
- **Implementation**　App launch and process capture use the upstream per-process hooks. The tree and capture markers follow process relationships and proxy state. When attaching to a running process, the proxy applies to subsequent connections.

### Automatic time zone and app language

- **Use**　In the profile's **Basic** options, enable proxy time zone or app language override. Choose automatic or manual mode in **Apps & Processes**, then launch the target app.
- **Implementation**　Automatic mode probes the active exit. For a chain, the actual final hop determines the exit. The app maps the exit location to a Windows time zone. The existing language rule uses Simplified Chinese for mainland China exits and English for other recognized exits. Manual settings use the values you choose. In-process hooks apply the settings to apps launched and captured afterward. Browsers manage their saved website-language preferences separately.

### Third-party TUN, system proxy isolation, and migration

- **TUN and isolation**　When another TUN service is detected, use the prompt to stop the proxy or ignore the conflict. Enable system proxy and environment variable isolation in **Settings & About**. ProxyLane checks for known TUN states and handles inherited proxy variables and relevant system proxy lookups for apps launched afterward.
- **Migration**　Use **Export** or **Import** in **Settings & About**. Exports may contain server details, account names, passwords, and pre-shared keys. Import checks chain references and protected subscription credentials before applying the file. When moving to a different Windows user or computer, rebind subscriptions whose credentials cannot be decrypted and run the check again. Canceling keeps the active configuration.
- **About**　**Settings & About** lists the current repository, the upstream project, and the fork author.
