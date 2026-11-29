# Claude Code Channel Bridge Activity

Documented with the [Palantir ADS Framework](https://github.com/palantir/alerting-detection-strategy-framework). Reference: [Claude Code channels documentation](https://code.claude.com/docs/en/channels).

| File | Classification | Platform |
|---|---|---|
| `claude_code_channel.kql` | Endpoint | Microsoft Defender XDR (MDE) |

## Goal

Detect a Claude Code session connected to Telegram, Discord, or iMessage through a **channel**. An active channel lets chat messages instruct a local AI agent that can read files and run commands.

## Categorization

- MITRE ATT&CK: Command and Control, T1102.002 Web Service: Bidirectional Communication; T1219 Remote Access Software
- MITRE ATLAS: AML.T0051 LLM Prompt Injection

## Strategy Abstract

Channel plugins are Bun scripts. The rule alerts when `bun` connects to Telegram or Discord endpoints, or when `bun` launches `osascript` to drive Messages.app (iMessage makes no network calls of its own). A `Channel` column shows which platform fired.

## Technical Context

A channel is an MCP server that pushes chat messages into a running Claude Code session; Claude can act on them and reply through the same chat. Setup requires installing the plugin and restarting with `claude --channels plugin:<name>@claude-plugins-official`. Installing alone doesn't deliver messages, so this rule targets the running state.

| Channel | Mechanism | Telemetry |
|---|---|---|
| Telegram | Bun polls the Bot API; token in `~/.claude/channels/telegram/.env` | `bun` → `api.telegram.org` |
| Discord | Bun connects to the gateway; token in `~/.claude/channels/discord/.env` | `bun` → `discord.com`, `gateway.discord.gg` |
| iMessage (macOS) | Bun reads `~/Library/Messages/chat.db`, replies via AppleScript | `bun` → `osascript ... Messages` |

Risks: anyone on the sender allowlist (or who compromises that chat account) can instruct the agent; permission relay lets chat replies approve tool use; `--dangerously-skip-permissions` removes prompts entirely; reply text isn't shown in the terminal; iMessage self-chat bypasses the allowlist. Organizations can block or restrict channels with the managed settings `channelsEnabled` and `allowedChannelPlugins`, but Pro and Max users without an organization skip these controls.

## Blind Spots and Assumptions

- Assumes Defender for Endpoint is onboarded and healthy, and the plugin runs as `bun`/`bun.exe`.
- Inbound iMessage instructions aren't seen (macOS file reads aren't logged); only replies are.
- Misses connections with an empty `RemoteUrl`, traffic behind an explicit proxy, non-Bun runtimes, custom channels (e.g., webhooks), and unmanaged devices.
- Installed-but-idle plugins don't fire; use `AgentsInfo` (`Platform == "LocalAgents"`) for posture.

## False Positives

- Bun-based Telegram/Discord bots or Discord webhook posts unrelated to Claude Code (low). Triage by checking for a Claude Code parent and a `--channels` launch; exclude only by `DeviceId` plus exact command line.
- Approved channel use: track on a watchlist and lower severity rather than excluding.

Claude Code's process name is sometimes its version string (e.g., `2.1.330`), so the query doesn't filter on the parent name.

## Validation

**True-positive tests** (on an onboarded test device):

```bash
# Network half
bun -e "await fetch('https://api.telegram.org').catch(()=>{}); await fetch('https://discord.com/api/v10/gateway').catch(()=>{})"
# iMessage half (macOS, read-only)
bun -e 'Bun.spawnSync(["osascript","-e","tell application \"Messages\" to get name"])'
```

Confirm by running the detection query filtered to the test device.

**Back-test:** run the detection query over 30 days and append `| summarize count(), dcount(DeviceName) by bin(Timestamp, 1d), Channel`. Expect near zero.

**Baseline:**

```kusto
DeviceNetworkEvents
| where Timestamp > ago(30d) and InitiatingProcessFileName in~ ("bun", "bun.exe")
| summarize Connections = count(), Devices = dcount(DeviceId) by RemoteUrl
| order by Connections desc
```

## Priority

- **Medium** (default): any hit.
- **High**: privileged device (InfraIT, Network, or SecOps admin role) or server; `--dangerously-skip-permissions` or `--dangerously-load-development-channels` in use; or the user doesn't recognize it.

## Response

1. Find the launch and any bypass flags:
   ```kusto
   DeviceProcessEvents
   | where DeviceId == "<DeviceId>" and Timestamp > ago(7d)
   | where ProcessCommandLine has_any ("--channels", "--dangerously-skip-permissions", "--dangerously-load-development-channels")
   | project Timestamp, AccountName, FileName, ProcessCommandLine
   ```
2. Review processes run within ±30 minutes of the alert for shells, archivers, or unusual network tools.
3. Check `~/.claude/channels/` for tokens and allowlists, and ask the user who is paired.
4. If unauthorized: end the session, revoke the bot token (BotFather or Discord **Reset Token**), remove Full Disk Access/Automation for iMessage, reset the chat account's credentials, and escalate to IR. Isolate the device if data access is suspected.

## Additional Resources

- [Claude Code channels documentation](https://code.claude.com/docs/en/channels)
- [Official channel plugin sources](https://github.com/anthropics/claude-plugins-official/tree/main/external_plugins)
- [Palantir ADS Framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE T1102.002](https://attack.mitre.org/techniques/T1102/002/), [T1219](https://attack.mitre.org/techniques/T1219/), [ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051)

---

## Implementation: Microsoft Defender XDR

Query file: [`claude_code_channel.kql`](./claude_code_channel.kql). Deploy as a scheduled custom detection, every 1 hour. Not NRT-eligible because of `union`; split into two single-table rules if you need NRT.

```kusto
let NetChannels =
    DeviceNetworkEvents
    | where InitiatingProcessFileName in~ ("bun", "bun.exe")
    | where RemoteUrl has_any ("api.telegram.org", "discord.com", "gateway.discord.gg", "discordapp.com")
    | extend Channel = iff(RemoteUrl has "telegram", "Telegram", "Discord")
    | project Timestamp, DeviceId, DeviceName,
              AccountName = InitiatingProcessAccountName, Channel,
              Evidence = RemoteUrl, RemoteIP,
              InitiatingProcessCommandLine, ReportId;
let iMessageChannel =
    DeviceProcessEvents
    | where FileName =~ "osascript"
    | where InitiatingProcessFileName =~ "bun"
    | where ProcessCommandLine has "Messages"
    | extend Channel = "iMessage", RemoteIP = ""
    | project Timestamp, DeviceId, DeviceName, AccountName, Channel,
              Evidence = ProcessCommandLine, RemoteIP,
              InitiatingProcessCommandLine, ReportId;
union NetChannels, iMessageChannel
```

| Setting | Value |
|---|---|
| Alert title | `Claude Code {{Channel}} channel active on {{DeviceName}}` |
| Severity / Category | Medium / Command and control |
| Entities | Device: `DeviceId`; User: `AccountName` |
| Custom details | `Channel`, `Evidence`, `InitiatingProcessCommandLine` |
| Automated actions | None (alert only until the false-positive rate is proven) |
