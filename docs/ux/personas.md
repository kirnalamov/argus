# Personas

Who uses Argus, for the walkthroughs of `/argus-walkthrough`. Each persona judges Argus
only by what it shows: texts, buttons, their order, notifications and the journal.
None of them reads the code or this repository.

## Sergey, a developer with console programs

- Writes code every day. Runs `codex`, `gemini`, `claude`, `agy` and `npm` in PowerShell,
  Windows Terminal and the terminal of VS Code. Installs tools with `npm -g` and `winget`.
- Knows what PATH, Node.js and a firewall are, but does not want to think about them.
- Wants: the AI tools reach the network only through the tunnel, and work without fuss.
- Fears: a tool quietly works without protection; Argus breaks his setup.
- Gives up when: a tool fails with a raw network error and nothing says why.

## Anna, a user who is not technical

- Uses a browser, Telegram, Discord and a few apps from the Microsoft Store.
- A friend set up the tunnel client for her and told her to install Argus too.
- Does not know words like "exit", "adapter", "WFP", "helper" or "process tree".
- Wants: to press one button and know that the chosen apps are safe.
- Fears: breaking something; losing the network of the whole computer.
- Gives up when: a screen asks her to choose something she does not understand.

## Pavel, a cautious user who checks everything

- Wants no app of his to ever reveal his real IP: not on start, not when the tunnel
  drops, not after an update of an app.
- Reads the journal, opens Windows Firewall, tests by switching the tunnel off.
- Limits apps to one country or to saved IP addresses of his tunnel servers.
- Fears: a leak that he does not notice; a rule that silently stopped working.
- Gives up when: Argus says "protected" while it is not, or he cannot verify it.
