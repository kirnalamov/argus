# Scenarios

What the personas try to do, for `/argus-walkthrough`. A scenario ends when the goal is
reached or the persona gives up. Ids stay stable between runs, so reports can be compared.

| Id | Scenario | Personas |
|---|---|---|
| S1 | First start: install, administrator rights, start with Windows, the tunnel is found or not | Anna, Sergey |
| S2 | Protect a program with a window from the catalog or by its file (Telegram, a browser) | Anna, Pavel |
| S3 | Protect a console program by its command (`codex` installed with npm), then use it in a terminal that was open before | Sergey |
| S4 | Protect an app from the Microsoft Store | Anna |
| S5 | The tunnel drops and comes back while protected apps run | Anna, Pavel |
| S6 | Limit an app to a country or to saved IP addresses, then the tunnel moves to another exit | Pavel |
| S7 | A protected program updates itself and moves to a new version folder | Sergey, Pavel |
| S8 | Argus offers an update of itself | Anna |
| S9 | Stop protecting a program, then remove Argus; look into Windows Firewall afterwards | Sergey, Pavel |
| S10 | A protected program fails with a network error ("access forbidden by its access permissions") | Sergey, Pavel |
