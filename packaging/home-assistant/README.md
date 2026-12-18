# findex Agent as a Home Assistant app

A local app (`/addons/findex_agent` on the HA host) for aarch64 HAOS.

1. Copy `config.yaml`, `Dockerfile`, `run.sh` and an aarch64 `findex-agent` build into `/addons/findex_agent`, then reload the app store and install "findex Agent".
2. Mint a code on the Server (`findex-server enroll <user> <device> <ws-url>`) and set it as the app's `enrollment_code`; it is used once.
3. Turn off the app's Protection mode, which `full_access` needs, and start it.

All HA folders (config, share, media, backup, apps) live on one data partition, and an Agent indexes one root per Volume, so the app mounts that partition itself, makes the mount read-only and indexes its `supervisor` folder. HA's DNS doesn't resolve tailnet names, so the Server URL must be reachable on the LAN.
