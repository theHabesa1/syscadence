# systemd

For a single Linux host. The service runs as its own user with four capabilities, not as root.

```sh
sudo install -m 0755 syscadence /usr/bin/syscadence
sudo install -m 0644 syscadence.sysusers.conf /usr/lib/sysusers.d/syscadence.conf
sudo systemd-sysusers
sudo install -d -m 0750 -o root -g syscadence /etc/syscadence
sudo install -m 0640 -o root -g syscadence config.yaml /etc/syscadence/config.yaml
sudo install -m 0600 -o root -g root /dev/null /etc/syscadence/secrets.env
sudo install -m 0644 syscadence.logrotate /etc/logrotate.d/syscadence
sudo install -m 0644 syscadence.service /etc/systemd/system/syscadence.service
sudo systemctl daemon-reload
sudo systemctl enable --now syscadence
```

Check it:

```sh
systemctl status syscadence
journalctl -u syscadence -n 50
```

The log names every hook that did not attach and what is missing because of it. Read it once after the installation and again after a kernel update.

## Files

| File | Purpose |
|---|---|
| `syscadence.service` | The unit. The comments explain each privilege |
| `config.yaml` | Example configuration with every source and sink |
| `syscadence.sysusers.conf` | Creates the user |
| `syscadence.logrotate` | Keeps 14 days of verdicts. Change it to fit your retention rules, see [docs/privacy.md](../../docs/privacy.md) |

## Keep it running

A root user can stop the service. Send the logs off the host, and let your SIEM raise an alert when a host goes silent. The regular status record on standard error is meant for that.

## State of testing

CI checks the unit with `systemd-analyze` and the example configuration with the program's own parser. The combination of these restrictions with the kernel sensor has not been run yet. If the service fails with "operation not permitted", please open an issue with the output of `journalctl` and `uname -r`.
