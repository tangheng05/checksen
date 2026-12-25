# Self-hosting

The README's [Quickstart](../README.md#quickstart) runs the bot locally. This page covers keeping it running on a Linux server, scanning files with ClamAV, and checking files up to 150 MB.

## systemd

```ini
# /etc/systemd/system/checksen.service
[Unit]
Description=CheckSen bot
After=network-online.target

[Service]
WorkingDirectory=/opt/checksen
ExecStart=/opt/checksen/target/release/checksen
Restart=always

[Install]
WantedBy=multi-user.target
```

Keep the keys in `.env` to yourself with `chmod 600 /opt/checksen/.env`. Then `systemctl enable --now checksen`. To update: `git pull && cargo build --release && systemctl restart checksen`.

### Told when it stops

With `TEAM_GROUP` set, the bot tells that group what goes wrong, but it can't say that it crashed. `checksen --down` says it instead, and systemd can run that:

```ini
# /etc/systemd/system/checksen-down.service
[Unit]
Description=Tell the team that CheckSen stopped
After=network-online.target
# At most once an hour.
StartLimitIntervalSec=1h
StartLimitBurst=1

[Service]
Type=oneshot
WorkingDirectory=/opt/checksen
ExecStart=/opt/checksen/target/release/checksen --down
```

```sh
sudo mkdir -p /etc/systemd/system/checksen.service.d
printf '[Unit]\nOnFailure=checksen-down.service\n' | sudo tee /etc/systemd/system/checksen.service.d/down.conf
sudo systemctl daemon-reload
sudo systemctl start checksen-down   # try it once
```

Some versions of systemd run it at every crash, others only when they give up restarting the bot, which `StartLimitIntervalSec=0` below turns off. Either way, a bot that is back says "CheckSen started" after a minute.

## ClamAV

On Ubuntu, install it and point the bot at its socket. It needs about 1.5 GB of RAM.

```sh
sudo apt install clamav-daemon
sudo systemctl enable --now clamav-freshclam clamav-daemon
echo 'CLAMD_ADDRESS=/var/run/clamav/clamd.ctl' >> /opt/checksen/.env
```

## Files up to 150 MB

Telegram only lets bots download 20 MB through its servers. To check files up to 150 MB, run Telegram's own Bot API server next to the bot in `--local` mode. It saves each file before the bot reads and deletes it, so keep its folder in memory with tmpfs. Get an `api_id` and `api_hash` from [my.telegram.org](https://my.telegram.org), then:

```sh
sudo mkdir -p /var/lib/telegram-bot-api
echo 'tmpfs /var/lib/telegram-bot-api tmpfs size=1g 0 0' | sudo tee -a /etc/fstab
sudo mount /var/lib/telegram-bot-api
docker run -d --restart=always --name telegram-bot-api -p 127.0.0.1:8081:8081 \
  -e TELEGRAM_API_ID=... -e TELEGRAM_API_HASH=... -e TELEGRAM_LOCAL=1 \
  -v /var/lib/telegram-bot-api:/var/lib/telegram-bot-api aiogram/telegram-bot-api
curl "https://api.telegram.org/bot$TELOXIDE_TOKEN/logOut"   # once, before the first start
echo 'TELEGRAM_API_URL=http://127.0.0.1:8081' >> /opt/checksen/.env
```

The bot must run on the same machine, since it reads files from that folder. ClamAV skips anything over 25 MB by default, so raise its limits too (big files need a few hundred MB of free RAM while they're checked):

```sh
sudo sed -i 's/^StreamMaxLength .*/StreamMaxLength 150M/; s/^MaxFileSize .*/MaxFileSize 150M/; s/^MaxScanSize .*/MaxScanSize 400M/; s/^MaxScanTime .*/MaxScanTime 180000/' /etc/clamav/clamd.conf
sudo systemctl restart clamav-daemon
```

The bot exits if the Bot API server isn't up yet, for example right after a reboot, so have systemd wait for Docker and keep retrying:

```sh
sudo mkdir -p /etc/systemd/system/checksen.service.d
printf '[Unit]\nAfter=docker.service\nStartLimitIntervalSec=0\n[Service]\nRestartSec=5\n' | sudo tee /etc/systemd/system/checksen.service.d/wait.conf
sudo systemctl daemon-reload
```
