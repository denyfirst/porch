# Running it yourself

Porch runs on your machine, from your address. The public site at
[porch.denyfirst.dev](https://porch.denyfirst.dev) is a demonstration that
scans only hosts this project owns; this page is the tool.

Nothing here is sent to this project. There is no account, no telemetry,
nothing that reports back: *we don't have the data to begin with*. The one thing a copy asks about
itself, whether a newer signed release exists, it asks GitHub, and only when
you tell it to ([Upgrading](#upgrading)).

---

## On a server, with Docker

The server needs Docker and nothing else: no Go, no source, no binaries. The
image has no base system — no shell, no package manager, no libc — only the
release's two Linux binaries, built byte for byte the same wherever they are
built. The release's `docker-compose.yml` names the image **by digest**, so
the compose file is the only thing a server has to check.

1. Install Docker. On Debian 13, or Ubuntu 24.04 and later, from the
   system's own packages: the engine, the `docker` command and Compose,
   updated with the rest of the system. The names differ, so each system has
   its own lines.

   Debian 13:

   ```sh
   sudo apt-get update
   sudo apt-get install -y docker.io docker-cli docker-compose
   sudo docker compose version
   ```

   Ubuntu 24.04 or later:

   ```sh
   sudo apt-get update
   sudo apt-get install -y docker.io docker-compose-v2
   sudo docker compose version
   ```

   The last line has to print a version.

   - Debian 13 puts the `docker` command in `docker-cli`. `docker.io` holds
     only the engine, and a system set not to install recommended packages,
     as many cloud images are, otherwise has a running engine and no
     `docker` command (seen on a cloud provider's Debian 13 image on
     2026-10-20). Ubuntu 24.04 has no `docker-cli`: its `docker.io` carries
     the command, and naming a package that does not exist stopped the whole
     install there (reported on 2026-11-12).
   - Ubuntu calls Compose `docker-compose-v2`. Its `docker-compose` is the
     old Compose v1, a separate `docker-compose` command unmaintained since
     2023, and it is not used here: every command in this guide is
     `docker compose`, with a space. A server where `docker-compose up -d`
     works and `sudo docker compose up -d` answers that `compose` is not a
     docker command has only v1; the Ubuntu lines install v2 beside it
     (reported on 2026-11-13).

   On any other system, follow
   [Docker's guide](https://docs.docker.com/engine/install/). Red Hat's
   family (RHEL, Rocky, AlmaLinux, Fedora) has no lines here yet: Docker is
   not in its own packages, and SELinux keeps a container from reading a
   directory that is not labelled for it, which this compose file's data
   directory is not. Lines for it are added once they have run there.

   Every `docker` command in this guide runs with `sudo`. Without it the
   socket refuses (`permission denied while trying to connect to the Docker
   daemon socket`), and the other way past that, adding yourself to the
   `docker` group, is root without a password: anyone with your login could
   start a container that mounts `/`.

2. Get the compose file and the signed list that covers it, and check them.
   Set `V` to the release to install: the one
   [porch.denyfirst.dev](https://porch.denyfirst.dev) names, whose page shows
   these lines with it filled in, or the newest on the releases page.

   ```sh
   V=vX.Y.Z
   mkdir -p porch && cd porch
   for f in docker-compose.yml SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/porch/releases/download/${V}/${f}" && break; sleep 2; done; done
   echo 'releases@denyfirst.dev namespaces="porch-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
   ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n porch-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v v="${V}" 'NF == 2 && length($1) == 64 && $1 !~ /[^0-9a-f]/ { n[$2]++ } END { exit !(n["docker-compose.yml"] == 1 && n["porchd_" v "_linux_amd64"] == 1) }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS || { rm -f docker-compose.yml; echo 'STOP: docker-compose.yml did not verify and was removed'; }
   rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
   ```

   It has to print `Good "porch-release@denyfirst.dev" signature for
   releases@denyfirst.dev with ED25519 key
   SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y` and
   `docker-compose.yml: OK`. Otherwise it prints `STOP` and removes the
   compose file, so the next step has nothing to start. The last line
   removes the key and the signed list, which only the check needs.

   Each file is tried up to three times, so a dropped connection is not the
   end: a `curl:` error above a good check is a try that was repeated. `STOP`
   with `curl:` errors above it means that a download kept failing, or that
   `V` names no release. Check `V` and paste the lines again. `STOP` without
   them means that a file is not what the signed list says.

   The key is written out rather than fetched: a key fetched from GitHub comes
   from the same place as the release, and whoever could replace one could
   replace the other. The release is named rather than taken from GitHub's
   *latest* for the same reason: a signature says who made a release, not
   that it is the newest, so a redirect moved to an older release would pass
   it. The key line names Porch's namespace, `porch-release@denyfirst.dev`,
   so the key verifies nothing signed in another: the same key signs every
   denyfirst product's list, and until v0.45.0 all of them were signed in
   `file`. A release before v0.46.0 is checked with the lines in its own copy
   of this page. The `awk` checks that the signed list is `V`'s and Porch's:
   that it names the compose file and `porchd_V_linux_amd64` exactly once
   each, as whole lines. `sha256sum --ignore-missing` passes over any file a
   list does not name, so it does not say that on its own.
   [`verify.md`](verify.md) says what each part proves.

3. Make the data directory for the user the container runs as, and start it.
   The image has no shell to do this from inside:

   ```sh
   mkdir -m 700 -p porch-data && sudo chown 65534:65534 porch-data
   sudo docker compose up -d
   sudo docker compose logs porch 2>&1 | grep -A2 "setup code"
   ```

   The pull from `ghcr.io` is anonymous unless root on this machine ran
   `sudo docker login` there; then GitHub learns which account installed it.
   `sudo docker logout ghcr.io` first if that matters.

   The first start writes the verification secret to `porch-data/secret`.
   Keep it: every domain's record is derived from it. It also prints a
   **setup code** once, in the log. No password exists yet: you choose it
   with the code on the first page you open. The code works once, for
   fifteen minutes; restart the service for a new one. Docker keeps the log,
   but a code that was used or has expired opens nothing.

   The code is on standard error, which Docker keeps apart from standard
   output: without `2>&1`, `grep` sees nothing and the whole log goes past it
   to the screen. If the last line prints nothing, the service is still
   starting; run it again a moment later.

4. Open it. The compose file publishes the service on the server's own
   loopback only. From your computer:

   ```sh
   ssh -L 8080:127.0.0.1:8080 you@your-server
   ```

   and open `http://localhost:8080`.

   A server whose SSH refuses forwarding (`AllowTcpForwarding no`) answers
   `administratively prohibited`. Allow this one address and nothing else, in
   a file read before the one that forbids it, since the first value read is
   the one used:

   ```sh
   printf 'AllowTcpForwarding local\nPermitOpen 127.0.0.1:8080\n' | sudo tee /etc/ssh/sshd_config.d/00-0-porch.conf
   sudo sshd -t && sudo systemctl reload ssh
   ```

5. The first page is **Set up porch**. Enter the setup code and choose the
   password, at least twelve characters; you are signed in, on **Security**,
   where two-step sign-in is turned on. Every page and the API are behind the
   password. Until it is chosen, every address shows the setup page and
   nothing else, and only somebody who can read the server's log has the code.

6. Add a domain under **Domains**. The page shows a TXT record,
   `_porch-challenge.<domain>`, to publish at your DNS provider. Once it is
   there, every name under that domain can be checked. Delete the record and
   the domain is refused again. Each check's page and **Names** offer the
   domains added here to choose from, with a name under the chosen one, such
   as `www`, typed beside it where the check reads one.

### Where the record goes at your provider

Type `TXT`, the name, and the value pasted as it is. Most providers add your
domain to the name, so type only the part before it: for
`_porch-challenge.www.example.com` in `example.com`, that is
`_porch-challenge.www`.

| Provider | The name goes in |
|---|---|
| Cloudflare | Name |
| Amazon Route 53 | Record name, with the value inside double quotes |
| Google Cloud DNS | DNS name |
| Azure DNS | Name |
| GoDaddy | Name |
| Namecheap | Host |
| Hetzner | Name |
| DigitalOcean | Hostname |
| A zone file | The whole name with a final dot, the value inside double quotes, then a reload |

A provider missing from the table works exactly as well: the record is read
from whichever servers the zone names.

### Upgrading

Under **This installation**, **Check now** asks GitHub for the latest
release's signed list and checks it with the release key built into this
copy; the daily check, off until you turn it on, asks when you turn it on and
then once a day. The request
carries no cookie, no version and nothing about the installation; GitHub sees
the server's address. The choice is kept in `porch-data/updates.json`, not
sealed: it says only whether the daily check is on. Nothing is installed:
when a newer release verifies, the **Overview** and each check's page show
the commands for it, with a Copy button. Where the daily check is on and the
release it found was found more than an hour before, the page asks again
first, so the commands name the newest release rather than the one the
morning's check found.

A signature says who made the list, not that it is the newest. Whoever could
change what GitHub serves could keep a newer release from being shown, but not
make an older one install: the commands check that the signed list is the
named release's.

Releases from v0.46.0 on are signed in `porch-release@denyfirst.dev`, Porch's
own namespace, where every earlier one was signed in `file`, the namespace every
denyfirst product used. From v0.45.0 the check and the commands an
installation shows know it: each release is verified in the namespace its version is signed
in, and the key line the commands write for v0.46.0 and later names that
namespace, so the key verifies nothing signed in another. A list signed in
`file` that names v0.46.0 or later is refused. An installation running v0.44.1
or earlier does not know it: its check says v0.46.0 does not verify, and its
lines stop without changing anything. Run the lines below instead: they check
in Porch's namespace. [`verify.md`](verify.md) says the same for checking by
hand.

By hand, with `V` set to the release you are moving to:

```sh
V=vX.Y.Z
cd ~/porch
grep -qs 'ghcr.io/denyfirst/porch@sha256:' docker-compose.yml && mkdir -p "update-${V}"
test -d "update-${V}" && for f in docker-compose.yml SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSL -o "update-${V}/${f}" "https://github.com/denyfirst/porch/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev namespaces="porch-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > "update-${V}/allowed_signers"
if ssh-keygen -Y verify -f "update-${V}/allowed_signers" -I releases@denyfirst.dev -n porch-release@denyfirst.dev -s "update-${V}/SHA256SUMS.sig" < "update-${V}/SHA256SUMS" && awk -v v="${V}" 'NF == 2 && length($1) == 64 && $1 !~ /[^0-9a-f]/ { n[$2]++ } END { exit !(n["docker-compose.yml"] == 1 && n["porchd_" v "_linux_amd64"] == 1) }' "update-${V}/SHA256SUMS" && (cd "update-${V}" && sha256sum --ignore-missing -c SHA256SUMS); then cp "update-${V}/docker-compose.yml" docker-compose.yml && sudo docker compose up -d && rm -r "update-${V}" && sudo docker image prune -a -f --filter label=org.opencontainers.image.source=https://github.com/denyfirst/porch; else rm -rf "update-${V}"; echo "STOP: ${V} did not verify; its download was removed and nothing was changed"; fi
```

The first line goes to `~/porch`, where the install puts it; if yours is
elsewhere, change that line. The second goes on only where the compose file
is Porch's, so run anywhere else, in another project's folder included,
nothing is fetched and nothing is changed. They fetch into a folder of their
own, check the signature, that the signed list is `V`'s and Porch's, not an
older release's or another product's, and the compose file's digest. Only then
is the new compose file put in place of the one in use. A dropped download is
tried again, up to three times. Each line is safe on its own: a pasted line
runs whether or not the one before it worked, and nothing beside the compose
file in use is written until the last one has verified. If anything does not verify, the last
line removes the folder and prints `STOP`. The data directory, the password
and every published record stay.

Once the new version has started, the same line removes the folder and every
Porch image no container uses: the one just replaced, and any an interrupted
update left. It picks them by the label every Porch image carries, so no other
image on the server is touched. Nothing else is kept either.

Run the newest release: an older one lacks every security fix made since. If
the newer one does not work on your server, the same lines with `V` set to the
release you left put it back, checked the same way, with its image pulled
again. Do that only until a fix is out.

Earlier versions of these lines kept `docker-compose.yml.before-V` and the
`update-V` folder, and the install kept `allowed_signers`, `SHA256SUMS` and
`SHA256SUMS.sig`. None of them is needed. In the installation's directory:

```sh
cd ~/porch
grep -qs 'ghcr.io/denyfirst/porch@sha256:' docker-compose.yml && rm -rf update-v* docker-compose.yml.before-v* allowed_signers SHA256SUMS SHA256SUMS.sig
sudo docker image prune -a -f --filter label=org.opencontainers.image.source=https://github.com/denyfirst/porch
```

An installation made before v0.40.1 may have made `porch-data` readable and
writable by its group, where the shell's umask allowed it. Only the service's
user needs it:

```sh
sudo chmod 700 ~/porch/porch-data
```

Changes of your own belong in `docker-compose.override.yml`, which Docker
Compose reads beside the compose file and an update leaves alone.

An installation from v0.25.1 or before built its image on the server, and the
build cache could hold a copy of `porch-data`. Remove both:

```sh
sudo docker image rm porch
sudo docker builder prune -a -f
```

### Removing it

In the installation's directory:

```sh
sudo docker compose down --rmi all
cd .. && sudo rm -rf porch
```

That removes the container, the image and `porch-data`: the secret, the sealed
password and every kept report. Nothing else on the server holds them.

Then delete the `_porch-challenge` TXT record. It proves nothing once the
secret is gone, but it stays public and says the domain was checked with
Porch.

### Behind a reverse proxy

If Nginx Proxy Manager, Caddy or Traefik already opens your other services by
name, it opens Porch the same way. Porch has to be told two things: the name
you open it by, and which proxy brings it. Until then it refuses every name.

Do steps 1 to 3 of the install first. `porch.home.lan` and the names of the
container and the network below are examples; write your own.

1. Find your proxy's container and its network:

   ```sh
   sudo docker ps --format '{{.Names}}  {{.Networks}}'
   ```

   The proxy's line reads like `npm-app-1  npm_default`: the container, then
   the network.

2. Write the name and the container into `.env`, beside the compose file:

   ```sh
   cd ~/porch
   printf 'PORCH_NAME=porch.home.lan\nPORCH_PROXY=npm-app-1\n' >> .env
   ```

   and put Porch on the proxy's network, in `docker-compose.override.yml`:

   ```yaml
   services:
     porch:
       networks:
         - default
         - proxy
   networks:
     proxy:
       external: true
       name: npm_default
   ```

3. Start it again, and read what it says about the name:

   ```sh
   sudo docker compose up -d
   sudo docker compose logs porch 2>&1 | grep https://
   ```

   `answers to https://porch.home.lan through the proxy at` and an address
   means that Porch found the proxy. `has no address this installation can
   see` means that the container's name is wrong, or that Porch is not on its
   network.

4. Add Porch to the proxy.

   **Nginx Proxy Manager:** *Hosts*, *Proxy Hosts*, *Add Proxy Host*.

   | Field | Value |
   |---|---|
   | Domain Names | `porch.home.lan` |
   | Scheme | `http` |
   | Forward Hostname / IP | `porch` |
   | Forward Port | `8080` |
   | *SSL* tab | a certificate for the name, and *Force SSL* |

   **Caddy:**

   ```
   porch.home.lan {
   	tls internal
   	reverse_proxy porch:8080
   }
   ```

   **Traefik:** labels on Porch, in the same override. `websecure` is the name
   of your HTTPS entry point:

   ```yaml
   services:
     porch:
       labels:
         - "traefik.enable=true"
         - "traefik.docker.network=npm_default"
         - "traefik.http.routers.porch.rule=Host(`porch.home.lan`)"
         - "traefik.http.routers.porch.entrypoints=websecure"
         - "traefik.http.routers.porch.tls=true"
         - "traefik.http.services.porch.loadbalancer.server.port=8080"
   ```

   **nginx:** in the `server` block that has the certificate:

   ```
   location / {
       proxy_pass http://porch:8080;
       proxy_set_header Host $host;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   }
   ```

5. Open `https://porch.home.lan`.

**The name needs HTTPS in the proxy.** Porch takes its password over nothing
else. A certificate from an authority of your own does, and so does one from
Let's Encrypt for a name in a domain you own, got with a DNS challenge, which
opens nothing to the internet.

If the page is a short error instead, its code says which part is missing:

| Code | What to do |
|---|---|
| `host_not_served` | `PORCH_NAME` is empty, or is not the name in the address bar |
| `not_through_proxy` | the request came from another container than `PORCH_PROXY` names |
| `not_over_https` | the page was opened with `http://`, or the proxy does not send `X-Forwarded-Proto` |

**A proxy on the server itself, outside Docker,** reaches Porch at
`127.0.0.1:8080`, and Porch sees it at the address of its own network's
gateway. Fix that address in `docker-compose.override.yml`, in place of the
one above, and name it:

```yaml
networks:
  default:
    ipam:
      config:
        - subnet: 172.30.87.0/28
          gateway: 172.30.87.1
```

```sh
printf 'PORCH_NAME=porch.home.lan\nPORCH_PROXY=172.30.87.1\n' >> .env
sudo docker compose down
sudo docker compose up -d
```

**What Porch believes, and from whom.** Only that proxy is believed about how a
visitor reached it and from which address. Every visitor then has an allowance
of their own for guessing the password, and nobody can take another's by
writing a header. What passes between the proxy and Porch is not encrypted, so
the two share a machine: an address on the internet is refused. Other
containers on that network can reach Porch's port, as they reach each other's,
and meet its password.

An override with a `command` of its own, as below, replaces the compose file's,
and these two lines have to be in it:

```yaml
      - "-name=${PORCH_NAME:-}"
      - "-proxy=${PORCH_PROXY:-}"
```

### A public address, with a certificate

`porchd` reads a certificate from disk and reloads it when it is renewed. Put
this in `docker-compose.override.yml`, beside the compose file:

```yaml
services:
  porch:
    command:
      - "-listen"
      - "0.0.0.0:8443"
      - "-verification-secret-file"
      - "/data/secret"
      - "-access-file"
      - "/data/access"
      - "-tls-cert"
      - "/certs/live/scan.example.com/fullchain.pem"
      - "-tls-key"
      - "/certs/live/scan.example.com/privkey.pem"
    ports:
      - "443:8443"
    volumes:
      - /etc/letsencrypt:/certs:ro
```

A `command` there replaces the compose file's, so every argument has to be
there. Ports and volumes are added to the compose file's: its loopback port
stays published, with nothing listening behind it. Without `-access-file`
there is no password, and `porchd` refuses to start, on loopback or anywhere
else. The key has to be readable by user 65534. Nothing listens on port 80,
so get the certificate with a DNS challenge, or with `certbot certonly
--standalone` while the service is stopped.

---

## Proof of control

A scanner anyone can reach and point anywhere is an **open scanner**, and it
is *your* address in every scanned host's logs. So `porchd` will not start
without `-verification-secret-file`, on loopback or anywhere else, and no flag
turns that off. The compose file sets it. `porchd -version` says which you
have:

```
scans only domains it has been shown control of
```

- **The record is safe to show.** Its value is derived from this
  installation's secret and the one domain. Copied to another domain or
  another installation it is the wrong value.
- **It is asked every time.** Nothing remembers a proof. Remove the record and
  the next check is refused. A lookup that fails is never taken as proof.
- **It is read from the zone's own servers**, walked from the root over TCP
  port 53, not from a resolver. A resolver that lies cannot prove a domain. A
  firewall that allows the server only its own resolver refuses every proof.
- **Signed only.** With a validating resolver you trust,
  `-verification-requires-dnssec` accepts only DNSSEC-signed records.
- **Starting over.** Delete `porch-data/secret` and restart. Every record
  published so far stops proving anything.
- **What it does not prove** is who owns the addresses a name points at.
  Private and reserved addresses are refused, and each host has a budget. A
  host on your own network is checked through internal mode instead, below.

Two questions go to the source that holds the answer, directly from your
server, and only about proven domains: Cert Spotter, for certificates logged
for your names that your server did not present, and each certificate's own
authority, for whether it was revoked. Cert Spotter answers about ten
requests an hour per address without a key; set `CERTSPOTTER_TOKEN` to an
SSLMate API key for more.

---

## The password, and what it seals

There is one password, for whoever runs the installation.

- **It is never written down.** `porch-data/access` holds a random key sealed
  with AES-256-GCM under PBKDF2-SHA256 at 600,000 iterations. Everything the
  installation keeps is encrypted under that key, so a copy of the disk holds
  nothing readable without the password.
- **History** keeps each report whole in `porch-data/history`, one sealed file
  per report under a random name, at most a thousand, oldest dropped first.
  Any report can be deleted for good. Opening one sets it beside the previous
  report for the same check and host.
- **Overview** puts every proven domain against the five questions a report
  opens with, answered from the newest report each check kept for it and for
  every name under it, with the dates they were kept. Under the table is what
  changed since each check's report before. It reads only what History and
  Domains hold: nothing is checked from it, and nothing is kept for it.
- **Domains** are kept in `porch-data/domains.sealed`: the names and the date
  each was added. Whether each is proven is asked again every time.
- **The key that signs reports** is kept in `porch-data/signing.sealed`, once
  there is one: see [below](#a-signed-report-for-an-auditor).
- **A lost password cannot be recovered**, by anyone. Move
  `porch-data/access` aside and restart: a new setup code is printed, and the
  old history, domain list, second factor and signing key are moved to
  `porch-data/retired-<date>/`, never deleted. They open only with the old
  access file and its password.
- **A session** is a cookie no script can read and no other site can send. It
  ends on sign-out, after twelve hours, or on restart; changing the password
  ends every other session. Guesses are slowed per address. A password sent in
  plain HTTP to anything but `localhost` is refused before it is read.
- **The last run of a check** is shown again when you come back to its page,
  for as long as the session lasts. The session holds, in memory, the names of
  the History reports runs kept, and nothing of what they say; signing in
  again starts with empty pages, and earlier runs are under History. Each
  check has its page under **Checks** in the menu; what they found together
  is on the **Overview**. New check, which ran every check at once, went in
  v0.49.0.

### Two-step sign-in

Under **Security**, turning on the **Two-step sign-in** switch shows a code to
scan with an authenticator app (Aegis, 2FAS, KeePassXC and the like, any app
for RFC 6238 codes). Confirm it with a code the app shows; ten recovery codes
are shown once. From then on a sign-in asks for the password
and a code from the app, or one of the recovery codes. A code from the app is
sent as its sixth digit is typed, at sign-in and in "Confirm it's you"; a
recovery code is sent with the button. Turning the switch off asks first, then
removes the key and the codes.

The entry appears in the app as `denyfirst · porch`, and nothing in it names
the server. No picture is sent with it: apps that show a logo choose one from
their own list by the issuer's name, and a logo fetched from an address would
tell that address the installation exists. An entry added before 0.35.1 was
listed under the issuer `Porch`, and some apps drew another company's logo
beside it; turning the switch off and on again lists it under `denyfirst`.

- **What it protects.** A password that is guessed, phished, reused or read
  over someone's shoulder no longer signs in by itself. That matters most for
  an installation reached over HTTPS from the internet. Through the SSH tunnel
  the guide uses, the SSH key is already a factor in front of the password.
- **What it does not.** What is kept is still encrypted under the password: a
  copy of the disk is protected by the password, as before, and not by the
  code. A code typed into a page that imitates this one can be used by that
  page within thirty seconds; a passkey would resist that, a code does not.
  And it is no defence against somebody who can already run commands on the
  server.
- **What is kept.** The authenticator's key and the unused recovery codes, in
  `porch-data/second-factor`, sealed under the same key as the history. The
  recovery codes are kept only as a keyed hash. A code is accepted once.
- **Wrong codes.** With the right password, five wrong codes in five minutes,
  across every address, and codes wait until the five minutes end; a recovery
  code still works. A wrong password and a wrong code get the same answer, so
  the page does not say which was right. How many wrong codes came with the
  right password is shown under Security after the next sign-in: if
  they were not yours, the password has leaked, so change it.
- **Changing it.** Turning it on or off, making new recovery codes and
  changing the password need a session signed in, or confirmed, in the last
  ten minutes. Past that, **Confirm it's you** asks for a code from the app
  or a recovery code (the password, while two-step sign-in is off), and the
  next ten minutes need nothing more. Five wrong answers end the session.
  Changing the password also asks for the current one. Turning two-step
  sign-in on or off, and changing the password, end every other session.
- **A lost phone.** Sign in with a recovery code, then turn it off and on
  again with the new phone. With no recovery code left, on the server, in the
  installation's directory:

  ```sh
  sudo rm porch-data/second-factor
  ```

  The password alone signs in again from the next attempt. Whoever can do this
  can already read everything the service holds, so it opens nothing new.
- **Moving the access file aside** for a new password moves this file with the
  history, since it opens only with the old key.

### A signed report for an auditor

Under a report opened from **History**, a name opened from the **Overview**, and
a check that has just run, **Signed, for an auditor** saves a ZIP. From the
Overview it covers the newest report of every check on that name; elsewhere, the
report on the page. In it:

| File | What it is |
| --- | --- |
| `report.html` | to read and to print: what was checked and when, each broken rule with its reason, its document and how to put it right, what could not be established, and the requirements the findings touch |
| `report.json` | the same findings as data, with each check's whole report |
| `report.html.sig`, `report.json.sig` | a signature on each, so either can be passed on alone |
| `signers` | the key they are checked with |
| `CHECK.txt` | how to check them |

Checking takes OpenSSH and nothing of ours, in the folder the files were
unpacked in:

```sh
ssh-keygen -Y verify -f signers -I porch -n porch-report@denyfirst.dev -s report.html.sig < report.html
```

On Windows run it in Command Prompt: PowerShell does not take the `<`.

- **What the signature shows.** That the file is as this installation wrote it.
  The key comes in the ZIP, so by itself it shows only that the files belong
  together: the auditor compares its fingerprint with the one **This
  installation** shows beside **Signs reports with**, which you read out to
  them another way than you sent the ZIP.
- **What it does not.** When the report was made: the dates are from this
  server's clock, and nobody else vouches for them. And that this installation
  runs the program we released: whoever runs a server runs what is on it.
- **What is signed.** Only what this installation kept. The page sends the names
  of the reports, never their contents.
- **The requirements.** Each finding names the requirements of PCI DSS v4.0.1,
  ISO/IEC 27001:2022 Annex A and NIS2's Implementing Regulation (EU) 2024/2690
  it touches. The reading is ours, checked against published lists of the
  requirements and not against the standards themselves, so look each number up
  before you rest anything on it. It says what an assessor of that requirement
  would want to know. It does not say that a requirement is met, or
  that one is not.
- **The key** is an Ed25519 key of this installation's own, made with the first
  signed report and kept in `porch-data/signing.sealed`, sealed like the
  history. Changing the password keeps it. It is not the key denyfirst signs
  releases with, and it signs for reports alone.
- **If it does not open.** Porch says so and makes no other in its place, since
  every report signed before would then look like another installation's. Put
  the file back from a backup. Without one, move `signing.sealed` aside; the
  next signed report makes a new key, and whoever holds an earlier report has to
  be told that the fingerprint changed.
- **What the ZIP gives away.** The name checked, what was found and how to put it
  right, which is what somebody attacking it would want as well. Send it as you
  would a list of your open problems. It names no address of this installation;
  two reports signed by one installation can be seen to be, by the key.

---

## Checks from your network

Internal mode lets this installation check a server on your own network, such
as an intranet site or an internal SSH server, with the same checks, rule sets
and words as a public one. It changes where Porch may look, never how: a weak
cipher is weak at 10.0.10.20 as it is at a public address. It is off until you
turn it on, and the demonstration has none.

### Before you turn it on

- **Two-step sign-in.** Internal mode is turned on, and what it may reach is
  changed, only with the password and a fresh code. Turn two-step sign-in on
  first, under **Security**. Turning internal mode off takes the session
  alone.
- **The container has to sit on your network.** In the compose file's own
  network the container sees only Docker's bridge to this server, and This
  installation offers nothing else. Give it an address of its own on your
  network, as below.

### Put the container on your network

Put this in `docker-compose.override.yml`, beside the compose file, with your
network's values in place of the examples:

```yaml
services:
  porch:
    command:
      - "-listen"
      - "172.30.250.2:8080"
      - "-verification-secret-file"
      - "/data/secret"
      - "-access-file"
      - "/data/access"
    networks:
      porch:
        ipv4_address: 172.30.250.2
        gw_priority: 1
      lan:
        ipv4_address: 10.0.10.250

networks:
  porch:
    ipam:
      config:
        - subnet: 172.30.250.0/24
  lan:
    driver: ipvlan
    driver_opts:
      parent: eth0
      ipvlan_mode: l2
    ipam:
      config:
        - subnet: 10.0.10.0/24
          gateway: 10.0.10.1
```

- **`lan`** is your network. `parent` is this server's interface on it, as
  `ip -br addr` names it; `subnet` and `gateway` are the network's own; and
  `10.0.10.250` is a free address on it that your DHCP server will not hand
  out.
- **`porch`** is the container's own link to this server, in place of the
  compose file's. Its subnet is any private network nothing else on this
  server uses.
- **`-listen`** names that link's address. The service answers on the
  loopback port as before, and never at its address on your network.
- **`gw_priority: 1`** keeps the internet behind this server's firewall, as
  before, rather than on your network's gateway. It needs Docker 28 or later.
- Where your network refuses ipvlan, `driver: macvlan` with
  `macvlan_mode: bridge` in place of the two ipvlan lines does the same, with
  an address that has its own MAC.
- A `command` here replaces the compose file's. With a certificate, as above,
  listen on the same address at port 8443 and keep `-tls-cert` and
  `-tls-key`.

Then `sudo docker compose up -d`. This installation now offers two networks:
list your network's. The other is the container's own link to this server.

**A VPN such as Tailscale, or a cloud network that gives a container no
address of its own**: run the container on this server's network instead.

```yaml
services:
  porch:
    network_mode: host
    command:
      - "-listen"
      - "127.0.0.1:8080"
      - "-verification-secret-file"
      - "/data/secret"
      - "-access-file"
      - "/data/access"
```

The service then listens on this server's own loopback, where the published
port was, and the SSH tunnel is unchanged. What it gives up: the container
shares this server's network. Porch never connects to a loopback address,
but a fault in it would reach every service this server keeps on 127.0.0.1.
Use it only where the first way cannot work.

### Turning it on

Under **This installation**, **Checks from your network**, press **Change**:

- **Ranges**: the networks a check may reach, at most 16, each written as the
  network itself, such as `10.0.10.0/24`. Each is a private network this
  server is connected to, and the page offers them. Private is RFC 1918,
  `100.64.0.0/10` where VPNs number hosts, and `fc00::/7`. In a container,
  the page says so: a network it offers there is usually only the
  container's own link to this server.
- **Resolver, if any**: your DNS server for internal names, at an address
  inside a range. Internal names are asked of it alone, over TCP; this
  server's own resolver is never asked, since it can pass an internal name on
  to a public one. Left empty, a check from your network takes addresses.
- **Certificate authority, if any**: your own authority's certificate, in
  PEM. It is trusted for checks from your network and for nothing else, and
  shown by its fingerprint.
- Then the password and a code.

**Never reached, whatever the ranges say**: this server itself, link-local
addresses and the cloud metadata services (169.254.169.254, fd00:ec2::254,
100.100.100.200), and what is not a host. The page prints the list as the
program holds it, and no setting reaches it.

### What a check from your network does

- **On the check's page**, choose **Your network** under From, and name one
  host: an address, or a name your resolver answers. SSH, Transport and
  Reach check from your network; Mail and DNS do
  not yet. Reach reads a site by its name, so it needs one.
- **One host, never a range.** A range is refused before anything is asked,
  and nothing walks a network or lists what answers.
- **It connects to that host and to nothing else**, on the check's own ports:
  22 for SSH, 443 for Transport, 443 and 80 for Reach. So it asks nobody what
  a public check asks others: no certificate transparency log, no revocation
  list or responder, no certificate authority, no public DNS, no HSTS preload
  list. Reach follows a
  redirect only on the same name.
- **A name is asked of your resolver alone**: for its address, and by SSH
  for its SSHFP records, which are compared with the host key. A host given
  by its address has no name a record could be published under, so SSH asks
  nothing more and grades the server on the rest.
- **A certificate your authority vouches for** is reported as trusted by it,
  never by a public root, and the rules that bind a public authority, such as
  random serial numbers, the limit on a certificate's lifetime and the
  browsers' logging policy, are not applied to it. One valid for longer than
  a public certificate may be is said to be, and not graded for it.
- **The fix under a finding is one for your network.** Where a certificate has
  to be replaced it says how to have your own authority sign one, with the key
  made on the host and never leaving it. A public authority cannot sign for a
  name that exists only on your network, and publishes the names it does sign.
- **The report says it was checked from your network**, and which range
  admitted it. History lists these reports apart, each is compared only with
  one checked from your network before it, and the Overview reads none of
  them. Watch can check each host every day, under **On your network**.

### What it keeps

- **`porch-data/internal.sealed`**: whether it is on, the ranges, the
  resolver, the certificate authority and the hosts Watch checks, sealed under
  the same key as History, and moved aside with the rest when the password is
  reset.
- **Reports** go to History, as every report does.
- **Nothing about a host on your network leaves this server.** A Watch
  message counts hosts and names none, and the update check sends nothing
  about checks.

---

## Watch

Under **Watch**, turn on **Every day** and choose the hour, in UTC. Once a
day, a few minutes past it, the installation runs Transport, Reach, Mail and
DNS on what is turned on under **What it checks**, and sends a message when
something new needs looking at. SSH has a switch of its own there. A host
turned on under **On your network** is checked from your network, as below.

- **What it checks** is chosen name by name: each proven domain, and under
  it each name a check of which is kept in History. A domain proven before
  v0.41.0 stays on until it is turned off. A domain proven since, and every
  name under one, starts off: a check of somebody's server every day is one
  somebody chose. The choice is kept in the sealed domain list, never in the
  clear, and at most 20 names under one domain are watched. The Overview
  marks each name Watch checks with **Watched daily**.
- **SSH** is chosen apart, on the same list: a name's SSH server is offered
  once you have checked it on the **SSH** page, and starts off, with the name's
  other checks on or off. It has a switch of its own because a server's log
  shows it, a few lines a day ([checks.md](checks.md#ssh)). At most 20 under one
  domain are watched.
- **On your network**, where internal mode is on, is chosen host by host:
  each host a check of which from your network is kept in History. Watch
  repeats on it, from your network, the checks kept about it from there:
  Transport, Reach or SSH, whichever somebody ran. SSH is among them here,
  since a host is chosen only after somebody checked it. Each goes through
  the same service as a check from your network on a check's page, held to
  the same ranges and never list, and is compared only with what was seen
  from your network. Every host starts off; at most 20 are watched; the
  choice is kept sealed in internal mode's own settings, never in the clear.
  While internal mode is off nothing on your network is checked, and a host
  turned on says **Paused**. A host your resolver gives no address for that
  day, or one now outside your ranges, counts as a check that could not run.

- **It checks as a check's page does.** Each check goes through the same service,
  with the same proof of control, limits and budgets, about half a minute
  apart. Every report is kept in History, and the **Overview** answers from
  them.
- **Only while unlocked.** The key that seals what is kept is in memory once
  somebody has signed in, and never on disk. After a restart nothing is
  checked until somebody signs in, and Watch sends a message saying so straight
  away. An hour that passed while it was locked is made up as soon as somebody
  signs in that day.
- **What counts as new**: a finding no report before it had, a verdict that
  got worse under the same rule set, a domain that stopped answering, a
  domain whose proof has gone, a key exchange that resists a quantum
  computer less than it did ([post-quantum.md](post-quantum.md)), an SSH host
  key no earlier report about the server showed, code in the page from a host
  no earlier report listed there, a certificate that is overdue for
  renewal, and a certificate the public
  logs list for the name that the report before did not: valid, and not the one
  the server presents. A renewal that was put in place
  sends nothing, nor does the certificate it replaced, which the logs listed
  already; a search of the logs that did not answer, either time, compares
  nothing. A finding that went away is in History, and sends nothing.
- **Another host key** is what a reinstalled server shows, and what a server
  that only claims to be yours shows. The report in History has both keys, as
  `ssh` prints them. If nobody changed it, find out why before anybody signs in
  over SSH. A name with several servers behind it shows each one's key in
  turn: each is new once.
- **New code in the page** is what a tag somebody added looks like, and what a
  page changed to send out what is typed into it looks like. The Reach report
  names the host, whose it is where that is known, and what it can do
  ([checks.md](checks.md#web)). If nobody put it there, somebody else can change
  the page. Only a page read whole is compared.
- **A certificate overdue for renewal** is one whose authority asked for the
  next one by a day that has gone by, and that is still served. Usually the
  ACME client has stopped: read what it last logged. If it has not, the
  authority may want the certificate replaced early, which is what it does
  before it revokes one: the report says why where the authority does. Renew
  now either way. Counted once for each certificate.
- For all three, Watch reads the newest 100 reports kept about the name. A report
  deleted from History is one it no longer knows.
- **Run now** and **Send a test message** are on the page.
- **What it keeps on disk**, in `porch-data/watch.json`: whether it is on, its
  hour, the days it ran and last sent a message, and how many domains, hosts
  on your network and checks the last run took, so the page can still say so
  after a restart. Never what it found, and never which hosts: those are in
  History and in internal mode's settings, under the password.

### What a message says

How many things there are to look at, and on how many domains or hosts on
your network, and nothing else. No domain, no name, no address, no finding
and no verdict is in any message: Telegram, or whoever carries the mail,
learns that something changed, and what changed is on the Overview or in
History, behind your password. A name under a domain counts as a domain. A
host on your network is counted and never named, since the message leaves
your network to say it. These are all four, word for word:

- “porch: 2 things to look at on 1 domain. Sign in to read them.” When a run
  finds something new. Where it is on hosts on your network, they are counted
  after the domains: “porch: 3 things to look at on 1 domain and 1 host on
  your network. Sign in to read them.”, or “porch: 1 thing to look at on 1
  host on your network. Sign in to read it.”
- “porch: a week of watching 3 domains, and nothing new to look at.” Once a
  week when nothing was sent, so that a quiet week is never mistaken for a
  broken one; “porch: a week of watching 3 domains and 2 hosts on your
  network, and nothing new to look at.” where hosts are watched too.
- “porch restarted, and checks nothing until somebody signs in.” When porchd
  starts with Watch on.
- “porch: a test message. Watch can reach you here.” When you press **Send a
  test message**.

### Where it tells you

Two files in `porch-data`, beside the access file, readable by the service
alone. porchd reads them when it starts; never from a page, so a session
somebody took over cannot send the messages elsewhere or read what the files
hold. They are kept in the clear, like the verification secret: whoever can
read `porch-data` already holds everything the service does.

**Telegram.** The Watch page walks through it, step by step, with these
lines to copy. Make a bot for Porch alone: in Telegram, send `/newbot` to
`@BotFather` and follow it; it gives a token like `123456789:AA…`. Then send
it `/setjoingroups`, choose the bot and **Disable**, so nobody can add it to a
group. Open the new bot and press **Start**: a bot cannot write to anybody who
has not written to it first. Then, on the server:

```sh
cd ~/porch
read -rs -p 'Bot token: ' TOKEN; echo
R=$(printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$TOKEN" | curl -s --max-time 20 --config -)
CHAT=$(printf '%s' "$R" | grep -o '"chat":{"id":-*[0-9]*' | head -n 1 | grep -o -- '-*[0-9]*$')
if [ -z "$R" ]; then echo "STOP: api.telegram.org could not be reached from this server; nothing was written"; elif [ -z "$CHAT" ]; then echo "STOP: Telegram refused the token, or nobody has pressed Start in the bot yet; nothing was written"; else printf '{"token":"%s","chat":"%s"}\n' "$TOKEN" "$CHAT" | sudo install -m 600 -o 65534 -g 65534 /dev/stdin porch-data/watch-telegram.json && sudo docker compose restart porch && echo "Done: sign in again, and press Send a test message"; fi
unset TOKEN CHAT R
```

The token is typed, not passed on a command line, so it is in no shell
history and no process list, and nothing shows as it is typed. The lines find
your chat from the message Start sent, and write nothing unless Telegram
took the token and the chat is there.

**Mail.** A mail server of yours, as a submission: port 465 with TLS from the
first byte, or 587 with STARTTLS. A server that offers neither is never sent
a password or a message. Use an account or an app password made for this:

```sh
cd ~/porch
read -r -p 'Server (name:465 or name:587): ' SERVER
read -r -p 'From: ' FROM; read -r -p 'To: ' TO; read -r -p 'Username: ' USER_NAME
read -rs -p 'Password: ' PASSWORD; echo
printf '{"server":"%s","from":"%s","to":"%s","username":"%s","password":"%s"}\n' "$SERVER" "$FROM" "$TO" "$USER_NAME" "$PASSWORD" | sudo install -m 600 -o 65534 -g 65534 /dev/stdin porch-data/watch-mail.json && sudo docker compose restart porch && echo "Done: sign in again, and press Send a test message"
unset SERVER FROM TO USER_NAME PASSWORD
```

A token, an address or a password with a `"` or a `\` in it needs a `\`
before each, as JSON does. The Watch page then says each is **Configured**,
or why it is not used: a
file other users can read, or one that does not hold what is shown above.
Press **Send a test message**. Both connect through the same dialer as every
check, to public addresses only, so a mail server on this machine or on your
own network is not one Watch can use. To stop using one, delete its file and
restart.

---

## The container

`docker-compose.yml` runs the service with `read_only: true`,
`no-new-privileges:true`, `cap_drop: ALL` and user `65534:65534`. The data
directory is the only writable path.

**The trust store is yours.** The compose file mounts `/etc/ssl/certs`
read-only, because every verdict on a certificate chain is a verdict against
some trust store. An empty store does not fail: it reports every certificate
as untrusted, a fault of this machine printed as a fault of somebody else's
server. So the service refuses to start when it finds none.

To build the image yourself, the `Dockerfile` builds the same contents from
binaries you built. Its digest will differ, so name it in the compose file in
place of the `ghcr.io` line, with `pull_policy: never`.

---

## Network

- **Plain HTTP answers only to an address or `localhost`**, so a page on
  another site cannot point its own name at your machine and call the service
  through your browser. Over HTTPS any name is answered. Behind a reverse proxy
  one more is, the one you wrote ([Behind a reverse
  proxy](#behind-a-reverse-proxy)); to know that proxy, Porch asks Docker where
  its container is.
- **`-resolver 192.168.1.1:53`** names the resolver for CAA, the mail records
  and the DNSSEC bit `-verification-requires-dnssec` asks for. There is no
  default public resolver: which one learns the names you look at is your
  decision.
- **`-helo scanner.example.com`** sets the name the mail check sends on port
  25. Otherwise it is this machine's host name or address, and the
  exchanger's operator reads it.
- **Port 25 is blocked by many cloud providers.** The mail report then says the
  exchangers could not be reached from here, after eight seconds an address.
  If you open it, open it only for the account the service runs as.
- **Your own exchangers are asked whether they relay** — three commands that
  cannot deliver anything, to a recipient at a name that cannot exist. An
  exchanger run by a provider is never asked.
- **The container reaches the internet through the host's forward chain.** A
  firewall that drops forwarded traffic, as hardening guides set it
  (`policy drop` on an nftables `forward` chain), drops everything the
  container sends while the host itself still reaches the internet. Porch
  then says it could not connect to any of the root name servers, every
  domain in the list stays "not established", and every check fails.

  To see it, open a connection to a root server from the host, then from the
  container's own network (the image has no shell, so the host's runs there):

  ```
  timeout 5 bash -c '</dev/tcp/198.41.0.4/53' && echo host: open
  pid=$(sudo docker inspect -f '{{.State.Pid}}' "$(sudo docker compose ps -q porch)")
  sudo nsenter -t "$pid" -n timeout 5 bash -c '</dev/tcp/198.41.0.4/53' && echo container: open
  ```

  If only the host is open, accept what leaves Docker's bridges and the
  replies to it, in that chain:

  ```
  iifname "br-*" accept
  oifname "br-*" ct state established,related accept
  ```

  `br-*` is the network Compose makes for the installation; `docker0` is the
  one plain `docker run` uses. Nothing is opened towards the container: a
  connection from outside is still only the published port, on `127.0.0.1`.

  Put the two lines in the `forward` chain of `/etc/nftables.conf`, so they
  are there after a restart, and check the file with
  `sudo nft -c -f /etc/nftables.conf` before anything else. Add them to the
  running firewall with `nft add rule` rather than by loading the file again:
  a file that starts with `flush ruleset`, as Debian's does, also removes the
  rules Docker added for itself, and every container loses its network until
  Docker restarts. For a table named `inet filter`:

  ```
  sudo nft 'add rule inet filter forward iifname "br-*" accept'
  sudo nft 'add rule inet filter forward oifname "br-*" ct state established,related accept'
  ```

  The container may then reach other machines on your network as well as the
  internet. Porch itself refuses private, loopback and reserved addresses
  before it connects, whatever a name resolves to, except a host internal
  mode admits, inside the ranges you listed ([Checks from your
  network](#checks-from-your-network)).

---

## The command line

On a server running the service, use the copy inside the container. It has the
installation's secret, so the same record proves a domain to both, and it sees
the data directory read-only:

```sh
sudo docker compose run --rm scan example.com
sudo docker compose run --rm scan -check mail example.com
```

Anywhere else, download `porch-scan` for your system with the list and its
signature, check them as [`verify.md`](verify.md) says, then make it runnable.
`V` is the release, named as in step 2 rather than read from GitHub's
*latest*; the file's name carries it, so a list for another release does not
cover it:

```sh
V=vX.Y.Z
OS=$(uname -s | tr '[:upper:]' '[:lower:]'); A=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
for f in "porch-scan_${V}_${OS}_${A}" SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/porch/releases/download/${V}/${f}" && break; sleep 2; done; done
mv "porch-scan_${V}_${OS}_${A}" porch-scan && chmod +x porch-scan
```

Or build it from source. `go.mod` has no `require` block, so nothing is
fetched beyond the standard library:

```sh
git clone https://github.com/denyfirst/porch
cd porch
go build -o . ./cmd/porch-scan ./cmd/porchd
```

Then:

```sh
./porch-scan -verification-token example.com   # the TXT record to publish, once
./porch-scan example.com                        # TLS and certificates
./porch-scan -check web example.com
./porch-scan -check mail example.com
./porch-scan -check dns example.com
```

Its secret is made on the first run under your configuration directory:
`~/.config/porch`, `~/Library/Application Support/porch` or `%AppData%\porch`.
Addresses and single labels are refused, because no record can prove them; a
host on a private address is checked with `-allow-private` under a proven
domain. The exit status is the worst verdict: `0` strong, `1` weak, `2`
insecure, `3` not completed, `4` nothing graded. `-limits` prints what a check
cannot establish.

`-sarif FILE` also writes the findings to a file in SARIF 2.1.0, which GitHub's
Security tab and other code scanning tools read. Each finding is there once,
with its fix and the documents it follows: an error where it is insecure and a
warning where it is weak. A tool that is given a new list closes every alert the
list leaves out, so nothing is written for a check that did not finish or
graded nothing. The file names what is weak, and is readable by you alone.

### Nothing is kept

`porch-scan` writes nothing to disk but its own verification secret, and the
findings to the file you name with `-sarif`. A
report is printed, or written as JSON with `-json`, and kept only if you keep
it. `porchd` keeps every report under **History**, sealed under its
password; nothing this project writes keeps a result in the clear.

---

## What is yours now

Your address is in the logs of whatever you scan. Scan what you own, what you
administer, or what you have permission to scan. Porch sends nothing malformed
and nothing a browser or a mail server would not send, but every connection is
one somebody else pays for.

The licence is AGPL-3.0: run a modified version for others, and they are owed
its source.
