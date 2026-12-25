# ADR 0005: Tunnel registration uses a single-use link

Registering a firewall with the Tunnel takes two steps: choose name and site in the dashboard, then paste one line in the firewall's shell:

```sh
fetch -qo- https://<dashboard>/r/<token> | sh
```

## How it works

1. **Link.** The dashboard reserves a tunnel address and creates a random 256-bit token. Only its hash is stored. It expires after 1 hour.
2. **Script.** `GET /r/<token>` returns the static script with the registration's parameters on top. None of them is a secret except the token.
3. **Key.** The script generates the firewall's WireGuard key pair locally and sends only the public key with a POST to the same link, which is consumed. The private key never leaves the firewall.
4. **Credentials.** The script configures the firewall and sends the new API key **inside the tunnel**, to a receiver on the dashboard's tunnel address that accepts it only from the peer that has just used the link.
5. **Checks.** The dashboard verifies version, certificate and privileges, then completes the registration.

Regenerate credentials works the same way for an already registered firewall. The new keys replace the old ones only if the checks pass.

## Consequences

- The links port must be reachable from the internet behind HTTPS with a valid certificate. It serves only `/r/`, on a port separate from the web interface.
- Whoever gets an unused link can register their own machine in place of the firewall. That is why it expires, works once and must not end up in logs. It does not give access to the dashboard or to other firewalls.
- The administrator trusts the dashboard with a root command on the firewall, once. The script can be read first by opening the link: reading does not consume it.
- An interrupted download runs nothing: the script's body is inside functions called by its last line.
- The removal link only serves the script that deletes what was created. It carries no secrets, can be repeated and lasts 24 hours.
- The receiver waits 180 seconds for the credentials, then removes the peer; trying again needs a new link.
