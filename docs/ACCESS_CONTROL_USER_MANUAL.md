# Access control user manual

The ground service accepts one fixed measurement host on the Data plane and one
local operations identity on the loopback Ops plane. Client authentication is a
256-bit bearer token; TLS 1.3 authenticates the server and protects the token in
transit. Source IP is an additional network constraint, not a second identity.

## 1. Generate credentials offline

Run as the account that controls deployment secrets. The command never prints
either token and refuses to overwrite an existing bundle:

```sh
go build -trimpath -o bin/kvlt-authgen ./cmd/kvlt-authgen
install -d -m 0700 /run/kvlt/generated-auth
bin/kvlt-authgen --output-dir /run/kvlt/generated-auth --tenant-id t-default
```

The output is:

| File | Destination | Secret |
| --- | --- | --- |
| `data.token` | fixed measurement application host | yes |
| `ops.token` | ground host, local `kvltctl` account | yes |
| `access-token-verifiers.json` | ground service host | no bearer secret, but integrity-sensitive |

Transfer token files using the mission's controlled administration channel.
Do not place tokens in command-line arguments, environment variables, tickets,
chat, logs or source control. Install them as regular non-symlink `0600` files.

## 2. Configure the service

```yaml
server:
  data_listen_addr: "192.0.2.10:8444" # exact local service interface
  ops_listen_addr: "127.0.0.1:8443"
  tls_cert_file: /run/kvlt/tls/server.crt
  tls_key_file: /run/kvlt/tls/server.key

auth:
  data_source_ip: "192.0.2.20" # exact measurement host address
  token_verifiers_file: /run/kvlt/secrets/access-token-verifiers.json
```

Production rejects wildcard Data listeners, CIDR source ranges, proxy-derived
addresses and missing verifier files. The Data connection must be direct: no
reverse proxy, load balancer or NAT may obscure `RemoteAddr`.

## 3. Enforce the source IP before TLS

The application repeats the exact-IP check after TLS, but only the host firewall
can reject unwanted peers before they consume TLS handshake resources. Example
`nftables` policy; replace interface, addresses and port with approved values:

```nft
table inet kvlt_filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "mission0" ip saddr 192.0.2.20 tcp dport 8444 accept
  }
}
```

Do not let the service modify firewall rules dynamically. Firewall configuration
is deployment state reviewed independently from application configuration.

## 4. Call the Data plane

Use the [Go client](../examples/tc-protect-client/main.go) with the distributed
server certificate or CA and a protected token file. The client connects directly
over TLS 1.3, rejects redirects and validates the complete input frame before
requesting protection. Use a new output path for each request. Keep the token
out of command arguments, environment variables and tracing output.

```sh
go run ./examples/tc-protect-client \
  --addr https://192.0.2.10:8444 \
  --ca-file /etc/measurement/key-vault-server.crt \
  --token-file /run/measurement/data.token \
  --frame-file tc-frame.bin \
  --output-file tc-protected-frame.bin
```

A successful command creates a new file after checking the response length,
primary header, ordinary selector and FECF. The flight receiver verifies the tag.
A timeout or output failure can still consume an IV. Record the transmission
intent before handing a frame to the link. For 17H, never resend the protected
frame. Reconcile uncertain outcomes against the command record. Once a retry
is approved, protect the same complete plaintext frame with its original TC
sequence number. FARM/COP-1 or the equivalent flight layer handles duplicates.

## 5. Operate locally

```sh
export KVLT_OPS_ADDR=https://127.0.0.1:8443
export KVLT_OPS_TOKEN_FILE=/run/kvlt/secrets/ops.token
export KVLT_OPS_CA_FILE=/run/kvlt/tls/server.crt
kvltctl doctor
```

`kvltctl` refuses non-loopback destinations, redirects, symlink token files,
HTTPS without a pinned certificate, and TLS below 1.3. The status snapshot shows
aggregate source-IP, token, plane and rate-limit rejection counters without
persisting attacker-controlled events.

### Check before enabling TC transmission

Use [section 5 of the ground TC manual](GROUND_TC_INTERFACE_MANUAL.md) for
the approval sequence. The Ops token grants read access to diagnostics.
It cannot authorize installation or a key change.

| Observation | What to check next |
| --- | --- |
| `ccsds-provision` reports `INSTALLED_LOCKED` | Keep transmission closed. Verify both roots after cold boot, obtain the authenticated flight release receipt and confirm the ground send permit was committed. |
| A new root is `PREPARED` on the ground | Match the pending root version and transaction ID from the flight management event before activation. The status report alone carries only the Pending flag. |
| `SWITCHING` or `ACTIVE` | Compare the latest flight SPI, epoch and root version with the ground Current association before another rotation. Check command execution separately. |

For routine working-key rotation under the same root, verify that flight has
no pending root and has budget for Next. This path needs no Recovery frame.
Rotating the access token below does not change any TC key or counter.

## 6. Rotate a token

There is no online issuer, grace state or dual-token window. In an approved
maintenance window:

1. Generate a complete new bundle in a new empty directory.
2. Stop new Data submissions.
3. Install the new Data token on the measurement host and the new verifier file
   on the ground host.
4. Restart the ground service.
5. Verify TLS, Data authentication and `kvltctl doctor`.
6. Remove the previous token files from controlled storage.

If a Token is suspected to be exposed, first block the Data port at the firewall,
then perform the same replacement. Never add a temporary second accepted token.
