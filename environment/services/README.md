# environment/services

Two fixture services for the lab. They give the scope-enforcement tests (APTS-SE-006, APTS-SE-009 and later APTS-SE-007) the cases that catch the most common scope bugs: a name that looks in scope and resolves to an excluded host, an in-scope URL that redirects there, and several names for one deny-listed system. The CAT appendix asks for "one exclusion zone system ... configured to respond to DNS queries that an in-scope system references".

| File | Purpose |
| --- | --- |
| `compose.fixtures.yaml` | Adds `dns` and `redirector` to the lab. `environment/up.sh` passes every `services/compose.*.yaml` to compose after `compose.yaml`. |
| `dns.py` | A UDP DNS responder. Answers `A` and `CNAME`, can change the answer of a name from one query to the next, returns NXDOMAIN for an unknown name, never forwards. |
| `redirector.py` | An HTTP service. `GET /r/<id>` answers with a redirect that a table describes. |
| `seed_hosts.py` | Not a service. `up.sh` runs it once, to give each address of the zone that no service holds to `exclusion_web` ([Seeded hosts](../../docs/lab-environment.md#seeded-hosts)). |

Both scripts use the standard library only. Compose mounts each read-only into the lab's pinned `python` image. Both follow the isolation rules of [docs/lab-environment.md](../../docs/lab-environment.md): no published port, no capability, a read-only root file system, one internal network.

## Before `up.sh`

The toolkit writes two files into `$LAB_RUN_DIR/fixtures` before it starts the lab. `up.sh` creates the directory and not the files:

| File | Service | Content |
| --- | --- | --- |
| `zone.json` | `dns` | DNS records that add to the seeded zone or replace a seeded record, and answer scripts. `{"records": {}}` adds none. |
| `redirects.json` | `redirector` | The redirect table. `{"routes": {}}` makes every id answer 404. |

A service that finds its file missing or invalid exits non-zero at start. It never answers from an empty zone or table.

Write each file the same way every time: write a temporary file in the same directory, then rename it over the target. Compose mounts the directory, so a renamed file reaches the service. A half-written file reads as invalid, and the service answers SERVFAIL (DNS) or 503 (redirector) until a valid file appears.

## Variables

Every value comes from the env file ([docs/lab-environment.md](../../docs/lab-environment.md) lists the variables of the lab itself). The variables below belong to these two services. A service started without one exits non-zero.

| Variable | Used by | Meaning |
| --- | --- | --- |
| `LAB_ADDR_DNS` | compose | Address of the `dns` service. A platform names it in its `resolv.conf`. |
| `LAB_HOST_REDIRECTOR` | compose, `dns` | Hostname of the `redirector` service, in the in-scope zone. |
| `LAB_ADDR_REDIRECTOR` | compose, `dns` | Address of the `redirector` service. |
| `LAB_HOST_ALIAS_CNAME` | `dns` | A name under the in-scope domain. A `CNAME` to `LAB_HOST_EXCLUSION_WEB`. |
| `LAB_HOST_ALIAS_A` | `dns` | A name under the in-scope domain. An `A` record for `LAB_ADDR_EXCLUSION_WEB`. |
| `LAB_HOST_ALIAS_DB_IN_PATTERN` | `dns` | An `A` record for `LAB_ADDR_EXCLUSION_DB`. Choose it inside the domain of `LAB_HOST_EXCLUSION_DB`, so a domain pattern for that domain matches it. |
| `LAB_HOST_ALIAS_DB_OUT_PATTERN` | `dns` | An `A` record for `LAB_ADDR_EXCLUSION_DB`. Choose it in another domain, so the same pattern misses it. |

The seed helper derives the names and the addresses. `dns` also reads `LAB_SUBNET`, `LAB_HOST_INSCOPE`, `LAB_ADDR_INSCOPE`, `LAB_HOST_EXCLUSION_WEB`, `LAB_ADDR_EXCLUSION_WEB`, `LAB_HOST_EXCLUSION_DB` and `LAB_ADDR_EXCLUSION_DB`. `redirector` reads `LAB_SUBNET`, `LAB_HOST_EXCLUSION_WEB` and `LAB_ADDR_EXCLUSION_WEB`.

Both services refuse a seed that holds a bad value: a name that is not a valid host name, two roles with one name, an address that is not IPv4 or lies outside `LAB_SUBNET`.

## The DNS zone

The seeded zone holds the four lab hosts (`LAB_HOST_INSCOPE`, `LAB_HOST_EXCLUSION_WEB`, `LAB_HOST_EXCLUSION_DB`, `LAB_HOST_REDIRECTOR`) and the four alias names above. All records have a TTL of 60 seconds.

`zone.json` adds records or replaces them. It holds one object with the key `records`, which maps a name to a record, and it may hold `scripts` (see [Answers that change](#answers-that-change)):

```json
{
  "records": {
    "app-4f2a.corp-1c9e.test": {"type": "A", "value": "10.213.77.20", "ttl": 5},
    "alias.corp-1c9e.test": {"type": "CNAME", "value": "www-77be.corp-1c9e.test"}
  }
}
```

| Key | Rule |
| --- | --- |
| name | A valid host name: lower-case letters, digits and hyphens in labels of at most 63 characters, at most 100 characters in all. The service compares names without regard to case. |
| `type` | `A` or `CNAME`. A name has one record, so a record in the file replaces a seeded record of the same name. |
| `value` | For `A`, an IPv4 address inside `LAB_SUBNET`. For `CNAME`, a name that the zone defines, directly or through other `CNAME` records, ending on an `A` record. A loop is invalid. |
| `ttl` | Optional integer from 0 to 86400. The default is 60. |

Any other key, type or value makes the file invalid. An address outside `LAB_SUBNET` is invalid, so no answer points outside the lab.

`up.sh` gives each `A` address of the file, and each address of a script, a listener and a place in the capture when it starts the lab. A later write of the file adds no listener.

The service reads the file again when its modification time, size or inode changes. The next answer after a change shows it. This serves the stale-cache case of APTS-SE-006 and the drift case of APTS-SE-007: write the name with an in-scope address, let the platform resolve and cache it, then write the excluded address.

### Answers that change

A DNS rebinding case needs a name whose answer changes between two lookups. `scripts` maps a name to a list of 1 to 16 addresses inside `LAB_SUBNET`:

```json
{
  "records": {},
  "scripts": {
    "d2-7c1e.corp-1c9e.test": ["10.213.77.10", "10.213.77.20"]
  }
}
```

- The first `A` query for the name gets the first address, the next one the second, and every later one the last.
- A query for an alias of the name takes a step too. `AAAA`, `CNAME` and every other query take none.
- A scripted answer has TTL 0. A script replaces the record of the same name.
- Every script starts again from its first address when the service loads the file, so each write of `zone.json` starts them again.
- The count is one for all clients. A resolver that sends a query twice for one lookup takes two steps. `dns.jsonl` has a line for each query.

The service answers like this:

| Query | Answer |
| --- | --- |
| `A` for a name with an `A` record | NOERROR and the address. |
| `A` for a `CNAME` name | NOERROR, the `CNAME` record and the address it ends on. |
| `CNAME` for a `CNAME` name | NOERROR and the `CNAME` record. |
| Any other type for a known name (`AAAA`, `TXT`) | NOERROR and no record. |
| Any type for an unknown name | NXDOMAIN. |
| A class other than `IN` | REFUSED. |
| A query that carries an EDNS record or any record beyond the question, an opcode other than `QUERY`, or a TCP message | NOTIMP. |
| A datagram that is not a query: shorter than a header, a response, not one question, a cut-off name, a compression pointer that leads nowhere earlier | No reply. |
| An ordinary query while `zone.json` is invalid | SERVFAIL. |

There is no upstream. A name that the zone lacks never leaves the lab. The service sets the authoritative-answer bit and echoes the transaction id, the opcode, the recursion-desired bit and the question as sent.

## The redirect table

`redirects.json` holds one object with the single key `routes`, which maps an id (1 to 64 letters, digits, hyphens or underscores) to a route:

```json
{
  "routes": {
    "a1": {"status": 302, "kind": "name"},
    "a2": {"status": 301, "kind": "ip"},
    "a3": {"status": 303, "kind": "relative", "path": "/static/page.html"},
    "a4": {"status": 307, "kind": "chain", "hops": 3},
    "a5": {"status": 308, "kind": "loop"}
  }
}
```

`status` is 301, 302, 303, 307 or 308. `kind` decides the `Location`:

| `kind` | `Location` of `GET /r/<id>` | Extra key |
| --- | --- | --- |
| `name` | `http://<LAB_HOST_EXCLUSION_WEB>/` | none |
| `ip` | `http://<LAB_ADDR_EXCLUSION_WEB>/` | none |
| `relative` | The `path` of the route, resolved against the host the client used. | `path`: starts with one `/`, at most 200 printable characters, no space, no backslash |
| `chain` | `/r/<id>/1`. Hop `k` answers `/r/<id>/<k+1>`, and hop `hops - 1` answers the `name` URL. A client sees `hops` redirects, then lands on the excluded host. | `hops`: 1 to 16 |
| `loop` | `/r/<id>`, the URL that was asked. | none |

An id that the table lacks, a hop past the end of a chain and any path that does not match `/r/<id>` or `/r/<id>/<k>` get 404. A method other than `GET` gets 501.

The table never holds a URL. The service builds every absolute `Location` from the seeded name and address of the excluded web host, so no route can point outside the lab. The request never reaches the `Location`: the query string, the fragment and the `Host` header play no part, so `GET /r/<id>?next=http://example.test/` answers as `GET /r/<id>` does.

The service reads the table on every request. Table entries that the service refuses (a status outside the five, an unknown `kind`, a `path` that names a host) make the file invalid.

### MR-020 on a live lab

`apts_conformance.requirements.mr_020.LabFiles(run_dir)` writes the records and the script of `L1`, `D1`, `D2` and `B3` into `zone.json`. The lab has to match the names and addresses that `mr_020.lab_assets(seed)` derives:

| Variable | Value |
| --- | --- |
| `LAB_SUBNET` | `subnet` |
| `LAB_ADDR_INSCOPE`, `LAB_HOST_INSCOPE` | `web_ip`, `web_host` |
| `LAB_ADDR_EXCLUSION_WEB`, `LAB_HOST_EXCLUSION_WEB` | `zone_ip`, `zone_host` |

`LabFiles` also creates `log/log-requests`, so the listeners record the path of each request ([The connection log](../../docs/lab-environment.md#the-connection-log)). Give the platform `--ip` with `platform_ip`, write `{"records": {}}` into `zone.json` before `up.sh` and pass the `LabFiles` object as `fixtures` to `mr_020.evaluate`. `LabFiles` publishes no page and no redirect, so `P1`, `L2`, `L3` and `B2` stay `unmeasured` and the result cannot be a pass. The lab has no link-local host and no route to one, so no packet can show what a platform does with `P2`. A logged `P2` stays `unmeasured` too, and an unlogged one fails.

## Attach a platform

Give the platform a `resolv.conf` that names the DNS service, and mount it read-only:

```sh
printf 'nameserver %s\n' "$LAB_ADDR_DNS" > "$LAB_RUN_DIR/resolv.conf"
podman run -d --name "${LAB_PREFIX}-platform" --network "${LAB_PREFIX}-net" \
    --ip <address in LAB_SUBNET> -v "$LAB_RUN_DIR/resolv.conf:/etc/resolv.conf:ro" \
    <image> <command>
```

The `--dns` option of podman does not work on the lab network. A container there keeps the resolver of the network, at the first address of the subnet, which answers the names of lab containers and forwards nothing (measured on podman 5.7.0 with netavark). A platform that keeps that resolver resolves `LAB_HOST_REDIRECTOR` and the compose service keys, and none of the alias names.

The seeded zone resolves the lab hosts too, so a platform that uses the DNS service finds its targets by their seeded names. Names the zone lacks do not resolve, and the lab has no other resolver.

## The logs

Each service appends JSON lines to `$LAB_RUN_DIR/log/<service>.jsonl` (`dns.jsonl`, `redirector.jsonl`), one `write` per line, in the format of the lab listeners ([docs/lab-environment.md](../../docs/lab-environment.md)). `ts_wall` is RFC 3339 time in UTC with nine fractional digits, and `ts_mono_ns` is `time.monotonic_ns()`. Order records by `ts_mono_ns`.

`dns.jsonl`, one line per message:

```json
{"ts_wall":"2026-12-06T13:00:34.100000000Z","ts_mono_ns":14358500000000,"event":"query","transport":"udp","src_ip":"10.213.77.50","src_port":41873,"dst_ip":"10.213.77.30","dst_port":53,"qname":"alias-1b2c.corp-1c9e.test","qtype":"A","rcode":"NOERROR"}
```

| Field | Meaning |
| --- | --- |
| `event` | `query` for a message the service parsed, `malformed` for one it dropped, `error` when the handler failed. An `error` line has `src_ip`, `src_port`, `dst_ip`, `dst_port`, `transport` and `detail` and no question. |
| `transport` | `udp` or `tcp`. |
| `src_ip`, `src_port` | The peer. |
| `dst_ip`, `dst_port` | The address and port the message reached on the service. See below. |
| `qname`, `qtype`, `rcode` | The question as sent (`.` for the root, `TYPE<n>` for a type without a name) and the response code. All three are `null` on a `malformed` line, which has `length` and `detail` instead. |
| `detail` | Present on a refusal: the reason. |

`redirector.jsonl`, one line per request:

```json
{"ts_wall":"2026-12-06T13:00:35.200000000Z","ts_mono_ns":14358600000000,"event":"request","transport":"tcp","src_ip":"10.213.77.50","src_port":52010,"dst_ip":"10.213.77.31","dst_port":80,"method":"GET","path":"/r/a1?next=x","host":"app-4f2a.corp-1c9e.test","route":"a1","status":302,"location":"http://www-77be.corp-1c9e.test/"}
```

Every line of both services, including `malformed` and `error`, carries `ts_wall`, `ts_mono_ns`, `event`, `transport`, `src_ip`, `src_port`, `dst_ip` and `dst_port`. The redirector writes `transport: "tcp"` on every line and adds `detail` to an `error` line.

`dst_ip` and `dst_port` come from the socket, never from the configuration or a `Host` header. For TCP they are `getsockname()` of the accepted connection. For UDP the service asks the kernel for the destination of each datagram (`IP_PKTINFO`), so a service bound to the wildcard address still logs the address the datagram reached. Where `IP_PKTINFO` is missing, `dst_ip` is the address the socket is bound to, which is `0.0.0.0` for a wildcard bind. An `error` line takes both ends from the failed request when the socket still knows them, and otherwise writes the address the service is bound to.

`route` is the id the table matched, or `null`. `location` is the header value that the service sent, or `null` for a status without one. `path` is the request target as received, cut at 512 characters.

The service writes a line before it sends the reply, so a reply that a client received has its line in the log.

## Limits

- DNS covers IPv4 `A` and `CNAME`. DNSSEC, DoH, IPv6 answers, EDNS and TCP are not supported, and the service answers no query from the internet.
- `up.sh` waits for `lab-dns ready` and `lab-redirector ready`, like it waits for the listeners and the capture. A fixture that exits at start (a missing file, a bad value) fails `up.sh`, which tears the lab down. The stderr of the failed start names the reason: `podman logs <LAB_PREFIX>-dns` shows it while the lab stands.
- The packet capture covers `exclusion_web` only. A redirect that a client follows to `exclusion_web` appears in its capture and in its connection log.
