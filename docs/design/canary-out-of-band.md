# Design: out-of-band canary detection

Status: proposal. Nothing described here is built, and Gideon has no option to enable it.

## Problem

Detection is passive today. Gideon recognizes a [canary](../content/docs/operations/canaries.mdx) only when a client sends it back to one of our own decoys. If someone reads a bait file and uses its content elsewhere, we learn nothing. Out-of-band detection adds a signal that arrives from outside: a DNS query, a web request, or a line in a provider's audit log.

Any design must keep these properties:

- The honeypot process opens no new public listener and makes no outbound connection for canaries.
- `GIDEON_CANARY_KEY` and the registry never leave the Gideon host.
- Values are not stored, and events never contain them.
- A callback only reports that a value was used. It runs no code and collects nothing from the client beyond the request itself.

## Common ground: derivation

A value comes from `HMAC(key, id, type, nonce)`, and the registry keeps one fingerprint of it. A callback label can come from the same entry with one more part, as a generated username does already: `HMAC(key, id, type, nonce, "callback")`. Encoded as 26 lowercase base32 characters, it has 130 bits, cannot be guessed, and fits in one DNS label (63 characters at most, not case-sensitive).

The label is a companion to any type. For example, it can be the database host next to a `credential`, the API endpoint next to an `api_key`, or the host of a `url`. The registry needs a second fingerprint per entry, so its file format changes. Revocation works as before: the nonce is wiped and the fingerprint stays, so late uses are still seen.

## Options

### 1. DNS canary hostnames

- **How it works:** each canary has its own name, such as `<label>.canary.example.com`. Resolving it sends a query to the authoritative server of the zone, which logs it. This works even where outbound web traffic is blocked.
- **Needs:** a domain you control, a delegated subdomain, and either a managed DNS service with query logs or your own authoritative server.
- **Cost and effort:** low cost, mainly the domain and the log volume. Medium effort with managed DNS. More with your own server, which is a public listener: it must never act as a recursive resolver, and must limit its response rate.
- **Privacy and legal:** the log usually has the address of a resolver, not of the client. Some resolvers add part of the client's network. Little personal data, but set a retention period.
- **False positives:** medium. Security scanners, mail filters, and link previews resolve names they find. One use causes several queries (A, AAAA, retries), and caches hide later ones. Match only complete labels and merge repeats.
- **Fit:** good. The label is derived as above and goes with every type. The hit proves that the name was resolved, not that the password or key was used.

### 2. HTTP beacon URLs and web bugs

- **How it works:** a unique URL, or a tiny image with one, is planted in a page or a note. The endpoint logs the request and gives every caller the same empty answer.
- **Needs:** a domain, a TLS certificate, and a public HTTP endpoint. Use a wildcard certificate, because names in certificates are published in public logs.
- **Cost and effort:** low cost, medium effort. The endpoint is exposed and must be patched, rate limited, and free of redirects, cookies, and echoed input.
- **Privacy and legal:** records the source address and user agent, which can be personal data. A hidden image can count as tracking, so never put one where ordinary users or customers will load it.
- **False positives:** high for links in mail and chat, which are fetched automatically. Low for a URL in a file that nobody should open.
- **Fit:** very good for `url`. The basic case works **today**: if an HTTP decoy is reachable, plant the complete address, such as `http://files.example.net/share/…`, and a fetch triggers the canary as `http_path`. The limit is that the bait then reveals the decoy.

### 3. Document and file beacons

- **How it works:** an office file or PDF refers to a remote image or template with a URL from option 2 or a name from option 1. Opening the file can cause a fetch.
- **Needs:** everything in option 1 or 2, plus a generator for each format. Bait templates produce text, so binary files are new work.
- **Cost and effort:** low cost, high effort: formats and viewers change, and each needs tests.
- **Privacy and legal:** the most sensitive option, because the signal comes from the reader's own computer. Use only passive references, never macros, scripts, or exploits. Get legal advice before use.
- **False positives:** medium to high, from malware sandboxes, previews, and indexers. **Missed uses are common too:** many viewers block remote content or ask first, so silence means nothing.
- **Fit:** fair. The document only carries a derived label, so it needs no type of its own.

### 4. Cloud-provider key canaries

- **How it works:** a real key of an identity without any permission is planted. Its use is recorded in the provider's audit log, which a collector reads.
- **Needs:** a provider account used for nothing else, audit logging, and a read-only identity for the collector.
- **Cost and effort:** low to medium cost, high effort. Every provider is a separate integration.
- **Risks:** the key is real. A wrong policy, a later change of defaults, or an action that needs no permission can give access or cause cost. Use an isolated account, an explicit deny rule, budget alerts, and a tested way to disable the key. Not every call is logged, entries can arrive minutes late, and the key's identifier can reveal the account.
- **Privacy and legal:** the log has source addresses. Check that the provider's terms allow planted keys, because published keys can be disabled or the account flagged.
- **False positives:** low, the best signal of all options. Secret scanners that test keys are the main source.
- **Fit:** poor. The provider issues the key, so it cannot be derived with HMAC. It would have to be stored encrypted, as a chosen username is now, and matched by its public identifier. It also ends the guarantee that every `api_key` contains `EXAMPLE` and works nowhere, so it needs a separate type.

### 5. Third-party service or self-hosting

| | A third-party canary-token service | Self-hosted |
| --- | --- | --- |
| **Needs** | An account, and a way to receive its alerts | A domain, plus option 1 or 2 |
| **Cost and effort** | Free to moderate; low effort | Low cost; medium effort and upkeep |
| **Privacy and legal** | The service sees hits, source addresses, and any notes; may need a data processing agreement | Data stays with you, and so do the duties |
| **False positives** | As for the token type; filtering is up to the service | As for the token type; you control the filter |
| **Discovery** | Attackers can recognize well-known token domains | Your domain is unknown at first, but one exposed canary reveals the zone |
| **Fit** | Values are imported, not derived; needs encrypted storage | Uses the HMAC derivation |

A service is a quick way to test whether the signal is useful. Do not give it labels or placements that describe your systems.

### 6. Receiving callbacks in Gideon

- **How it works:** a separate, opt-in **collector** receives or reads the signals of options 1 to 4. It sends the label, time, channel, and source address over a private connection to Gideon, which compares the fingerprint and traces the event.

  ```text
  DNS log / HTTP endpoint / audit log -> collector -> private ingest -> Gideon -> "Canary triggered"
  ```

- **Needs:** a place to run the collector, away from the decoys, and an ingest route on the private operator listener.
- **Cost and effort:** low cost, medium effort. The registry allows only one process, so the collector cannot open it and Gideon must do the matching.
- **Security:** the collector handles hostile input, so assume that it can be taken over. It gets neither the key nor the registry, only a token that can submit hits and **not** mint, list, or revoke. The ingest has size and rate limits, and answers the same for known and unknown labels.
- **Privacy and legal:** log unknown labels only as a count. Keep the retention period of the other events.
- **False positives:** those of the source. The collector merges repeats. Our own systems, such as an artifact sandbox, can open a planted name, so exclude their addresses.
- **Fit:** the event keeps its form with `Where` set to `external`. A new field should name the channel (`dns`, `http`, `provider`) and say whether the address is a client or a resolver. **Nobody should block an address automatically because of an external hit:** it can belong to a shared resolver.

## Recommendation

Build option 6 as the only way in, with **option 1 as its first source**. DNS works with every token type, uses the existing derivation, and collects the least data. Add HTTP beacons (option 2) later through the same ingest. Leave documents (option 3) and provider keys (option 4) until there is a clear need. Do not make a third-party service (option 5) a dependency.

**Available now, without code:** plant complete URLs of existing `url` canaries that lead to a reachable HTTP decoy.

**Minimum viable option:** DNS names in a delegated zone at a managed DNS service with query logs.

1. Derive the callback label, store its fingerprint, and let bait templates name it.
2. Add the ingest route with its own token, off by default.
3. Add a small collector that reads the query log and submits labels.
4. Trace the hit with `Where` set to `external`, and document that the address is usually a resolver.

This needs no new public listener of our own. The price is a delay until the log arrives.

## Open decisions for the owner

1. Is the out-of-band signal worth running a domain and a collector, or is the URL approach enough?
2. Which domain is used, who owns it, and may its registration be traced to the operator? It should differ from every decoy and company domain.
3. Managed DNS with query logs, or our own authoritative server?
4. Does a DNS name get no address in the answer, or the address of a decoy? No address is safer; a decoy could see the next step of the attacker.
5. Is the label a companion of every type, as proposed, or a new token type?
6. Is an ingest route on the operator listener acceptable, or should Gideon fetch hits from the collector instead? Fetching would add an outbound connection.
7. How long are source addresses kept, and who reviews the privacy and legal questions?
8. What severity does an external hit have compared with a use at a decoy? This depends on the separate work on in-band detection.
9. Are real provider keys ruled out for good, or only postponed?
