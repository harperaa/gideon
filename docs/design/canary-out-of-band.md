# Design: out-of-band canary detection

Status: proposal. Nothing described here is built.

## Problem

Gideon recognizes a [canary](../content/docs/operations/canaries.mdx) only when a client sends it back to one of our own decoys. If someone reads a bait file and uses its content elsewhere, we learn nothing. Out-of-band detection adds signals from outside: a DNS query, a web request, or a line in a provider's audit log.

Any design must keep these properties:

- The honeypot process gets no new public listener and makes no outbound connection for canaries.
- `GIDEON_CANARY_KEY` and the registry stay on the Gideon host. Events never contain a value.
- A callback runs no code and collects nothing beyond the request itself.

**Derivation.** A value comes from `HMAC(key, id, type, nonce)`, and the registry keeps its fingerprint. A callback label can add one part, as generated usernames already do: `HMAC(key, id, type, nonce, "callback")`. As 26 lowercase base32 characters it has 130 bits and fits in one DNS label. It accompanies any type, for example as the database host next to a `credential`. The registry needs a second fingerprint per entry, so its format changes. Revocation works as before.

## Options

### 1. DNS canary hostnames

- **How:** each canary has a name, `<label>.canary.example.com`. Resolving it sends a query to the zone's authoritative server, which logs it. This often works where outbound web traffic is blocked.
- **Needs:** a domain you control, a delegated subdomain, and managed DNS with query logs or your own authoritative server.
- **Cost and effort:** low cost, medium effort. Your own server is a public listener that must refuse recursion and limit its response rate.
- **Privacy and legal:** little personal data. The log usually shows a resolver, not the client.
- **False positives:** medium. Scanners and mail filters resolve names they find. Match only complete labels and merge repeats.
- **Fit:** good for every type, with a derived label. A hit proves that the name was resolved, not that the secret was used.

### 2. HTTP beacon URLs and web bugs

- **How:** a unique URL, or a tiny image with one, is planted in a page or note. The endpoint logs the request and always gives the same empty answer.
- **Needs:** a domain, a public HTTP endpoint, and a wildcard TLS certificate, because names in certificates become public.
- **Cost and effort:** low cost, medium effort, plus upkeep of an exposed endpoint.
- **Privacy and legal:** records source address and user agent, which can be personal data. A hidden image can count as tracking: keep it away from ordinary users.
- **False positives:** high in mail and chat, where links are fetched automatically; low in a file nobody should open.
- **Fit:** very good for `url`. If an HTTP decoy is reachable, this works **today**: plant the complete address, such as `http://files.example.net/share/…`, and a fetch triggers `http_path`. The bait then reveals the decoy.

### 3. Document and file beacons

- **How:** an office file or PDF refers to a remote image or template through option 1 or 2. Opening it can cause a fetch.
- **Needs:** option 1 or 2, plus a generator per format. Bait templates produce only text.
- **Cost and effort:** low cost, high effort, because formats and viewers change.
- **Privacy and legal:** the most sensitive option: the signal comes from the reader's own computer. Use passive references only, never macros or exploits, and get legal advice first.
- **False positives:** medium to high, from malware sandboxes, previews, and indexers. Many viewers block remote content, so silence means nothing.
- **Fit:** fair. The document carries a derived label and needs no new type.

### 4. Cloud-provider key canaries

- **How:** a real key of an identity without permissions is planted. A collector finds its use in the provider's audit log.
- **Needs:** an isolated provider account, audit logging, and a read-only identity for the collector.
- **Cost and effort:** low to medium cost, high effort per provider.
- **Risks:** the key is real, so a policy mistake can give access or cause cost. Use an explicit deny rule, budget alerts, and a tested way to disable it. Some calls are not logged, entries arrive late, and the key's identifier can reveal the account.
- **Privacy and legal:** the log has source addresses. Check that the provider's terms allow planted keys.
- **False positives:** low. Secret scanners that test keys are the main source.
- **Fit:** poor. The provider issues the key, so HMAC cannot derive it. It must be stored encrypted and matched by its public identifier. It also breaks the rule that every `api_key` contains `EXAMPLE` and works nowhere, so it needs its own type.

### 5. Third-party service or self-hosting

| | A third-party canary-token service | Self-hosted |
| --- | --- | --- |
| **How** | It issues tokens and sends alerts | You run option 1 or 2 |
| **Needs** | An account and a way to receive alerts | A domain and a server or managed DNS |
| **Cost and effort** | Free to moderate; low effort | Low cost; medium effort and upkeep |
| **Privacy and legal** | It sees hits, addresses, and notes; may need a data processing agreement | Data and duties stay with you |
| **False positives** | As for the token type; the service filters | As for the token type; you filter |
| **Fit** | Values are imported, not derived; well-known domains are easy to recognize | Uses the HMAC derivation; one exposed name reveals the zone |

### 6. Receiving callbacks in Gideon

- **How:** a separate, opt-in **collector** reads the signals of options 1 to 4 and submits label, time, channel, and source address to Gideon over a private connection. Gideon matches the fingerprint and traces `Canary triggered`.
- **Needs:** a place for the collector away from the decoys, and an ingest route on the private operator listener. The registry allows one process, so Gideon must do the matching.
- **Cost and effort:** low cost, medium effort.
- **Security:** assume the collector can be taken over. It gets no key and no registry, only a token that can submit hits but not mint, list, or revoke. The ingest is limited in size and rate, and does not reveal whether a label is known.
- **Privacy and legal:** count unknown labels without storing them. Set a retention period for addresses.
- **False positives:** those of the source. Exclude our own systems, such as an artifact sandbox.
- **Fit:** the event keeps its form, with `Where` set to `external`. New fields name the channel and say whether the address is a client or a resolver. **Never block an address automatically because of an external hit:** it can be a shared resolver.

## Recommendation

Build option 6 as the only way in, with **option 1 as its first source**. DNS works with every type, uses the existing derivation, and collects the least data. HTTP beacons can follow through the same ingest. Postpone documents and provider keys, and do not depend on a third-party service.

**Available now, without code:** complete URLs of `url` canaries that lead to a reachable HTTP decoy.

**Minimum viable option:** DNS names in a delegated zone at a managed DNS service with query logs. It needs no public listener of our own, but hits wait until the log arrives.

1. Derive the callback label, store its fingerprint, and let bait templates name it.
2. Add the ingest route with its own token, off by default.
3. Add a small collector that reads the query log and submits labels.
4. Trace the hit as `external`, and document that the address is usually a resolver.

## Open decisions for the owner

1. Is the signal worth running a domain and a collector, or is the URL approach enough?
2. Which domain is used, and may its registration be traced to the operator? It should differ from every decoy and company domain.
3. Managed DNS, or our own authoritative server?
4. Does a name resolve to nothing, which is safer, or to a decoy, which could see the next step?
5. Is the label a companion of every type, as proposed, or a new type?
6. Is an ingest route on the operator listener acceptable? If Gideon fetched hits instead, it would need an outbound connection.
7. How long are source addresses kept, and who reviews the legal questions?
8. Which severity does an external hit get? This depends on the separate work on in-band detection.
9. Are real provider keys ruled out, or only postponed?
