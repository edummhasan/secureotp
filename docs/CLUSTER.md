# High-availability platform (`sotp-cluster`)

The platform can run as a group of 3 or 5 nodes that behave like one. Any minority of nodes can fail (1 of 3,
2 of 5) and banks, customers and SIMs do not notice. It is plain core Java (JDK 17, no framework); the only library is
BouncyCastle, for post-quantum TLS.

## What you get

| Need | How |
|---|---|
| No single point of failure | Raft consensus: a leader takes requests, every change goes into a replicated log, a change counts once a majority stored it on disk |
| Fast fail-over | Randomised election timeouts (300-600 ms by default): a new leader in about 0.3 s in the lab |
| Nothing lost | A call returns only after a majority fsynced it; a node that crashes replays its log when it starts |
| Exactly-once bank calls | Every call carries (client id, sequence number); a retried call returns the first result and never runs twice |
| SMS and webhooks survive fail-over | Side effects go to an outbox on every node; the leader sends them; the next leader re-sends what was not confirmed (at-least-once; the SIM rejects repeated counters, banks drop repeated event ids) |
| No split brain | Pre-vote, leader stickiness and check-quorum: an isolated old leader steps down and cannot commit anything |
| Multithreading | Ticker, RPC pool, one applier thread per node, striped send lanes (order kept per phone number and per bank), bounded MO queue |
| Concurrency control | One `ReentrantLock` for Raft state, `CompletableFuture` for every request, `Semaphore` backpressure, per-bank token-bucket rate limits |
| Data at rest | Log entries and snapshots always AES-256-GCM encrypted, with a key from the key service. No code ever passes through the log in the clear |
| Bounded disk and fast restarts | Snapshots every N entries (default 10,000): the platform's whole state is saved and the log it covers is dropped; a node that is far behind, or lost its disk, gets the snapshot in chunks |
| Grow or shrink without downtime | Add a node (it catches up as a learner, then votes) or remove one, the leader included, one at a time |
| Fast reads | Read-only calls (slot state, wording, audit...) use ReadIndex: no log entry, one heartbeat round, still linearizable |
| Banks in any language | HTTPS/JSON bank API with per-bank API keys and `Idempotency-Key` retries; `HttpPlatformClient` is a Java client for it |
| Operations | `GET /health`, `GET /leader` (for a load balancer), `GET /status` (JSON), `GET /metrics` (Prometheus), `POST /admin/add-node`, `POST /admin/remove-node` |
| Node-to-node security | Mutual TLS 1.3 with X25519 + ML-KEM-768 (`--node-tls`), and one role per certificate: a node, the operator, or one bank (`NodeAccess`). Without TLS a node refuses to listen beyond its own machine |
| Keys | In a small separate process beside each node, the key service. The node asks it to seal, check or sign and never sees a key |
| SMS centre link | SMPP over TLS (`--smpp-tls pq` or `classical`). Plain SMPP only to the same machine |
| Bank links | The same TLS for the bank API and webhooks; webhooks are signed with ML-DSA-65 (`WebhookSignature` checks them) |

## How it fits together

```
 bank  --ClusterClient-->  any node --(not leader? hint)--> leader
                                                             |  append to log, replicate (AppendEntries over TCP)
                                    follower <---------------+---------------> follower
                                        |      commit when a majority has it on disk      |
                       every node applies the same entries to its own Platform object
                       (same order, same leader timestamp, same master key -> same state)
                                                             |
                                leader only: send the captured SMS (SMPP) and webhooks
```

Code map (all under `sotp-cluster/src/main/java/bd/secureotp/cluster`):

| Class | Role |
|---|---|
| `raft/RaftNode` | Elections, replication, commit, applying; pre-vote, stickiness, check-quorum, backpressure; snapshots; membership changes; ReadIndex |
| `raft/FileStorage` | Term, vote, log and snapshot on disk; CRC32C per record; torn-tail repair; compaction; AES-256-GCM |
| `raft/ClusterConfig` | Voters and learners with their addresses |
| `raft/TcpTransport` | Multiplexed request/response over sockets with mutual TLS (`PqTls`) |
| `raft/InMemoryNetwork` | Simulated network for tests (crash, isolate, partition) |
| `PlatformStateMachine` | Runs `Platform` as a replicated state machine; outbox; duplicate detection |
| `Dispatcher`, `StripedExecutor` | Leader-only sending with retries; ordered lanes |
| `ClusterNode` | One node: Raft + platform + SMS connection + webhooks |
| `ClusterClient` | `PlatformApi` for banks: finds the leader, fails over, retries safely |
| `StatusServer` | Health, status, metrics and membership over HTTP (JDK built-in server) |
| `BankApiServer`, `Json`, `HttpPlatformClient` | The HTTPS/JSON bank API, a strict JSON reader/writer, and a Java client |
| `NodeAccess` | What each certificate role may do |
| `Metrics` | Counters and gauges in Prometheus text format |
| `ClusterNodeMain` | Starts a node in its own process |

`Platform` and `ClusterClient` both implement `PlatformApi`, so the mock bank (and a real bank's adapter) works
unchanged against one process or against the cluster.

## Run it

**In Eclipse, one click:** run `bd.secureotp.lab.ClusterLabDemo` (module `sotp-tests`) as a Java Application. It
starts three nodes, sets up a customer on the real applet, pays, kills the leader, pays again through the new
leader, and restarts the dead node, which catches up from its log.

**Three real processes** (three Eclipse run configurations, or three terminals). Put any long secret in a file
(the same file for every node: lab keys only), then:

```
java -cp <classpath> bd.secureotp.cluster.ClusterNodeMain --id n1 \
     --nodes n1=127.0.0.1:7101,n2=127.0.0.1:7102,n3=127.0.0.1:7103 \
     --data data/n1 --http 8101 --lab-seed-file lab-seed.txt
```

Repeat with `--id n2 --data data/n2 --http 8102` and `--id n3 --data data/n3 --http 8103`. Open
http://localhost:8101/status. Stop the leader and watch another node take over. Other options:
`--smpp host:port:systemId:password` (otherwise SMS are only logged), `--webhook demobank=https://...`,
`--smpp-tls pq` or `--smpp-tls classical` (needed unless the SMS centre is on the same machine), `--rate 50:100` (calls per second per bank, burst),
`--key-service SOCKET` instead of the lab seed (next section),
`--snapshot-every 10000`, `--node-tls node.p12:password` (mutual TLS between nodes). Write a password, PIN or key as `@FILE` to read
it from a file, so that it does not show in the list of running programs. Nodes on other machines need `--node-tls`; `--lab` lifts that
in a closed lab only.

**Keys in production: the key service.** Beside each node runs a small program with a user of its own. It alone has the platform's master key, in a file closed
with a passphrase. **No HSM or other key hardware is needed.**

```
java -cp <classpath> bd.secureotp.platform.KeyServiceMain --create-key-file platform.key     # once, for the whole cluster; asks for a passphrase
java -cp <classpath> bd.secureotp.platform.KeyServiceMain --socket /run/secureotp/keys.sock --client secureotp \
     --banks /var/lib/secureotp-keys/banks --key-file /var/lib/secureotp-keys/platform.key    # user secureotp-keys
java -cp <classpath> bd.secureotp.cluster.ClusterNodeMain ... --key-service /run/secureotp/keys.sock               # user secureotp
```

Copy the same `platform.key` to every node. The service asks for the passphrase when it starts, or reads it with `--passphrase-file`; then a
thief of the whole disk has both, so a typed passphrase is safer. Keep a backup of the file, and the passphrase in another place:
without both, every SIM must be replaced.

The two users must be different, and only the group of `secureotp` may open the socket. The service checks which user is calling. A
node that loses its key service stops and another one leads. An operator that has an HSM can use `--pkcs11` instead of the key file;
it is not required.

**Certificates.** Each needs exactly one role, as a URI in the certificate. With keytool:

```
keytool -gencert ... -ext san=uri:urn:secureotp:node:n1        # node n1, and only as n1
keytool -gencert ... -ext san=uri:urn:secureotp:operator       # registers banks and SIMs, adds and removes nodes
keytool -gencert ... -ext san=uri:urn:secureotp:bank:demobank  # that bank's own calls
```

A certificate from the right authority without a role is refused.

**Add a fourth node while the cluster runs:** start it with `--id n4 --join --listen 127.0.0.1:7104 --data data/n4
--lab-seed-file lab-seed.txt`, then ask any node (the founders need `--admin-token SECRET`):

```
curl -X POST -H "Authorization: Bearer SECRET" "http://localhost:8101/admin/add-node?id=n4&address=127.0.0.1:7104"
curl -X POST -H "Authorization: Bearer SECRET" "http://localhost:8101/admin/remove-node?id=n1"   # then stop n1
```

In Java the same is `clusterClient.addNode("n4", "127.0.0.1:7104")` and `clusterClient.removeNode("n1")`.

**Bank API:** add `--api 8443 --bank-key demobank=SECRET_KEY` (at least 32 characters) and `--api-keystore server.p12:password` for HTTPS. Without the keystore it needs `--lab`.
Every node serves it and passes calls to the leader. Example:

```
curl -H "Authorization: Bearer SECRET_KEY" -H "Idempotency-Key: 7f3c..." \
     -d '{"msisdn":"8801711000001","serviceId":1001}' http://localhost:8443/v1/otp/prepare
```

The endpoints are listed at the top of `BankApiServer.java`. **Metrics:** point Prometheus at `/metrics` on each node.

**Tests:** `mvn install` runs them all. The cluster ones are `RaftTest` (elections, crashes, partitions, 8 clients
through two leader crashes with exactly-once results, snapshots sent in chunks, whole-cluster restart from snapshots,
adding and removing nodes including the leader, ReadIndex reads), `NodeAccessTest` (roles), `FileStorageTest` (restart, torn tail,
encryption, compaction), `TcpClusterTest` (fail-over and full restart over real sockets, and mutual TLS), `LinkSecurityTest`
(only post-quantum TLS, signed events, no start without protection), `JsonTest`,
and `ClusterEndToEndTest` (the real applet: leaders killed between payments, a wiped node rebuilt from a snapshot,
a fourth node added and a founder removed, and a bank using the HTTP/JSON API).

## Production notes

- Run nodes in different racks or data centres. 3 nodes survive 1 failure, 5 survive 2. Never run 2 or 4.
- All nodes must use the same key file, each in its own key service. `SoftHsm.fromLabSeed` is lab only.
- A node's certificate can pass on any call, so guard it like a key. Give the operator's tools the operator role; banks use the bank API.
- The card issuer keeps its own master key and the banks' public keys away from this system: that is what stops an insider here.
- Banks need a TLS client with an ML-KEM group (BouncyCastle, OpenSSL 3.5, or JDK 27).
- The status page listens on the node itself unless you give `--http host:port`.
- Give every node its own SMPP bind. MO may arrive at any node; a follower forwards it through the log.
- Webhooks are at-least-once. Banks must handle each `eventId` once (the HTTP webhook sends it as `Idempotency-Key`).

## Limits to know

- A snapshot is built in memory, so the platform's state must fit in a node's RAM (millions of SIMs is a few GB:
  size the JVM heap for it). Sending it is chunked (1 MB per message by default).
- One membership change at a time, as the Raft thesis recommends; each one waits for the previous to commit.
- `ClusterClient` follows "not leader" hints only to nodes it was given; give it all node ids (or put a load
  balancer on `/leader`). The bank API and `ClusterNode.localClient` have no such limit.
- Lab keys (`SoftHsm.fromLabSeed`, log key from the seed) are for the lab only; production uses the key file.
