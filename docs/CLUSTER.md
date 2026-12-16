# High-availability platform (`sotp-cluster`)

The platform can run as a group of 3 or 5 nodes that behave like one. Any minority of nodes can fail (1 of 3,
2 of 5) and banks, customers and SIMs do not notice. It is plain core Java (JDK 17, no framework, no extra library).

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
| Data at rest | Log entries AES-256-GCM encrypted (simple-mode codes pass through the log) |
| Operations | `GET /health`, `GET /leader` (for a load balancer), `GET /status` (JSON) on each node |

## How it fits together

```
 bank  --ClusterClient-->  any node --(not leader? hint)--> leader
                                                             |  append to log, replicate (AppendEntries over TCP)
                                    follower <---------------+---------------> follower
                                        |      commit when a majority has it on disk      |
                       every node applies the same entries to its own Platform object
                       (same order, same leader timestamp, same HSM keys -> same state)
                                                             |
                                leader only: send the captured SMS (SMPP) and webhooks
```

Code map (all under `sotp-cluster/src/main/java/bd/secureotp/cluster`):

| Class | Role |
|---|---|
| `raft/RaftNode` | Elections, replication, commit, applying; pre-vote, stickiness, check-quorum, backpressure |
| `raft/FileStorage` | Term, vote and log on disk; CRC32C per record; torn-tail repair; optional AES-256-GCM |
| `raft/TcpTransport` | Multiplexed request/response over plain sockets, optional mutual TLS |
| `raft/InMemoryNetwork` | Simulated network for tests (crash, isolate, partition) |
| `PlatformStateMachine` | Runs `Platform` as a replicated state machine; outbox; duplicate detection |
| `Dispatcher`, `StripedExecutor` | Leader-only sending with retries; ordered lanes |
| `ClusterNode` | One node: Raft + platform + SMS connection + webhooks |
| `ClusterClient` | `PlatformApi` for banks: finds the leader, fails over, retries safely |
| `StatusServer` | Health and status over HTTP (JDK built-in server) |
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
`--rate 50:100` (calls per second per bank, burst), `--pkcs11 library:slot:pin:alias` instead of the lab seed.

**Tests:** `mvn install` runs them all. The cluster ones are `RaftTest` (elections, crashes, partitions, 8 clients
through two leader crashes with exactly-once results), `FileStorageTest`, `TcpClusterTest` (fail-over and a full
restart over real sockets), and `ClusterEndToEndTest` (the real applet, with leaders killed between payments).

## Production notes

- Run nodes in different racks or data centres. 3 nodes survive 1 failure, 5 survive 2. Never run 2 or 4.
- All nodes must use the same HSM keys: the same HSM cluster through `Pkcs11Hsm`. `SoftHsm.fromLabSeed` is lab only.
- Turn on mutual TLS between nodes (`TcpTransport` takes an `SSLContext`) and for bank connections.
- The log encryption key should be unwrapped from the HSM at start, never stored in a file.
- Give every node its own SMPP bind. MO may arrive at any node; a follower forwards it through the log.
- Webhooks are at-least-once. Banks must handle each `eventId` once (the HTTP webhook sends it as `Idempotency-Key`).

## Not done yet (next steps)

1. **Snapshots and log compaction.** The log grows forever and a restarting node replays all of it. Next: snapshot
   the platform state every N entries, cut the log, and send snapshots to far-behind followers (Raft section 7).
2. **Changing the node list while running** (joint consensus, Raft section 6). Today the list is fixed at start.
3. **Cheaper reads.** Reads go through the log (always correct, a little slower). Next: ReadIndex reads on the leader.
4. **Bank API over HTTPS/JSON** for banks that are not in Java. Today banks use `ClusterClient` (Java, TCP).
5. **Metrics export** (Prometheus format) and alerting on elections, lag and send failures.
