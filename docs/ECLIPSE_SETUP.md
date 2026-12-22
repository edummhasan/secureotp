# Set up Eclipse and run SecureOTP

This takes about 30 minutes the first time, most of it downloads. You need no SIM card, no reader and no
operator network for any of it: the applet runs in jCardSim, the SMS network is simulated.

## 1. Install

| What | Version | Where |
|---|---|---|
| JDK | 21 (17 also works) | https://adoptium.net (Temurin 21, the `.msi` on Windows) |
| Eclipse | "Eclipse IDE for Java Developers", 2025-12 or newer | https://www.eclipse.org/downloads/packages/ |
| Git | any | https://git-scm.com (Eclipse has Git built in; the command line is handy too) |

Nothing else is needed for the simulator. Eclipse for Java Developers already contains **m2e** (Maven) and
**EGit** (Git), and Maven downloads jCardSim, Bouncy Castle and jSMPP by itself.

You do **not** need the Oracle Java Card SDK or any Eclipse Java Card plugin for development and tests.
You need them only to build a `.cap` file for a real card (section 6).

In Eclipse: **Window > Preferences > Java > Installed JREs**, click **Add...**, choose the JDK 21 folder, and tick it.

## 2. Clone the repository

Easiest from Eclipse:

1. **Window > Show View > Other... > Git > Git Repositories**.
2. Click **Clone a Git repository**, URI `https://github.com/edummhasan/secureotp.git`.
3. Sign in with your GitHub user name and a **personal access token** as the password
   (GitHub > Settings > Developer settings > Personal access tokens > Fine-grained, repository `secureotp`,
   permission Contents: Read and write). Tick "Store in Secure Store".
4. Branch `main`, then **Finish**. Leave "Import all existing Eclipse projects" unticked.

Or on the command line: `git clone https://github.com/edummhasan/secureotp.git`

## 3. Import into Eclipse

1. **File > Import... > Maven > Existing Maven Projects**, **Next**.
2. Root Directory: the `secureotp` folder you cloned. Eclipse lists 7 projects
   (`secureotp-parent` and the six `sotp-*` modules). Keep all ticked, **Finish**.
3. Wait for "Building workspace" at the bottom right to finish (the first time it downloads dependencies).

There should be no red marks. If there are: right-click `secureotp-parent` > **Maven > Update Project...**,
select all, tick **Force Update of Snapshots/Releases**, **OK**.

| Project | What it is |
|---|---|
| `sotp-protocol` | Message formats, crypto, SMS/OTA/ENVELOPE codecs (Java 17) |
| `sotp-applet` | The SIM applet. Java Card code only (Java 8 level, no `int`/`String`/`long`) |
| `sotp-platform` | The SecureOTP platform: registration, sealing, SMPP client, key file |
| `sotp-mockbank` | A fictional bank: setup code, signs activations, checks the proof, sends OTPs |
| `sotp-smpp-sim` | Lab SMSC (real SMPP 3.4 server) and virtual handsets |
| `sotp-cluster` | The high-availability platform: 3 or 5 nodes, Raft in core Java ([CLUSTER.md](CLUSTER.md)) |
| `sotp-tests` | Applet tests in jCardSim, end-to-end tests, the `LabDemo` and the `ClusterLabDemo` |

## 4. Run the tests

- All of them: right-click `secureotp-parent` > **Run As > Maven build...**, Goals `install`, **Run**.
  The Console ends with `BUILD SUCCESS`. About 150 tests run (`VirtualGsmTest` is skipped unless the virtual GSM network is running):
  - `VectorsTest`: every key and message against the frozen values in `testvectors/classic384.json`, and P-384 against published RFC values.
  - `AppletTest` (41): the real applet in jCardSim, driven through a virtual phone like a real handset drives
    a SIM.
  - `ScreenTextsTest` (2): the applet's tables match the Bangla and English texts, and each text fits the SIM's limit.
  - `EndToEndTest` (11), `HandoverTest` (4) and `WordingTest` (6): bank, platform, SMPP, SMSC, phone and applet
    together.
  - `RaftTest` (11), `FileStorageTest` (4), `TcpClusterTest` (2), `LinkSecurityTest` (4), `JsonTest` (2): the cluster's consensus,
    snapshots, membership changes, reads, disk log, TCP and TLS, and the bank API's JSON.
  - `ClusterEndToEndTest` (6): the real applet against a 3-node platform cluster: leaders killed, a wiped node
    rebuilt from a snapshot, a node added and one removed, and a bank using the HTTP/JSON API.
  - `RedTeamTest` (11), `RedTeamInfraTest` (4) and `InsiderTest` (5): the attacks of the December review; each passes only if the attack fails.
- One class: open it (for example `sotp-tests/src/test/java/bd/secureotp/lab/EndToEndTest.java`),
  right-click in the editor > **Run As > JUnit Test**. The JUnit view shows each test.
- One test: in the JUnit view, right-click a test > **Run**. Or put the cursor in a test method and run.

To see every SIM screen and keypress in the Console, add `-Dsotp.echo=true` under
**Run Configurations... > (your JUnit run) > Arguments > VM arguments**.

## 5. Run the demo

Open `sotp-tests/src/main/java/bd/secureotp/lab/LabDemo.java`, right-click > **Run As > Java Application**.
The Console shows the whole story: the bank's setup code, the SIM screens, the code shown after the PIN,
the bank accepting it once, the receipt in the inbox, and the code wiped after 5 minutes.

For high availability, run `sotp-tests/src/main/java/bd/secureotp/lab/ClusterLabDemo.java` the same way: three
platform nodes, a payment, the leader killed, a payment through the new leader, and the dead node catching up.

## 6. Build a CAP file for a real card (later, tier 2)

Only when you have test cards. Needs Apache Ant (Eclipse has it: right-click `sotp-applet/build.xml` >
**Run As > Ant Build**), plus, inside `sotp-applet/`:

```
lib/ant-javacard.jar   download https://github.com/martinpaljak/ant-javacard/releases/latest/download/ant-javacard.jar
sdks/                  git clone https://github.com/martinpaljak/oracle_javacard_sdks sdks
```

`ant lab-cap` builds `build/SecureOtpClassic384Lab.cap` (tested 22 Dec 2026 with JDK 21). `ant cap` builds the SIM version
with the toolkit shell and also needs the official `uicc.toolkit` export files in `exports/` (in Eclipse the shell
compiles against the simulator's copy in `sotp-uicc-sim`; see [STK_SIMULATOR.md](STK_SIMULATOR.md)). These folders
are in `.gitignore`. Loading and testing a card is in [LAB_SETUP.md](LAB_SETUP.md).

## 7. Everyday work

- Pull: right-click the repository in **Git Repositories** > **Pull**.
- Commit and push: **Window > Show View > Git Staging**, drag files to "Staged Changes", write a message,
  **Commit and Push**.
- Work on a branch for each change (right-click the repo > **Switch To > New Branch...**) and open a pull request
  on GitHub.

## Rules for the applet code (`sotp-applet`)

Java Card is not Java. The CAP converter rejects anything below, even though Eclipse compiles it:

- no `int`, `long`, `float`, `double`, `String`, `char` arithmetic, collections or generics;
- every arithmetic result is `int` in Java, so cast **each intermediate**: `(short) ((short) (a * b) + c)`;
- no `new` after install except in rare setup paths (cards have no garbage collector);
- RAM is small: transient arrays are allocated once in the constructor.

Run `ant lab-cap` before pushing applet changes: it is the only check that catches these.

## Problems

| Symptom | Fix |
|---|---|
| Red marks after import | Maven > Update Project... (Force Update) |
| "Unbound classpath container JRE" | Preferences > Java > Installed JREs: add JDK 21 |
| `testvectors/vectors.json not found` | Run from the cloned folder; the tests look for it above their own folder |
| Tests hang on SMPP | Another program uses the port: the tests pick a free one, so restart Eclipse |
| `ant lab-cap`: "runs on JDK 8, 11, 17, not on JDK 21" | Keep the build.xml default (3.2 kit targeting 3.0.5) |
