package bd.secureotp.lab;

import java.io.IOException;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

import bd.secureotp.issuer.CardIssuer;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Hsm;
import bd.secureotp.platform.HsmKeys;
import bd.secureotp.platform.Platform;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.platform.SoftHsm;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.smppsim.Handset;
import bd.secureotp.smppsim.HandsetUser;
import bd.secureotp.smppsim.Smsc;
import bd.secureotp.smppsim.SmppSmscServer;

/**
 * Tier 1 lab on one machine: platform -> SMPP -> lab SMSC -> virtual handset -> applet in jCardSim, and back.
 * Every component talks the real interface it will talk in the field (SMPP 3.4, SMS-DELIVER TPDUs, ENVELOPE,
 * proactive commands), so each can be swapped for the real thing: OsmoMSC for the SMSC, a PC/SC test SIM for
 * jCardSim, SoftHSM2 (Pkcs11Hsm) for the SoftHsm.
 */
public final class LabNetwork implements AutoCloseable {
    public static final String SHORT_CODE = "16999";

    public final MutableClock clock = new MutableClock();
    public final Smsc smsc = new Smsc(SHORT_CODE);
    public final SmppSmscServer smscServer;
    public final SmppGateway gateway;
    public final Platform platform;
    /** The card vendor's system: not part of the platform, and given the banks' keys by the banks themselves. */
    public final CardIssuer issuer;
    private final Hsm hsm;
    private final List<DemoBank> banks = new ArrayList<>();                // in catalog order
    private final List<Handset> handsets = new ArrayList<>();

    public LabNetwork() throws Exception {
        this(new SoftHsm());
    }

    public LabNetwork(Hsm hsm) throws Exception {
        this.hsm = hsm;
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        smscServer = new SmppSmscServer(smsc, port, "sotp", "labpass");
        gateway = new SmppGateway("127.0.0.1", port, "sotp", "labpass");
        platform = new Platform(new HsmKeys(hsm), gateway, clock, SHORT_CODE);
        issuer = new CardIssuer(SotpCrypto.random(48), platform.rootPublicKey());
    }

    public DemoBank addBank(String senderId, String name, long serviceId) {
        DemoBank b = new DemoBank(senderId, name, serviceId, clock);
        issuer.trustBank(b.name, b.signingPublicKey());
        b.join(platform);
        banks.add(b);
        return b;
    }

    /**
     * A new subscriber: a personalised SIM in a phone, attached to the network and known to the platform. The first
     * subscriber gets the card named by -Dsotp.card (a real card in a reader, see {@link Cards}); the others, and
     * every subscriber by default, get the applet in jCardSim.
     */
    public Subscriber addSubscriber(String msisdn, String iccid, HandsetUser user) {
        byte[] simId = Sop.simIdFromIccid(iccid);
        byte[][] cat = platform.signedCatalog();
        SimCard card = new SimCard(handsets.isEmpty() ? Cards.open() : Cards.virtual(), simId,
                hsm.simPsk(simId), issuer.personalise(simId, hsm.simPsk(simId), cat[0], cat[1], platform.entrySignatures()), SHORT_CODE);
        Handset h = new Handset(msisdn, card, user);
        smsc.attach(h);
        platform.provisionSim(msisdn, simId);
        handsets.add(h);
        return new Subscriber(msisdn, card, h);
    }

    /**
     * SIM swap: the operator gives the number a new SIM (lost phone, or a fraudster at a shop). The new SIM takes the
     * number on the network and at the platform; the old SIM can no longer be reached.
     */
    public Subscriber swapSim(String msisdn, String newIccid, HandsetUser user) {
        return addSubscriber(msisdn, newIccid, user);
    }

    /** The card issuer tells a SIM in use about a bank that joined later or has a new key; the platform only carries it. */
    public void sendCatalogEntry(String msisdn, DemoBank b) {
        platform.sendCatalogEntry(msisdn, issuer.entryFor(platform.currentSim(msisdn), banks.indexOf(b), b.catalogEntry(), b.entrySignature()));
        smsc.drain();
    }

    public record Subscriber(String msisdn, SimCard card, Handset handset) {}

    /** The key the operator's personalisation system loads into this SIM (and what a platform insider could get hold of). */
    public byte[] simPsk(byte[] simId) {
        return hsm.simPsk(simId);
    }

    /** Time passes for everyone: platform and bank clocks, and every phone's SIM timer. */
    public void advance(int seconds) {
        clock.advanceSeconds(seconds);
        for (Handset h : handsets) smsc.drainThen(() -> h.advance(seconds));
        smsc.drain();
    }

    /** Waits (up to 10 s) until the condition holds; the network is asynchronous like a real one. */
    public static void await(String what, BooleanSupplier condition) {
        long end = System.currentTimeMillis() + 10_000;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > end) throw new AssertionError("timed out waiting for: " + what);
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError(e);
            }
        }
    }

    @Override
    public void close() throws IOException {
        gateway.close();
        smscServer.close();
        smsc.close();
    }
}
