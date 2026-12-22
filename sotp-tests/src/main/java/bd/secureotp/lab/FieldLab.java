package bd.secureotp.lab;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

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
import bd.secureotp.smppsim.VirtualPhoneBridge;

/**
 * The lab on a real GSM core (lab/virtual-gsm): platform -> SMPP -> OsmoMSC -> A interface -> OsmoBSC -> Abis ->
 * virtual BTS -> virtual air interface -> OsmocomBB phone -> the SIM (applet in jCardSim, or a real card over
 * PC/SC with -Dsotp.card=pcsc). Nothing is transmitted on radio.
 *
 * <p>Phone N (started by start-phone.sh / the Docker image) has IMSI 00101000000000N, MSISDN 880171100000N and its
 * VTY on port 4246+N. Host and ports: -Dsotp.vgsm.host (default 127.0.0.1), SMPP 2775, ESME sotp / sotp.
 */
public final class FieldLab implements AutoCloseable {
    public static final String SHORT_CODE = "16999";

    public final MutableClock clock = new MutableClock();
    public final SmppGateway gateway;
    public final Platform platform;
    /** The card vendor's system: not part of the platform, and given the banks' keys by the banks themselves. */
    public final CardIssuer issuer;
    public final String host;
    private final Hsm hsm;
    private final List<Handset> handsets = new ArrayList<>();
    private final List<VirtualPhoneBridge> bridges = new ArrayList<>();
    /** Every SMS-DELIVER TPDU the phones received over the air, in order. */
    public final List<byte[]> mtSeen = Collections.synchronizedList(new ArrayList<>());
    /** Every SMS-SUBMIT TPDU the SIMs sent over the air, in order. */
    public final List<byte[]> moSeen = Collections.synchronizedList(new ArrayList<>());

    public FieldLab() throws Exception {
        this(new SoftHsm());
    }

    public FieldLab(Hsm hsm) throws Exception {
        this.hsm = hsm;
        host = System.getProperty("sotp.vgsm.host", "127.0.0.1");
        gateway = new SmppGateway(host, Integer.getInteger("sotp.vgsm.smpp", 2775), "sotp", "sotp");
        platform = new Platform(new HsmKeys(hsm), gateway, clock, SHORT_CODE);
        issuer = new CardIssuer(SotpCrypto.random(48), platform.rootPublicKey());
    }

    public static String msisdn(int phone) {
        return "880171100000" + phone;
    }

    public DemoBank addBank(String senderId, String name, long serviceId) {
        DemoBank b = new DemoBank(senderId, name, serviceId, clock);
        issuer.trustBank(b.name, b.signingPublicKey());
        b.join(platform);
        return b;
    }

    /**
     * Puts a personalised SIM into virtual phone N and waits until the phone is registered. The first SIM is the
     * card named by -Dsotp.card (jCardSim by default), later ones are jCardSim.
     */
    public LabNetwork.Subscriber addSubscriber(int phone, String iccid, HandsetUser user) throws Exception {
        String msisdn = msisdn(phone);
        byte[] simId = Sop.simIdFromIccid(iccid);
        byte[][] cat = platform.signedCatalog();
        SimCard card = new SimCard(handsets.isEmpty() ? Cards.open() : Cards.virtual(), simId,
                hsm.simPsk(simId), issuer.personalise(simId, hsm.simPsk(simId), cat[0], cat[1], platform.entrySignatures()), SHORT_CODE);
        Handset h = new Handset(msisdn, card, user);
        VirtualPhoneBridge radio = new VirtualPhoneBridge(host, 4246 + phone, t -> {
            mtSeen.add(t);
            h.receiveSms(t);
        });
        h.connect(t -> {
            moSeen.add(t);
            radio.sendSubmit(t);
        });
        if (!radio.awaitService(30_000)) {
            radio.close();
            throw new IllegalStateException("phone " + phone + " is not registered on the virtual network:\n" + radio.lastStatus());
        }
        platform.provisionSim(msisdn, simId);
        handsets.add(h);
        bridges.add(radio);
        return new LabNetwork.Subscriber(msisdn, card, h);
    }

    /** Time passes: platform and bank clocks, and every SIM's timer. */
    public void advance(int seconds) {
        clock.advanceSeconds(seconds);
        for (Handset h : handsets) h.advance(seconds);
    }

    /** Waits up to 60 s: a real network with paging and SDCCH setup is slower than the in-memory SMSC. */
    public static void await(String what, java.util.function.BooleanSupplier condition) {
        await(what, 60, condition);
    }

    /**
     * How long one bank setup may take here. It is about 22 SMS, one at a time: 13 to the SIM at about 3 s each, then
     * 9 from the SIM at about 6 s each (the network often refuses the first try), so roughly 1 minute 45 seconds.
     */
    public static final int SETUP_SECONDS = 240;

    public static void await(String what, int seconds, java.util.function.BooleanSupplier condition) {
        long end = System.currentTimeMillis() + seconds * 1000L;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > end) throw new AssertionError("timed out waiting for: " + what);
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError(e);
            }
        }
    }

    @Override
    public void close() throws Exception {
        for (VirtualPhoneBridge b : bridges) b.close();
        gateway.close();
    }
}
