package bd.secureotp.smppsim;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.TerminalFactory;

/**
 * Tier 2: a real test SIM in a USB PC/SC reader. Selects the applet by AID and talks the same lab APDUs as
 * jCardSim. (A SIM with the toolkit shell installed gets real ENVELOPEs instead; see docs/LAB_SETUP.md.)
 */
public final class PcscChannel implements ApduChannel, AutoCloseable {
    private final Card card;
    private final CardChannel channel;

    public PcscChannel(String readerNameContains, byte[] aid) throws CardException {
        CardTerminal terminal = null;
        for (CardTerminal t : TerminalFactory.getDefault().terminals().list()) {
            if (readerNameContains == null || t.getName().contains(readerNameContains)) {
                terminal = t;
                break;
            }
        }
        if (terminal == null) throw new CardException("no PC/SC reader found");
        card = terminal.connect("*");
        channel = card.getBasicChannel();
        int sw = channel.transmit(new CommandAPDU(0x00, 0xA4, 0x04, 0x00, aid)).getSW();
        if (sw != 0x9000) throw new CardException(String.format("SELECT failed: %04X", sw));
    }

    /** The card's answer to reset, in hex: identifies the card model in reports. */
    public String atr() {
        return bd.secureotp.protocol.Hex.encode(card.getATR().getBytes());
    }

    @Override
    public byte[] transmit(byte[] apdu) {
        try {
            return channel.transmit(new CommandAPDU(apdu)).getBytes();
        } catch (CardException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() throws CardException {
        card.disconnect(false);
    }
}
