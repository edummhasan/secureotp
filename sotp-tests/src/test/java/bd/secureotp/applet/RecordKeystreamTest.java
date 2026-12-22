package bd.secureotp.applet;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.licel.jcardsim.base.Simulator;

import bd.secureotp.protocol.Hex;

/** The records on the SIM are encrypted with a keystream. Using one twice would let a reader of the memory combine two records. */
class RecordKeystreamTest {
    /** 256 slots and the 4 spare records, each after its first, second, 256th and 65,536th write: no block comes twice. */
    @Test
    void noTwoRecordsOrWritesShareAKeystream() {
        new Simulator();                   // JCSystem needs a card runtime
        Kit kit = new Kit();
        kit.storageKey.setKey(new byte[32], (short) 0);
        Set<String> seen = new HashSet<>();
        for (int count : new int[] {1, 2, 256, 65_536}) {
            for (short record = 0; record < 260; record++) {
                byte[] out = new byte[48];
                kit.tableKeystream(record, Hex.u32(count), (short) 0, out, (short) 0, (short) 3);
                for (int b = 0; b < 48; b += 16) {
                    assertTrue(seen.add(Hex.encode(Hex.slice(out, b, b + 16))), "record " + record + ", write " + count);
                }
            }
        }
    }
}
