package bd.secureotp.cluster;

import java.util.ArrayList;
import java.util.List;

import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Tpdu;

/** Writes and reads outbox items, for snapshots (a new leader restored from a snapshot still sends them). */
final class OutboundCodec {
    private OutboundCodec() {}

    static void write(Codec.Out out, Outbound o) {
        if (o instanceof Outbound.DataDownload d) {
            out.u8(1).str(d.from()).str(d.msisdn()).i32(d.segments().size());
            for (Tpdu.Segment s : d.segments()) out.bytes(s.udh()).bytes(s.payload());
        } else if (o instanceof Outbound.Text t) {
            out.u8(2).str(t.from()).str(t.msisdn()).str(t.text());
        } else if (o instanceof Outbound.Webhook w) {
            out.u8(3).str(w.senderId()).str(w.eventId());
            writeEvent(out, w.event());
        }
    }

    static Outbound read(Codec.In in) {
        int tag = in.u8();
        return switch (tag) {
            case 1 -> {
                String from = in.str(), msisdn = in.str();
                int n = in.i32();
                List<Tpdu.Segment> segs = new ArrayList<>(n);
                for (int i = 0; i < n; i++) segs.add(new Tpdu.Segment(in.bytes(), in.bytes()));
                yield new Outbound.DataDownload(from, msisdn, segs);
            }
            case 2 -> new Outbound.Text(in.str(), in.str(), in.str());
            case 3 -> new Outbound.Webhook(in.str(), in.str(), readEvent(in));
            default -> throw new IllegalArgumentException("bad outbox item " + tag);
        };
    }

    static void writeEvent(Codec.Out out, Platform.Event e) {
        out.str(e.type()).str(e.msisdn()).i64(e.serviceId()).i32(e.keyVersion()).bytes(e.simId()).bytes(e.signPub())
                .bytes(e.boxPub()).bytes(e.tag()).i64(e.reference()).str(e.accountRef()).bytes(e.replaces())
                .i64(e.coolingUntil()).bytes(e.slotKey());
        Platform.HandoverProof h = e.handover();
        out.bool(h != null);
        if (h != null) {
            out.bytes(h.oldSimId()).i32(h.keyVersion()).i64(h.counter()).bytes(h.requestBody()).i32(h.decision())
                    .bytes(h.signature()).bytes(h.newSimId()).bytes(h.newSignPub());
        }
    }

    static Platform.Event readEvent(Codec.In in) {
        String type = in.str(), msisdn = in.str();
        long sid = in.i64();
        int ver = in.i32();
        byte[] simId = in.bytes(), signPub = in.bytes(), boxPub = in.bytes(), tag = in.bytes();
        long ref = in.i64();
        String account = in.str();
        byte[] replaces = in.bytes();
        long cooling = in.i64();
        byte[] slotKey = in.bytes();
        Platform.HandoverProof h = null;
        if (in.bool()) {
            h = new Platform.HandoverProof(in.bytes(), in.i32(), in.i64(), in.bytes(), in.i32(), in.bytes(), in.bytes(), in.bytes());
        }
        return new Platform.Event(type, msisdn, sid, ver, simId, signPub, boxPub, tag, ref, account, replaces, cooling, h, slotKey);
    }
}
