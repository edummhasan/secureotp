package bd.secureotp.cluster;

import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import bd.secureotp.cluster.raft.RaftMessage;

/**
 * What a certificate lets its holder do at a node's port. The certificate authority of the cluster writes the role into the
 * certificate as a URI (subject alternative name), exactly one:
 * <ul>
 *   <li>{@code urn:secureotp:node:n1}: node n1. Takes part in the cluster under that id and no other, and passes on
 *       commands other parties gave it.</li>
 *   <li>{@code urn:secureotp:operator}: the operator. Registers banks, tells which SIM serves a number, adds and removes nodes,
 *       reads the audit trail.</li>
 *   <li>{@code urn:secureotp:bank:demobank}: that bank's own calls, for itself. (The usual way for a bank is the HTTPS API.)</li>
 * </ul>
 * A certificate without a role is refused, even from the right authority: before, any certificate of the cluster could do
 * everything, so one stolen from the smallest helper program gave away the platform.
 *
 * <p>With keytool: {@code -ext san=uri:urn:secureotp:node:n1}.
 */
public record NodeAccess(Kind kind, String id) {
    public enum Kind { NODE, OPERATOR, BANK }

    private static final String PREFIX = "urn:secureotp:";
    private static final Set<Op> OPERATOR = EnumSet.of(Op.REGISTER_SENDER, Op.PROVISION_SIM, Op.CURRENT_SIM, Op.SIGNED_CATALOG, Op.ENTRY_SIGNATURES,
            Op.SEND_CATALOG_ENTRY, Op.ROOT_PUB, Op.SLOT_STATE_MSISDN, Op.SLOT_STATE_SIM, Op.AUDIT);
    /** The first argument of each of these is the bank. */
    private static final Set<Op> BANK = EnumSet.of(Op.REKEY_SENDER, Op.SET_WORDING, Op.WORDING_MODE, Op.OWNS_SERVICE, Op.START_REGISTRATION, Op.ACTIVATION_TO_SIGN,
            Op.REGISTRATION_SIM, Op.INSTITUTION_CONFIRM, Op.CONFIRM_SLOT_MSISDN, Op.CONFIRM_SLOT_SIM, Op.REJECT_SLOT_MSISDN, Op.REJECT_SLOT_SIM,
            Op.CONFIRM_ENDPOINT_CHANGE, Op.PREPARE_OTP, Op.PREPARE_UNLOCK, Op.PREPARE_HANDOVER, Op.DELIVER_PREPARED, Op.REVOKE, Op.SEND_INBOX_TEXT);

    /** @throws SecurityException if the certificate has no role, or more than one */
    public static NodeAccess of(X509Certificate certificate) {
        NodeAccess found = null;
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            throw new SecurityException("unreadable certificate", e);
        }
        if (names != null) {
            for (List<?> n : names) {
                if (!Integer.valueOf(6).equals(n.get(0)) || !n.get(1).toString().startsWith(PREFIX)) continue;       // 6 = URI
                if (found != null) throw new SecurityException("the certificate has more than one SecureOTP role");
                found = parse(n.get(1).toString().substring(PREFIX.length()));
            }
        }
        if (found == null) throw new SecurityException("the certificate of " + certificate.getSubjectX500Principal() + " has no SecureOTP role");
        return found;
    }

    private static NodeAccess parse(String role) {
        if (role.equals("operator")) return new NodeAccess(Kind.OPERATOR, "operator");
        for (Kind k : new Kind[] {Kind.NODE, Kind.BANK}) {
            String p = k.name().toLowerCase(java.util.Locale.ROOT) + ":";
            if (role.startsWith(p) && role.length() > p.length()) return new NodeAccess(k, role.substring(p.length()));
        }
        throw new SecurityException("unknown role " + role);
    }

    public boolean isNode(String nodeId) {
        return kind == Kind.NODE && id.equals(nodeId);
    }

    /** @throws SecurityException if this party may not send this */
    public void check(RaftMessage m) {
        if (m instanceof RaftMessage.RequestVote v) requireNode(v.candidateId());
        else if (m instanceof RaftMessage.AppendEntries a) requireNode(a.leaderId());
        else if (m instanceof RaftMessage.InstallSnapshot s) requireNode(s.leaderId());
        else if (m instanceof RaftMessage.AdminRequest) require(kind != Kind.BANK, "change the cluster");
        else if (m instanceof RaftMessage.ClientCommand c) command(c.command());
        else if (m instanceof RaftMessage.ClientQuery q) command(q.query());
        else throw new SecurityException("not a request");
    }

    private void requireNode(String claimed) {
        require(isNode(claimed), "speak for node " + claimed);
    }

    private void command(byte[] command) {
        if (kind == Kind.NODE) return;                             // passed on: the other node has checked who asked
        Codec.In in = new Codec.In(command);
        in.str();
        in.i64();
        Op op = Op.of(in.u8());
        require((kind == Kind.OPERATOR ? OPERATOR : BANK).contains(op), "call " + op);
        if (kind == Kind.BANK) require(id.equals(in.str()), "act for another bank");
    }

    private void require(boolean ok, String what) {
        if (!ok) throw new SecurityException(kind.name().toLowerCase(java.util.Locale.ROOT) + " " + id + " may not " + what);
    }
}
