package bd.secureotp.smppsim;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import bd.secureotp.protocol.Hex;

/**
 * The radio half of a phone in the virtual GSM network (lab/virtual-gsm): an OsmocomBB "mobile" that is attached
 * to a real OsmoMSC through a real BSC and a virtual BTS. This class talks to that mobile's VTY (telnet) port:
 * <ul>
 *   <li>every SMS the network delivers arrives as the exact SMS-DELIVER TPDU (the lab patch prints
 *       {@code % SOTP-MT <hex>} on the VTY), and is handed to {@code onMt}: normally {@link Handset#receiveSms};</li>
 *   <li>{@link #sendSubmit} sends an SMS-SUBMIT TPDU built by the SIM (SEND SHORT MESSAGE) over the air with the
 *       lab command {@code sms-tpdu 1 <hex>}. Like a real phone, it sends one MO SMS at a time: the next waits for
 *       the network's answer to the previous one (the mobile prints "SMS to ... successful" or "failed").</li>
 * </ul>
 * So the SIM side (jCardSim or a real card in a reader) sees exactly what the network sent, and the network sees
 * exactly what the SIM sent.
 */
public final class VirtualPhoneBridge implements AutoCloseable {
    private static final int MO_TRIES = 8;

    private final Socket socket;
    private final OutputStream out;
    private final Thread reader;
    private final ExecutorService mtWorker;
    private final AtomicReference<String> lastShowMs = new AtomicReference<>("");
    private final StringBuilder showMs = new StringBuilder();
    private volatile boolean collecting;
    private final ExecutorService moWorker;
    private final BlockingQueue<Boolean> moResults = new LinkedBlockingQueue<>();

    public VirtualPhoneBridge(String host, int vtyPort, Consumer<byte[]> onMt) throws IOException {
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, vtyPort), 5000);
        out = socket.getOutputStream();
        mtWorker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "phone-" + vtyPort + "-mt");
            t.setDaemon(true);
            return t;
        });
        moWorker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "phone-" + vtyPort + "-mo");
            t.setDaemon(true);
            return t;
        });
        BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
        reader = new Thread(() -> {
            try {
                for (String line; (line = in.readLine()) != null; ) {
                    int i = line.indexOf("SOTP-MT ");
                    if (i >= 0) {
                        byte[] tpdu = Hex.decode(line.substring(i + 8).trim().split("\\s+")[0]);
                        mtWorker.submit(() -> {
                            try {
                                onMt.accept(tpdu);
                            } catch (RuntimeException e) {
                                System.err.println("MT TPDU handling failed: " + e);
                                e.printStackTrace();
                            }
                        });
                    } else if (line.contains("% SMS to ") && (line.contains(" successful") || line.contains(" failed"))) {
                        if (!line.contains(" successful")) System.err.println("phone: " + line.trim());
                        moResults.add(line.contains(" successful"));
                    } else if (collecting) {
                        synchronized (showMs) {
                            showMs.append(line).append('\n');
                        }
                    }
                }
            } catch (IOException e) {
                // socket closed
            }
        }, "phone-" + vtyPort + "-vty");
        reader.setDaemon(true);
        reader.start();
        command("enable");
    }

    /**
     * Queues one SMS-SUBMIT TPDU to go over the air exactly as given, and returns at once (the SIM's TERMINAL
     * RESPONSE does not wait for the network either). A real phone keeps an SMS until its radio connection is free; this one refuses it
     * instead, so the bridge tries again, waiting longer each time.
     */
    public void sendSubmit(byte[] submitTpdu) {
        String cmd = "sms-tpdu 1 " + Hex.encode(submitTpdu);
        moWorker.submit(() -> {
            for (int attempt = 1; attempt <= MO_TRIES; attempt++) {
                moResults.clear();
                command(cmd);
                Boolean ok;
                try {
                    ok = moResults.poll(30, TimeUnit.SECONDS);
                    Thread.sleep(Math.min(1500L * attempt, 6000));     // let the radio connection close before the next MO, as a phone does
                } catch (InterruptedException e) {
                    return;
                }
                if (Boolean.TRUE.equals(ok)) return;
                System.err.println("MO SMS " + (ok == null ? "got no answer" : "failed") + ", try " + attempt + " of " + MO_TRIES);
            }
        });
    }

    /** Waits until the phone is camped and registered ("MM idle, normal service"). */
    public boolean awaitService(long timeoutMillis) throws InterruptedException {
        return awaitStatus("normal service", timeoutMillis);
    }

    private synchronized boolean awaitStatus(String wanted, long timeoutMillis) throws InterruptedException {
        long end = System.currentTimeMillis() + timeoutMillis;
        while (System.currentTimeMillis() < end) {
            synchronized (showMs) {
                showMs.setLength(0);
            }
            collecting = true;
            command("show ms 1");
            Thread.sleep(300);
            collecting = false;
            String s;
            synchronized (showMs) {
                s = showMs.toString();
            }
            lastShowMs.set(s);
            if (s.contains(wanted)) return true;
            Thread.sleep(200);
        }
        return false;
    }

    /** The phone's last "show ms 1" output, for error messages. */
    public String lastStatus() {
        return lastShowMs.get();
    }

    private synchronized void command(String line) {
        try {
            out.write((line + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
        } catch (IOException e) {
            throw new IllegalStateException("phone VTY write failed", e);
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();
        mtWorker.shutdownNow();
        moWorker.shutdownNow();
    }
}
