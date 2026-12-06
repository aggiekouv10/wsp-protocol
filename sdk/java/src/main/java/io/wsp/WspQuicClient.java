package io.wsp;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Idiomatic Java 22+ {@link AutoCloseable} Post-Quantum QUIC {@code wsp/1} client.
 *
 * <p>Backed directly by the native {@code wsp.dll}/{@code libwsp.so}/{@code libwsp.dylib}
 * library via Panama FFM ({@link WspNative}). Always use within a {@code try-with-resources}
 * block; a {@link Cleaner} safety net also ensures native handles are closed if forgotten.</p>
 */
public final class WspQuicClient implements AutoCloseable {

    private static final Cleaner CLEANER = Cleaner.create();
    private static final int DEFAULT_TIMEOUT_MS = 5_000;

    private final NativeState state;
    private final Cleaner.Cleanable cleanable;

    private WspQuicClient(MemorySegment handle) {
        this.state = new NativeState(handle);
        this.cleanable = CLEANER.register(this, state);
    }

    /**
     * Connect to a {@code wsp/1} Post-Quantum QUIC server using system trust roots
     * and the default 5-second timeout.
     */
    public static WspQuicClient connectQuic(String addr, String token) {
        return connectQuic(addr, token, null, DEFAULT_TIMEOUT_MS);
    }

    /**
     * Connect to a {@code wsp/1} Post-Quantum QUIC server with an optional custom CA
     * certificate (DER or PEM bytes) and explicit timeout duration.
     */
    public static WspQuicClient connectQuic(String addr, String token, byte[] caDerOrPem, Duration timeout) {
        Objects.requireNonNull(timeout, "timeout");
        long millis = timeout.toMillis();
        if (millis <= 0 || millis > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("timeout must be between 1ms and Integer.MAX_VALUE ms");
        }
        return connectQuic(addr, token, caDerOrPem, (int) millis);
    }

    /**
     * Connect to a {@code wsp/1} Post-Quantum QUIC server with optional custom CA bytes
     * (DER or PEM) and millisecond timeout.
     */
    public static WspQuicClient connectQuic(String addr, String token, byte[] caDerOrPem, int timeoutMs) {
        Objects.requireNonNull(addr, "addr");
        Objects.requireNonNull(token, "token");
        if (timeoutMs <= 0) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        MemorySegment handle = WspNative.clientConnectQuic(addr, token, caDerOrPem, timeoutMs);
        if (handle == null || MemorySegment.NULL.equals(handle)) {
            throw new WspNative.WspException(
                    -100,
                    "wsp_client_connect_quic failed for address: " + addr
            );
        }
        return new WspQuicClient(handle);
    }

    /** Return JSON describing the negotiated Post-Quantum TLS 1.3 / QUIC session. */
    public String tlsInfoJson() {
        return WspNative.clientTlsInfo(requireHandle());
    }

    /** Invoke a {@code wsp/1} action over the live QUIC session and return the JSON response. */
    public String invokeAction(String opId, String action, String payloadJson) {
        String effectivePayload = (payloadJson == null || payloadJson.isEmpty()) ? "{}" : payloadJson;
        return WspNative.clientInvokeAction(requireHandle(), opId, action, effectivePayload);
    }

    /** Invoke a {@code wsp/1} action with an empty JSON object payload. */
    public String invokeAction(String opId, String action) {
        return invokeAction(opId, action, "{}");
    }

    /** Fetch the current quote snapshot as a UTF-8 JSON document. */
    public String snapshotQuotes() {
        return WspNative.clientSnapshotQuotes(requireHandle());
    }

    /** Returns {@code true} if the underlying native QUIC client handle is still open. */
    public boolean isOpen() {
        return !state.closed.get();
    }

    /** Explicitly close the native QUIC client handle (idempotent). */
    @Override
    public void close() {
        cleanable.clean();
    }

    private MemorySegment requireHandle() {
        if (state.closed.get()) {
            throw new IllegalStateException("WspQuicClient has already been closed");
        }
        return state.handle;
    }

    private static final class NativeState implements Runnable {
        private final MemorySegment handle;
        private final AtomicBoolean closed = new AtomicBoolean(false);

        private NativeState(MemorySegment handle) {
            this.handle = handle;
        }

        @Override
        public void run() {
            if (closed.compareAndSet(false, true)) {
                WspNative.clientClose(handle);
            }
        }
    }
}
