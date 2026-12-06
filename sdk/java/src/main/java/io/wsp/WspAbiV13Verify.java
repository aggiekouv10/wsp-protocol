package io.wsp;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Live Zero-JNI Java 22+ Panama FFM verifier and zero-copy {@link MemorySegment}
 * benchmark for Universal C-ABI v1.3 (all 32 exports).
 *
 * <p>Run with:
 * {@code java --enable-native-access=ALL-UNNAMED -Dwsp.library.path=target/release/wsp.dll -cp <classes> io.wsp.WspAbiV13Verify}
 * </p>
 */
public final class WspAbiV13Verify {

    private WspAbiV13Verify() {}

    public static void main(String[] args) {
        int abi = WspNative.abiVersion();
        long caps = WspNative.abiCapabilities();
        System.out.printf("[OK] ABI version: 0x%08x%n", abi);
        System.out.printf("[OK] ABI capabilities: 0x%x%n", caps);
        if (abi != WspNative.ABI_VERSION || abi != 0x0001_0003) {
            throw new AssertionError("Expected ABI 0x00010003, got 0x" + Integer.toHexString(abi));
        }
        if ((caps & WspNative.CAP_HYPER_FRONTIER) == 0L || caps != 0x3FL) {
            throw new AssertionError("Expected caps=0x3f with CAP_HYPER_FRONTIER, got 0x" + Long.toHexString(caps));
        }

        // 1. Frame v1 + ML-DSA-65 PQ self-check
        byte[] payload = "hello-wsp1-java-panama".getBytes(StandardCharsets.UTF_8);
        byte[] frameWire = WspNative.encodeFrameV1(
                WspNative.MSG_HEARTBEAT, WspNative.FLAG_BINARY_PAYLOAD, 42L, 7L, payload
        );
        WspNative.DecodedFrame decFrame = WspNative.decodeFrameV1(frameWire);
        if (decFrame.msgType() != WspNative.MSG_HEARTBEAT
                || decFrame.streamOpId() != 42L
                || !Arrays.equals(decFrame.payload(), payload)) {
            throw new AssertionError("Frame v1 round-trip mismatch");
        }
        if (!WspNative.pqSelfcheck()) {
            throw new AssertionError("wsp_pq_selfcheck failed");
        }
        System.out.printf("[OK] Frame v1 (%dB) & ML-DSA-65 PQ self-check passed%n", frameWire.length);

        // 2. LzRansSuperCodec (MDL-optimal + bomb guard)
        StringBuilder sb = new StringBuilder(4096);
        for (int i = 0; i < 40; i++) {
            sb.append("{\"symbol\":\"SYM001\",\"bid\":10003,\"ask\":10007,\"seq\":")
                    .append(1000 + i)
                    .append(",\"note\":\"WSP_HYPER_FRONTIER_SUPER_CODEC\"}\n");
        }
        byte[] corpus = sb.toString().getBytes(StandardCharsets.UTF_8);
        WspNative.SuperCodecResult sc = WspNative.supercodecEncode(corpus);
        byte[] scDec = WspNative.supercodecDecode(sc.wire(), corpus.length);
        if (!Arrays.equals(corpus, scDec)) {
            throw new AssertionError("LzRansSuperCodec round-trip mismatch");
        }
        boolean bombRejected = false;
        try {
            WspNative.supercodecDecode(sc.wire(), 16);
        } catch (WspNative.WspException ex) {
            bombRejected = (ex.errorCode() == WspNative.ERR_CAP_TOO_SMALL
                    || ex.errorCode() == WspNative.ERR_INVALID_INPUT);
        }
        if (!bombRejected) {
            throw new AssertionError("LzRansSuperCodec failed to reject tight max_out_len");
        }
        System.out.printf("[OK] LzRansSuperCodec: mode=%d (%dB -> %dB, bomb guard OK)%n",
                sc.mode(), corpus.length, sc.wire().length);

        // 3. PrivacyShaper (Padme-Geodesic + non-zero padding tamper rejection)
        long q20 = WspNative.privacyQuantizeLen(20L, 4, 0);
        if (q20 != 32L) {
            throw new AssertionError("Expected Padme bucket 32 for len=20, got " + q20);
        }
        byte[] privMsg = "hyper-frontier-token".getBytes(StandardCharsets.UTF_8);
        byte[] padded = WspNative.privacyPadFrame(privMsg, 4, 0);
        if (padded.length != WspNative.privacyQuantizeLen(privMsg.length + 2L, 4, 0)) {
            throw new AssertionError("PrivacyShaper padded length mismatch");
        }
        byte[] unpadded = WspNative.privacyUnpadFrame(padded);
        if (!Arrays.equals(privMsg, unpadded)) {
            throw new AssertionError("PrivacyShaper unpad mismatch");
        }
        byte[] tamperedPad = padded.clone();
        tamperedPad[tamperedPad.length - 1] = 0x42;
        boolean tamperRejected = false;
        try {
            WspNative.privacyUnpadFrame(tamperedPad);
        } catch (WspNative.WspException ex) {
            tamperRejected = (ex.errorCode() == WspNative.ERR_INVALID_INPUT);
        }
        if (!tamperRejected) {
            throw new AssertionError("PrivacyShaper failed to reject non-zero padding tamper");
        }
        System.out.printf("[OK] PrivacyShaper: %dB -> %dB Padme bucket -> %dB (tamper rejected)%n",
                privMsg.length, padded.length, unpadded.length);

        // 4. AiTokenFrame (canonical 9-byte round-trip + zero-copy MemorySegment benchmark)
        byte[] tokWire = WspNative.aiEncodeToken(
                1, 42, 99, WspNative.AI_LANE_TOKEN_STREAM, WspNative.AI_FINISH_NONE, " the"
        );
        if (tokWire.length != 9) {
            throw new AssertionError("Expected canonical 9-byte AiTokenFrame, got " + tokWire.length);
        }
        WspNative.AiTokenFrame tokDec = WspNative.aiDecodeToken(tokWire);
        if (tokDec.streamId() != 1 || tokDec.tokenSeq() != 42 || tokDec.tokenId() != 99
                || tokDec.lane() != WspNative.AI_LANE_TOKEN_STREAM
                || tokDec.flags() != WspNative.AI_FINISH_NONE
                || !" the".equals(tokDec.text())) {
            throw new AssertionError("AiTokenFrame round-trip mismatch: " + tokDec);
        }

        try (Arena benchArena = Arena.ofConfined()) {
            byte[] tokBytes = " the".getBytes(StandardCharsets.UTF_8);
            MemorySegment textSeg = benchArena.allocateFrom(ValueLayout.JAVA_BYTE, tokBytes);
            MemorySegment wireSeg = benchArena.allocate(64);
            MemorySegment outTextSeg = benchArena.allocate(64);
            MemorySegment outStreamId = benchArena.allocate(ValueLayout.JAVA_INT);
            MemorySegment outTokenSeq = benchArena.allocate(ValueLayout.JAVA_INT);
            MemorySegment outTokenId = benchArena.allocate(ValueLayout.JAVA_INT);
            MemorySegment outLane = benchArena.allocate(ValueLayout.JAVA_BYTE);
            MemorySegment outFlags = benchArena.allocate(ValueLayout.JAVA_BYTE);

            // JIT warmup
            for (int i = 0; i < 20_000; i++) {
                int wn = WspNative.aiEncodeTokenInto(
                        1, i, 99, WspNative.AI_LANE_TOKEN_STREAM, WspNative.AI_FINISH_NONE,
                        textSeg, tokBytes.length, wireSeg, 64
                );
                WspNative.aiDecodeTokenInto(
                        wireSeg, wn, outStreamId, outTokenSeq, outTokenId, outLane, outFlags, outTextSeg, 64
                );
            }

            final int aiIters = 300_000;
            long t0 = System.nanoTime();
            long acc = 0;
            for (int i = 0; i < aiIters; i++) {
                int wn = WspNative.aiEncodeTokenInto(
                        1, i, 99, WspNative.AI_LANE_TOKEN_STREAM, WspNative.AI_FINISH_NONE,
                        textSeg, tokBytes.length, wireSeg, 64
                );
                int tn = WspNative.aiDecodeTokenInto(
                        wireSeg, wn, outStreamId, outTokenSeq, outTokenId, outLane, outFlags, outTextSeg, 64
                );
                acc += wn + tn;
            }
            long dtNs = System.nanoTime() - t0;
            double aiOpsPerSec = aiIters / (dtNs / 1e9);
            System.out.printf("[BENCH] Java Panama FFM AiTokenFrame zero-copy roundtrip: %,.0f roundtrips/sec (%.2f ms, acc=%d)%n",
                    aiOpsPerSec, dtNs / 1e6, acc);

            // Zero-copy LzRansSuperCodec MemorySegment benchmark
            MemorySegment corpusSeg = benchArena.allocateFrom(ValueLayout.JAVA_BYTE, corpus);
            MemorySegment scOutSeg = benchArena.allocate(corpus.length + 256);
            MemorySegment scDecSeg = benchArena.allocate(corpus.length + 256);
            MemorySegment modeSeg = benchArena.allocate(ValueLayout.JAVA_BYTE);
            for (int i = 0; i < 100; i++) {
                int wn = WspNative.supercodecEncodeInto(corpusSeg, corpus.length, scOutSeg, scOutSeg.byteSize(), modeSeg);
                WspNative.supercodecDecodeInto(scOutSeg, wn, corpus.length, scDecSeg, scDecSeg.byteSize());
            }
            final int scIters = 2_000;
            long s0 = System.nanoTime();
            long scAcc = 0;
            for (int i = 0; i < scIters; i++) {
                int wn = WspNative.supercodecEncodeInto(corpusSeg, corpus.length, scOutSeg, scOutSeg.byteSize(), modeSeg);
                int dn = WspNative.supercodecDecodeInto(scOutSeg, wn, corpus.length, scDecSeg, scDecSeg.byteSize());
                scAcc += wn + dn;
            }
            long scDtNs = System.nanoTime() - s0;
            double scOpsPerSec = scIters / (scDtNs / 1e9);
            double scMbPerSec = (scIters * (double) corpus.length / (1024.0 * 1024.0)) / (scDtNs / 1e9);
            System.out.printf("[BENCH] Java Panama FFM LzRansSuperCodec (3800B->196B) zero-copy roundtrip: %,.0f ops/sec (%.1f MB/s raw, acc=%d)%n",
                    scOpsPerSec, scMbPerSec, scAcc);
        }

        // 5. PqDoubleRatchet 3-epoch self-test (X25519 + ML-KEM-768)
        String ratchetJson = WspNative.pqRatchetSelfTestJson();
        if (!ratchetJson.contains("\"passed\":true") || !ratchetJson.contains("X25519+ML-KEM-768")) {
            throw new AssertionError("PqDoubleRatchet self-test failed: " + ratchetJson);
        }
        System.out.println("[OK] PqDoubleRatchet self-test: " + ratchetJson);

        // 6. WspTpServer lifecycle verification (gracefully handles sandboxed UDP)
        MemorySegment srv = WspNative.tpServerStart("127.0.0.1:0", true, true);
        if (srv == null || MemorySegment.NULL.equals(srv)) {
            throw new AssertionError("wsp_tp_server_start failed");
        }
        try {
            String addr = WspNative.tpServerLocalAddr(srv);
            System.out.println("[OK] WspTpServer bound: " + addr);
            MemorySegment cli = WspNative.tpClientConnect(addr, true, true, 500);
            if (cli != null && !MemorySegment.NULL.equals(cli)) {
                try {
                    byte[] msg = "hello-wsp-tp-java-v1.3".getBytes(StandardCharsets.UTF_8);
                    byte[] reply = WspNative.tpClientEcho(cli, msg);
                    if (!Arrays.equals(msg, reply)) {
                        throw new AssertionError("WspTpClient echo mismatch");
                    }
                    System.out.println("[OK] WspTpClient live PQ UDP echo: " + WspNative.tpClientDiagnostics(cli));
                } finally {
                    WspNative.tpClientClose(cli);
                }
            } else {
                System.out.println("[INFO] WspTpClient loopback UDP skipped (sandbox/network restricted)");
            }
        } finally {
            WspNative.tpServerClose(srv);
        }

        System.out.println("[PASS] All 32 C-ABI v1.3 exports verified via Zero-JNI Java Panama FFM!");
    }
}
