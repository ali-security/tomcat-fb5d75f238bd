/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http2.HpackDecoder.HeaderEmitter;

/**
 * Tests for {@link Http2Parser}.
 */
public class TestHttp2Parser {

    private static final byte FRAME_TYPE_HEADERS = 0x01;
    private static final byte FRAME_TYPE_CONTINUATION = 0x09;
    private static final int FLAG_END_HEADERS = 0x04;

    /**
     * An HPACK field truncated at the end of a header block is a decoding error that RFC 9113, section 4.3 requires to
     * be treated as a connection error of type COMPRESSION_ERROR. That has to take priority over a stream error
     * recorded while the block was decoded (e.g. a header limit), otherwise the connection, whose HPACK state can no
     * longer be trusted, remains in use and the undecoded bytes are decoded as part of the next header block.
     */
    @Test
    public void testTruncatedFieldIsConnectionErrorDespiteStreamError() throws Exception {
        byte[] block1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"),
                truncatedField());

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(
                frame(3, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block1)), output);

        // The block would also fail validation after its decoded part has been emitted
        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        assertCompressionError(parser);
        // The failed block must not have been completed
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    /**
     * As {@link #testTruncatedFieldIsConnectionErrorDespiteStreamError()}, but the block ends with a CONTINUATION
     * frame.
     */
    @Test
    public void testTruncatedFieldIsConnectionErrorDespiteStreamErrorWithContinuation() throws Exception {
        byte[] block1Part1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"));
        byte[] block1Part2 = truncatedField();

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, 0x00, block1Part1),
                frame(3, FRAME_TYPE_CONTINUATION, FLAG_END_HEADERS, block1Part2))), output);

        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        // The headers are validated at the end of each frame so the stream error is reported at the end of the
        // HEADERS frame without END_HEADERS
        assertStreamError(parser, 3, Http2Error.ENHANCE_YOUR_CALM);
        // The CONTINUATION frame with END_HEADERS is a decoding error, even with a stream error recorded
        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        assertCompressionError(parser);
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    /**
     * A truncated field without any recorded stream error is a connection error too.
     */
    @Test
    public void testTruncatedFieldIsConnectionError() throws Exception {
        byte[] block1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"),
                truncatedField());

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(
                frame(3, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block1)), output);

        assertCompressionError(parser);
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    /**
     * A stream error for a completely decoded block abandons that block only. The next block on the connection is
     * decoded on its own.
     */
    @Test
    public void testStreamErrorDoesNotAffectNextHeaderBlock() throws Exception {
        byte[] block1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"));
        byte[] block2 = validBlock();

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block1),
                frame(5, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block2))), output);

        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        try {
            parser.readFrame(true);
            Assert.fail("Expected a StreamException for the first header block");
        } catch (StreamException expected) {
            // expected
        }
        Assert.assertTrue(output.headersEndCalls.isEmpty());

        output.emitter.emitted.clear();
        Assert.assertTrue(parser.readFrame(true));
        Assert.assertEquals(Arrays.asList(Integer.valueOf(5)), output.headersEndCalls);
        Assert.assertEquals(validBlockHeaders(), output.emitter.emitted);
    }

    /**
     * A header limit exceeded in a HEADERS frame that does not end the header block must be reported at the end of
     * that frame rather than once the complete header block has been received.
     */
    @Test
    public void testHeaderLimitReportedAtEndOfHeadersFrame() throws Exception {
        byte[] block1Part1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"));
        byte[] block1Part2 = literal("x-test", "value");

        StubOutput output = new StubOutput();
        output.hpackDecoder.setMaxHeaderCount(2);
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, 0x00, block1Part1),
                frame(3, FRAME_TYPE_CONTINUATION, FLAG_END_HEADERS, block1Part2))), output);

        assertStreamError(parser, 3, Http2Error.ENHANCE_YOUR_CALM);
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    /**
     * As {@link #testHeaderLimitReportedAtEndOfHeadersFrame()}, but the limit is exceeded in a CONTINUATION frame that
     * does not end the header block.
     */
    @Test
    public void testHeaderLimitReportedAtEndOfContinuationFrame() throws Exception {
        byte[] block1Part1 = literal(":method", "POST");
        byte[] block1Part2 = concat(
                literal(":scheme", "http"),
                literal(":path", "/three"),
                literal(":authority", "localhost"));
        byte[] block1Part3 = literal("x-test", "value");

        StubOutput output = new StubOutput();
        output.hpackDecoder.setMaxHeaderCount(2);
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, 0x00, block1Part1),
                frame(3, FRAME_TYPE_CONTINUATION, 0x00, block1Part2),
                frame(3, FRAME_TYPE_CONTINUATION, FLAG_END_HEADERS, block1Part3))), output);

        Assert.assertTrue(parser.readFrame(true));
        assertStreamError(parser, 3, Http2Error.ENHANCE_YOUR_CALM);
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    /**
     * Once a stream error has been reported for a frame that does not end the header block, the rest of the block
     * must still be decoded. That keeps the HPACK state in sync and ensures that a field split across frames is not
     * left behind to be decoded as part of the next header block.
     */
    @Test
    public void testRestOfBlockDecodedAfterEarlyStreamError() throws Exception {
        byte[] block1Part1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                fieldStart());
        byte[] block1Part2 = fieldEnd();
        byte[] block2 = validBlock();

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, 0x00, block1Part1),
                frame(3, FRAME_TYPE_CONTINUATION, FLAG_END_HEADERS, block1Part2),
                frame(5, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block2))), output);

        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        assertStreamError(parser, 3, Http2Error.ENHANCE_YOUR_CALM);
        // Swallow the rest of the block, as Stream.validateHeaders() does
        output.hpackDecoder.setHeaderEmitter(new HeaderSink());

        // The CONTINUATION frame is still expected and completes the abandoned block
        Assert.assertTrue(parser.readFrame(true));

        // The next block is decoded on its own
        output.emitter.emitted.clear();
        Assert.assertTrue(parser.readFrame(true));
        Assert.assertEquals(Arrays.asList(Integer.valueOf(3), Integer.valueOf(5)), output.headersEndCalls);
        Assert.assertEquals(validBlockHeaders(), output.emitter.emitted);
    }

    /**
     * Once a stream error has been reported for a frame that does not end the header block, a new header block must
     * not be started until the abandoned block has been completed. Otherwise the undecoded bytes of a field split
     * across frames would be decoded as part of the new header block.
     */
    @Test
    public void testNewBlockRejectedAfterEarlyStreamError() throws Exception {
        byte[] block1Part1 = concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/three"),
                fieldStart());
        byte[] block2 = validBlock();

        StubOutput output = new StubOutput();
        Http2Parser parser = new Http2Parser("-1", new StubInput(concat(
                frame(3, FRAME_TYPE_HEADERS, 0x00, block1Part1),
                frame(5, FRAME_TYPE_HEADERS, FLAG_END_HEADERS, block2))), output);

        output.emitter.setHeaderException(
                new StreamException("Simulated header error", Http2Error.ENHANCE_YOUR_CALM, 3));
        assertStreamError(parser, 3, Http2Error.ENHANCE_YOUR_CALM);

        output.emitter.emitted.clear();
        try {
            parser.readFrame(true);
            Assert.fail("Expected a ConnectionException");
        } catch (ConnectionException ce) {
            Assert.assertEquals(Http2Error.COMPRESSION_ERROR, ce.getError());
        }
        // Nothing from the new block may have been decoded
        Assert.assertTrue(output.emitter.emitted.isEmpty());
        Assert.assertTrue(output.headersEndCalls.isEmpty());
    }

    private static void assertCompressionError(Http2Parser parser) throws Exception {
        try {
            parser.readFrame(true);
            Assert.fail("Expected a ConnectionException");
        } catch (ConnectionException ce) {
            Assert.assertEquals(Http2Error.COMPRESSION_ERROR, ce.getError());
        }
    }

    private static void assertStreamError(Http2Parser parser, int streamId, Http2Error error) throws Exception {
        try {
            parser.readFrame(true);
            Assert.fail("Expected a StreamException");
        } catch (StreamException se) {
            Assert.assertEquals(streamId, se.getStreamId());
            Assert.assertEquals(error, se.getError());
        }
    }

    private static byte[] validBlock() {
        return concat(
                literal(":method", "POST"),
                literal(":scheme", "http"),
                literal(":path", "/two"),
                literal(":authority", "localhost"));
    }

    private static List<List<String>> validBlockHeaders() {
        return Arrays.asList(
                Arrays.asList(":method", "POST"),
                Arrays.asList(":scheme", "http"),
                Arrays.asList(":path", "/two"),
                Arrays.asList(":authority", "localhost"));
    }

    /**
     * An HPACK literal header field that is truncated at the end of a header block: the name
     * length says 5 bytes but only 2 follow, so the field cannot be decoded and the bytes are
     * left in the parser's header read buffer.
     */
    private static byte[] truncatedField() {
        return new byte[] { 0x40, 0x05, 'a', 'b' };
    }

    /**
     * The start of an HPACK literal header field, never indexed, new name, no Huffman coding: the
     * complete name but not the value. {@link #fieldEnd()} completes it.
     */
    private static byte[] fieldStart() {
        return new byte[] { 0x10, 0x03, 'x', '-', 'a' };
    }

    /**
     * The value that completes the field started by {@link #fieldStart()}.
     */
    private static byte[] fieldEnd() {
        return new byte[] { 0x01, 'b' };
    }

    /**
     * HEADERS or CONTINUATION frame with the given flags and no padding or priority data.
     */
    private static byte[] frame(int streamId, byte frameType, int flags, byte[] payload) {
        ByteBuffer frameHeader = ByteBuffer.allocate(9);
        frameHeader.put((byte) ((payload.length >>> 16) & 0xFF));
        frameHeader.put((byte) ((payload.length >>> 8) & 0xFF));
        frameHeader.put((byte) (payload.length & 0xFF));
        frameHeader.put(frameType);
        frameHeader.put((byte) flags);
        frameHeader.putInt(streamId);
        return concat(frameHeader.array(), payload);
    }

    /**
     * HPACK literal header field, never indexed, new name, no Huffman coding.
     */
    private static byte[] literal(String name, String value) {
        byte[] nameBytes = name.getBytes(StandardCharsets.ISO_8859_1);
        byte[] valueBytes = value.getBytes(StandardCharsets.ISO_8859_1);
        ByteBuffer buffer = ByteBuffer.allocate(3 + nameBytes.length + valueBytes.length);
        buffer.put((byte) 0x00);
        buffer.put((byte) nameBytes.length);
        buffer.put(nameBytes);
        buffer.put((byte) valueBytes.length);
        buffer.put(valueBytes);
        return buffer.array();
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        ByteArrayOutputStream result = new ByteArrayOutputStream(length);
        for (byte[] part : parts) {
            result.write(part, 0, part.length);
        }
        return result.toByteArray();
    }

    private static class StubInput implements Http2Parser.Input {
        private final byte[] data;
        private int position;

        StubInput(byte[] data) {
            this.data = data;
        }

        @Override
        public boolean fill(boolean block, byte[] target, int offset, int length) {
            int available = data.length - position;
            if (available <= 0) {
                return false;
            }
            int toCopy = Math.min(length, available);
            System.arraycopy(data, position, target, offset, toCopy);
            position += toCopy;
            return true;
        }

        @Override
        public int getMaxFrameSize() {
            return 16384;
        }
    }

    private static class StubOutput implements Http2Parser.Output {
        private final HpackDecoder hpackDecoder = new HpackDecoder();
        private final StubHeaderEmitter emitter = new StubHeaderEmitter();
        private final List<Integer> headersEndCalls = new ArrayList<>();

        @Override
        public HpackDecoder getHpackDecoder() {
            return hpackDecoder;
        }

        @Override
        public ByteBuffer startRequestBodyFrame(int streamId, int payloadSize, boolean endOfStream) {
            return null;
        }

        @Override
        public void endRequestBodyFrame(int streamId, int dataLength) {
        }

        @Override
        public void receivedEndOfStream(int streamId) {
        }

        @Override
        public void onSwallowedDataFramePayload(int streamId, int swallowedDataBytesCount) {
        }

        @Override
        public void headersStart(int streamId, boolean headersEndStream) {
            // Each new header block binds the emitter, as Http2UpgradeHandler.headersStart() does
            hpackDecoder.setHeaderEmitter(emitter);
        }

        @Override
        public void headersContinue(int payloadSize, boolean endOfHeaders) {
        }

        @Override
        public void headersEnd(int streamId) {
            headersEndCalls.add(Integer.valueOf(streamId));
        }

        @Override
        public void reprioritise(int streamId, int parentStreamId, boolean exclusive, int weight) {
        }

        @Override
        public void reset(int streamId, long errorCode) {
        }

        @Override
        public void setting(Setting setting, long value) {
        }

        @Override
        public void settingsEnd(boolean ack) {
        }

        @Override
        public void pingReceive(byte[] payload, boolean ack) {
        }

        @Override
        public void goaway(int lastStreamId, long errorCode, String debugData) {
        }

        @Override
        public void incrementWindowSize(int streamId, int increment) {
        }

        @Override
        public void onSwallowedUnknownFrame(int streamId, int frameTypeId, int flags, int size) {
        }
    }

    private static class StubHeaderEmitter implements HeaderEmitter {
        private final List<List<String>> emitted = new ArrayList<>();
        private StreamException headerException;

        @Override
        public void emitHeader(String name, String value) {
            emitted.add(Arrays.asList(name, value));
        }

        @Override
        public void setHeaderException(StreamException streamException) {
            headerException = streamException;
        }

        @Override
        public void validateHeaders() throws StreamException {
            StreamException exception = headerException;
            headerException = null;
            if (exception != null) {
                throw exception;
            }
        }
    }
}
