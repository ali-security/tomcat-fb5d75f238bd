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
package org.apache.coyote.ajp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.Arrays;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.AbstractProcessor;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/*
 * Data left in the non-blocking write buffers at the end of a large
 * non-blocking write must be written before any AJP message that the processor
 * writes with a blocking write. Otherwise the response body is split around
 * that message and part of it ends up after the end of the response, where it
 * is read as part of the response to the next request on the connection.
 */
public class TestAjpProcessorNonBlockingWrite {

    private static final int WRITE_BUFFER_SIZE = 8 * 1024;
    private static final int BODY_SIZE = 4 * WRITE_BUFFER_SIZE;

    private static final byte[] END_MESSAGE =
            new byte[] { 0x41, 0x42, 0x00, 0x02, Constants.JK_AJP13_END_RESPONSE, 0x01 };
    private static final byte[] FLUSH_MESSAGE =
            new byte[] { 0x41, 0x42, 0x00, 0x04, Constants.JK_AJP13_SEND_BODY_CHUNK, 0x00, 0x00, 0x00 };


    @Test
    public void testEndMessageAfterNonBlockingWrite() throws Exception {
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper();
        AjpProcessor processor = createProcessor(socketWrapper, false);

        byte[] body = writeNonBlocking(socketWrapper);

        processor.finishResponse();

        assertBodyThenMessage(socketWrapper.getWritten(), body, END_MESSAGE);
    }


    @Test
    public void testFlushMessageAfterNonBlockingWrite() throws Exception {
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper();
        AjpProcessor processor = createProcessor(socketWrapper, true);

        byte[] body = writeNonBlocking(socketWrapper);

        processor.flush();

        assertBodyThenMessage(socketWrapper.getWritten(), body, FLUSH_MESSAGE);
    }


    private static AjpProcessor createProcessor(TesterSocketWrapper socketWrapper, boolean ajpFlush)
            throws Exception {
        AjpNioProtocol protocol = new AjpNioProtocol();
        protocol.setAjpFlush(ajpFlush);
        AjpProcessor processor = new AjpProcessor(protocol, null);
        // setSocketWrapper() is not visible from this package
        Method setSocketWrapper =
                AbstractProcessor.class.getDeclaredMethod("setSocketWrapper", SocketWrapperBase.class);
        setSocketWrapper.setAccessible(true);
        setSocketWrapper.invoke(processor, socketWrapper);
        return processor;
    }


    private static byte[] writeNonBlocking(TesterSocketWrapper socketWrapper) throws IOException {
        byte[] body = new byte[BODY_SIZE];
        Arrays.fill(body, (byte) 'z');
        // The socket accepts no data so the non-blocking write has to buffer
        // the response body
        socketWrapper.write(false, body, 0, body.length);
        Assert.assertEquals(0, socketWrapper.getWritten().length);
        Assert.assertTrue(socketWrapper.hasDataToWrite());
        // From now on the socket accepts data again
        socketWrapper.setAcceptNonBlockingWrites(true);
        return body;
    }


    private static void assertBodyThenMessage(byte[] written, byte[] body, byte[] message) {
        Assert.assertEquals(body.length + message.length, written.length);
        for (int i = 0; i < body.length; i++) {
            if (written[i] != body[i]) {
                Assert.fail("The response body was split by an AJP message at offset [" + i + "]");
            }
        }
        Assert.assertArrayEquals(message, Arrays.copyOfRange(written, body.length, written.length));
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final ByteArrayOutputStream written = new ByteArrayOutputStream();
        private boolean acceptNonBlockingWrites = false;

        TesterSocketWrapper() {
            super(null, new NioEndpoint());
            socketBufferHandler = new SocketBufferHandler(WRITE_BUFFER_SIZE, WRITE_BUFFER_SIZE, false);
        }

        void setAcceptNonBlockingWrites(boolean acceptNonBlockingWrites) {
            this.acceptNonBlockingWrites = acceptNonBlockingWrites;
        }

        byte[] getWritten() {
            return written.toByteArray();
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            if (!block && !acceptNonBlockingWrites) {
                // Simulate a socket that cannot accept any more data
                return;
            }
            byte[] data = new byte[from.remaining()];
            from.get(data);
            written.write(data);
        }

        @Override
        protected void populateRemoteHost() {
        }

        @Override
        protected void populateRemoteAddr() {
        }

        @Override
        protected void populateRemotePort() {
        }

        @Override
        protected void populateLocalName() {
        }

        @Override
        protected void populateLocalAddr() {
        }

        @Override
        protected void populateLocalPort() {
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return -1;
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return -1;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
        }

        @Override
        protected void doClose() {
        }

        @Override
        public void registerReadInterest() {
        }

        @Override
        public void registerWriteInterest() {
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return null;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
        }

        @Override
        public SSLSupport getSslSupport() {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers, int offset,
                int length, BlockingMode block, long timeout, TimeUnit unit, A attachment,
                CompletionCheck check, CompletionHandler<Long, ? super A> handler, Semaphore semaphore,
                VectoredIOCompletionHandler<A> completion) {
            return null;
        }
    }
}
