/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for {@link AbstractProtocol.ConnectionHandler}.
 * <p>
 * The tests in this class target CVE-2021-43980 (a processor is recycled
 * while it is still being used). The connection handler has to take complete
 * ownership of the processor while it is processing so that a concurrent
 * {@link AbstractProtocol.ConnectionHandler#release(SocketWrapperBase)} - the
 * endpoint closing the connection from another thread - cannot recycle it. If
 * it could, the processor would be added to the pool of recycled processors
 * twice and two connections could end up sharing it, with responses (or part
 * responses) going to the wrong client.
 */
public class TestAbstractProtocol {

    /**
     * {@link SocketWrapperBase#takeCurrentProcessor()} returns the current
     * processor and clears it.
     */
    @Test
    public void testTakeCurrentProcessor() throws Exception {
        TesterSocketWrapper wrapper = new TesterSocketWrapper(new NioEndpoint());
        Object processor = new Object();

        Assert.assertNull(wrapper.takeCurrentProcessor());

        wrapper.setCurrentProcessor(processor);
        Assert.assertSame(processor, wrapper.getCurrentProcessor());
        Assert.assertSame(processor, wrapper.takeCurrentProcessor());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertNull(wrapper.takeCurrentProcessor());
    }


    /**
     * Only one of several threads racing to take the current processor may
     * obtain it. This is what stops two threads recycling the same processor.
     */
    @Test
    public void testTakeCurrentProcessorIsAtomic() throws Exception {
        int threadCount = 8;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        try {
            for (int round = 0; round < 50; round++) {
                TesterSocketWrapper wrapper = new TesterSocketWrapper(new NioEndpoint());
                Object processor = new Object();
                wrapper.setCurrentProcessor(processor);

                CyclicBarrier barrier = new CyclicBarrier(threadCount);
                List<Future<Object>> results = new ArrayList<>();
                for (int i = 0; i < threadCount; i++) {
                    results.add(executor.submit(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        return wrapper.takeCurrentProcessor();
                    }));
                }
                int taken = 0;
                for (Future<Object> result : results) {
                    Object value = result.get(10, TimeUnit.SECONDS);
                    if (value != null) {
                        Assert.assertSame(processor, value);
                        taken++;
                    }
                }
                Assert.assertEquals("The processor must be taken by exactly one thread", 1, taken);
                Assert.assertNull(wrapper.getCurrentProcessor());
            }
        } finally {
            executor.shutdownNow();
        }
    }


    /**
     * While the handler is processing an event the processor belongs to the
     * handler: it is not associated with the wrapper. Afterwards it is either
     * associated with the wrapper again (the connection continues to need it)
     * or it has been released exactly once.
     */
    @Test
    public void testProcessorOwnershipDuringAndAfterProcessing() throws Exception {
        // LONG: processor stays associated with the wrapper
        TesterRecyclableProcessor longProcessor = new TesterRecyclableProcessor(SocketState.LONG);
        TesterSocketWrapper wrapper = doProcess(longProcessor);
        Assert.assertNull("The wrapper must not be associated with the processor while it is processing",
                longProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertSame(longProcessor, wrapper.getCurrentProcessor());
        Assert.assertEquals(0, longProcessor.getRecycleCount());

        // OPEN: processor released and no longer associated with the wrapper
        TesterRecyclableProcessor openProcessor = new TesterRecyclableProcessor(SocketState.OPEN);
        wrapper = doProcess(openProcessor);
        Assert.assertNull(openProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertEquals(1, openProcessor.getRecycleCount());

        // CLOSED: processor released and no longer associated with the wrapper
        TesterRecyclableProcessor closedProcessor = new TesterRecyclableProcessor(SocketState.CLOSED);
        wrapper = doProcess(closedProcessor);
        Assert.assertNull(closedProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
    }


    private static TesterSocketWrapper doProcess(TesterRecyclableProcessor processor)
            throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        Deque<Processor> processors = new ArrayDeque<>();
        processors.add(processor);
        protocol.setProcessorFactory(processors::remove);

        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        Assert.assertEquals(processor.getResult(), handler.process(wrapper, SocketEvent.OPEN_READ));
        return wrapper;
    }


    /**
     * The endpoint releasing a connection (e.g. because it was closed by the
     * client) from another thread while the connection is being processed must
     * not recycle the processor that is in use. If it did, the processor could
     * be handed to a second connection while the first is still using it, with
     * responses (or part responses) going to the wrong client (CVE-2021-43980).
     */
    @Test
    public void testConcurrentReleaseDoesNotRecycleProcessorInUse() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);

        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());

        TesterRecyclableProcessor inUse = new TesterRecyclableProcessor(SocketState.LONG);
        TesterRecyclableProcessor spare = new TesterRecyclableProcessor(SocketState.LONG);
        Deque<Processor> processors = new ArrayDeque<>();
        processors.add(inUse);
        processors.add(spare);
        protocol.setProcessorFactory(processors::remove);

        // While 'inUse' is processing, another thread (e.g. the poller handling
        // a closed connection) releases the wrapper.
        inUse.setWhileProcessing(() -> {
            Thread other = new Thread(() -> handler.release(wrapper));
            other.start();
            try {
                other.join(10000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            inUse.recycleCountAfterConcurrentRelease = inUse.getRecycleCount();
        });

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals("The processor was recycled while it was still in use",
                0, inUse.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(0, inUse.getRecycleCount());
        Assert.assertSame(inUse, wrapper.getCurrentProcessor());

        // A second connection must not be given the processor that is in use
        Assert.assertEquals(SocketState.LONG, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, inUse.getProcessCount());
        Assert.assertSame(wrapper, inUse.getLastWrapper());
        Assert.assertEquals(1, spare.getProcessCount());
        Assert.assertSame(otherWrapper, spare.getLastWrapper());
    }


    /**
     * CVE-2021-43980: while a container thread is using a connection's
     * Processor, the endpoint closes that connection on another thread (e.g. the
     * Poller after a timeout or an error), which releases the Processor
     * associated with the connection. The container thread then releases the
     * same Processor when it finishes, so the Processor is added to the pool of
     * recycled processors twice and two connections end up sharing it.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentClose() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper closedByEndpoint = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint) {
            @Override
            protected Processor createProcessor() {
                return new TesterKeepAliveProcessor(closedByEndpoint);
            }
        };
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        // Closing a socket wrapper releases its Processor via the handler
        endpoint.setHandler(handler);

        Assert.assertEquals(SocketState.OPEN,
                handler.process(closedByEndpoint, SocketEvent.OPEN_READ));

        // Two new connections, both part way through a request
        TesterSocketWrapper wrapperA = new TesterSocketWrapper(endpoint);
        TesterSocketWrapper wrapperB = new TesterSocketWrapper(endpoint);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperA, SocketEvent.OPEN_READ));
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperB, SocketEvent.OPEN_READ));

        Assert.assertNotNull(wrapperA.getCurrentProcessor());
        Assert.assertNotNull(wrapperB.getCurrentProcessor());
        Assert.assertNotSame("Two connections are sharing the same Processor (CVE-2021-43980)",
                wrapperA.getCurrentProcessor(), wrapperB.getCurrentProcessor());
    }


    /**
     * Releasing a connection recycles the processor associated with it exactly
     * once however many times the endpoint calls release.
     */
    @Test
    public void testReleaseWrapperRecyclesProcessorOnce() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());

        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        wrapper.setCurrentProcessor(processor);

        handler.release(wrapper);
        handler.release(wrapper);

        Assert.assertEquals(1, processor.getRecycleCount());
        Assert.assertNull(wrapper.getCurrentProcessor());
    }


    /**
     * A timeout event that turns out not to be required is a NO-OP. It must
     * leave the processor associated with the connection so that the next
     * event for the connection is processed by the same processor.
     */
    @Test
    public void testNoOpTimeoutKeepsProcessorAssociatedWithWrapper() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());

        // Neither async nor an upgrade so a timeout is not required
        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        wrapper.setCurrentProcessor(processor);

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));

        Assert.assertEquals(0, processor.getProcessCount());
        Assert.assertEquals(0, processor.getRecycleCount());
        Assert.assertSame(processor, wrapper.getCurrentProcessor());
    }


    /**
     * Direct HTTP/2 connection ({@code upgradeToken == null}) when no h2c
     * upgrade protocol is available: the connection is closed and the HTTP/1.1
     * processor, which the handler owns, must be released (recycled) rather
     * than being dropped.
     */
    @Test
    public void testDirectHttp2WithoutH2cReleasesProcessor() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(protocol.getTesterEndpoint());

        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.UPGRADING);
        processor.setResultForSubsequentCalls(SocketState.CLOSED);
        Deque<Processor> processors = new ArrayDeque<>();
        processors.add(processor);
        protocol.setProcessorFactory(processors::remove);

        Assert.assertEquals(SocketState.CLOSED, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals("The HTTP/1.1 processor was not released", 1, processor.getRecycleCount());
        Assert.assertNull(wrapper.getCurrentProcessor());

        // The released processor is available to serve another connection (no
        // new processor is created: the factory is empty)
        Assert.assertEquals(SocketState.CLOSED, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertSame(otherWrapper, processor.getLastWrapper());
        Assert.assertEquals(2, processor.getRecycleCount());
    }


    /**
     * An HTTP/1.1 processor that reports what it sees of its wrapper while it
     * is processing and counts how often it is recycled.
     */
    private static class TesterRecyclableProcessor implements Processor {

        private final SocketState result;
        private SocketState resultForSubsequentCalls;
        private Runnable whileProcessing = null;
        private int processCount = 0;
        private int recycleCount = 0;
        private SocketWrapperBase<?> lastWrapper = null;
        private Object currentProcessorSeenWhileProcessing = null;
        volatile int recycleCountAfterConcurrentRelease = -1;

        TesterRecyclableProcessor(SocketState result) {
            this.result = result;
            this.resultForSubsequentCalls = result;
        }

        SocketState getResult() {
            return result;
        }

        void setResultForSubsequentCalls(SocketState resultForSubsequentCalls) {
            this.resultForSubsequentCalls = resultForSubsequentCalls;
        }

        void setWhileProcessing(Runnable whileProcessing) {
            this.whileProcessing = whileProcessing;
        }

        int getProcessCount() {
            return processCount;
        }

        int getRecycleCount() {
            return recycleCount;
        }

        SocketWrapperBase<?> getLastWrapper() {
            return lastWrapper;
        }

        Object getCurrentProcessorSeenWhileProcessing() {
            return currentProcessorSeenWhileProcessing;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            processCount++;
            lastWrapper = socketWrapper;
            currentProcessorSeenWhileProcessing = socketWrapper.getCurrentProcessor();
            if (whileProcessing != null) {
                whileProcessing.run();
            }
            return processCount == 1 ? result : resultForSubsequentCalls;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            // Direct HTTP/2 connection
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return ByteBuffer.allocate(0);
        }

        @Override
        public void recycle() {
            recycleCount++;
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Stands in for {@code Http11Processor} for
     * {@link #testProcessorNotSharedAfterConcurrentClose()}. For one connection
     * the endpoint closes the socket while the request is being processed and
     * the request then completes (keep-alive). Any other connection is left part
     * way through a request so it keeps its Processor.
     */
    private static class TesterKeepAliveProcessor implements Processor {

        private final SocketWrapperBase<?> closeDuringProcessing;

        TesterKeepAliveProcessor(SocketWrapperBase<?> closeDuringProcessing) {
            this.closeDuringProcessing = closeDuringProcessing;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            if (socketWrapper == closeDuringProcessing) {
                // In the real server this happens on another thread (e.g. the
                // Poller) while this thread is still using this Processor.
                socketWrapper.close();
                return SocketState.OPEN;
            }
            return SocketState.LONG;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public void recycle() {
            // NO-OP
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Minimal {@link AbstractProtocol} that lets the test control the
     * processors the connection handler creates. No upgrade protocols are
     * available.
     */
    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        private final NioEndpoint testerEndpoint;
        private Supplier<Processor> processorFactory = null;

        TesterProtocol() {
            this(new NioEndpoint());
        }

        TesterProtocol(NioEndpoint endpoint) {
            super(endpoint);
            this.testerEndpoint = endpoint;
        }

        NioEndpoint getTesterEndpoint() {
            return testerEndpoint;
        }

        /**
         * Supplies the processors returned by {@link #createProcessor()}. If
         * not set, creating a processor is a test failure.
         */
        void setProcessorFactory(Supplier<Processor> processorFactory) {
            this.processorFactory = processorFactory;
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            return null;
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            throw new IllegalStateException("An upgrade processor should not be required");
        }

        @Override
        protected Processor createProcessor() {
            if (processorFactory == null) {
                throw new IllegalStateException("A new processor should not be required");
            }
            return processorFactory.get();
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} that provides a real
     * {@link SocketBufferHandler} so that {@code unRead()} behaves as it does on
     * a live connection.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        TesterSocketWrapper(NioEndpoint endpoint) {
            super(null, endpoint);
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return populateReadBuffer(b, off, len);
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return populateReadBuffer(to);
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return !socketBufferHandler.isReadBufferEmpty();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard
            from.position(from.limit());
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport() {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
