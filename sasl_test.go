package zk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A scripted in-memory SASL client, mirroring the GSSAPI and Digest-MD5
// shapes the real mechanisms produce.
type fakeSaslClient struct {
	start     []byte
	startErr  error
	temporary bool
	complete  bool
	calls     int
	onNext    func(challenge []byte, calls int) ([]byte, error)
}

func (f *fakeSaslClient) Start() ([]byte, error) {
	f.calls++
	return f.start, f.startErr
}

func (f *fakeSaslClient) Temporary() bool { return f.temporary }

func (f *fakeSaslClient) Next(challenge []byte) ([]byte, error) {
	f.calls++
	if f.onNext != nil {
		return f.onNext(challenge, f.calls)
	}
	f.complete = true
	return nil, nil
}

func (f *fakeSaslClient) Complete() bool { return f.complete }

// saslStep is one scripted server reply for one client request.
type saslStep struct {
	errCode ErrCode // errOk or a failure code put into the reply header
	token   []byte  // nil = the final null-token packet
}

// fakeServer implements the ConnectRequest/ConnectResponse handshake plus a
// scripted SASL exchange (and, optionally, one getChildren2 reply). All
// observations are mutex-protected: the server goroutine writes them while
// the test goroutine reads, and a network round trip carries no
// happens-before edge.
type fakeServer struct {
	listener   net.Listener
	mu         sync.Mutex
	saslSteps  []saslStep
	saslSeen   [][]byte      // tokens received from the client
	children   []string      // non-nil: serve one getChildren2 with this list
	dials      int           // connections accepted
	holdReply  chan struct{} // when non-nil, saslExchange waits before replying
	gotRequest chan struct{} // buffered signal: a SASL request was received
	failOnStep int           // -1 or the step index to close the connection before
	failOnce   bool          // clear failOnStep after the first connection attempt
	badXidOn   int           // -1 or the step index whose reply carries a wrong xid
	badXidOnce bool          // clear badXidOn after the first connection attempt
}

func newFakeServer(t *testing.T, steps []saslStep) *fakeServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &fakeServer{listener: listener, saslSteps: steps, failOnStep: -1, badXidOn: -1}
	go server.serve()
	t.Cleanup(func() { listener.Close() })
	return server
}

func (s *fakeServer) addr() string { return s.listener.Addr().String() }

func (s *fakeServer) dialCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials
}

func (s *fakeServer) seenTokens() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.saslSeen...)
}

func (s *fakeServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.dials++
		s.mu.Unlock()
		go s.handle(conn)
	}
}

// reportReadError surfaces unexpected read failures from server goroutines
// while ignoring the intentional pipe closes of teardown.
func reportReadError(t *testing.T, err error) {
	if err == nil {
		return
	}
	// net.Pipe teardown intentionally closes the pipe; the helpers here
	// only ever produce these two errors on such a close. (net.ErrClosed
	// is Go 1.16+ and is not needed for net.Pipe.)
	if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) {
		return
	}
	t.Errorf("read request: %v", err)
}

func readPacket(conn net.Conn) ([]byte, error) {
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}
	blen := int(binary.BigEndian.Uint32(lenBuf))
	body := make([]byte, blen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

func (s *fakeServer) handle(conn net.Conn) {
	defer conn.Close()

	// Handshake: ConnectRequest -> ConnectResponse.
	reqBody, err := readPacket(conn)
	if err != nil {
		return
	}
	req := connectRequest{}
	if _, err := decodePacket(reqBody, &req); err != nil {
		return
	}
	resp := connectResponse{
		ProtocolVersion: protocolVersion,
		TimeOut:         int32(900 * time.Millisecond / time.Millisecond),
		SessionID:       42,
		Passwd:          make([]byte, 16),
	}
	if err := writeSized(conn, &resp); err != nil {
		return
	}

	s.mu.Lock()
	steps := append([]saslStep(nil), s.saslSteps...)
	failOnStep, badXidOn := s.failOnStep, s.badXidOn
	if s.failOnce {
		s.failOnStep = -1
		s.failOnce = false
	}
	if s.badXidOnce {
		s.badXidOn = -1
		s.badXidOnce = false
	}
	s.mu.Unlock()
	if len(steps) > 0 {
		if s.saslExchange(conn, steps, failOnStep, badXidOn) != nil {
			return
		}
	}
	s.mu.Lock()
	children := s.children
	s.mu.Unlock()
	if children != nil {
		if s.serveChildren(conn, children) != nil {
			return
		}
	}
	// Serve pings and closes so long-lived tests do not trip over timeouts.
	for {
		body, err := readPacket(conn)
		if err != nil {
			return
		}
		header := requestHeader{}
		if _, err := decodePacket(body[:8], &header); err != nil {
			return
		}
		if header.Opcode == opClose {
			return
		}
		if header.Opcode == opPing {
			if err := writeSizedWithHeader(conn, header.Xid, errOk, &pingResponse{}); err != nil {
				return
			}
		}
	}
}

func (s *fakeServer) saslExchange(conn net.Conn, steps []saslStep, failOnStep, badXidOn int) error {
	// The step index is local to this connection's goroutine: a concurrent
	// reconnect must not reset another exchange's progress.
	for index, step := range steps {
		if failOnStep == index {
			return fmt.Errorf("scripted drop before step %d", index)
		}

		body, err := readPacket(conn)
		if err != nil {
			return err
		}
		header := requestHeader{}
		if _, err := decodePacket(body[:8], &header); err != nil {
			return err
		}
		if header.Opcode != opSasl {
			return fmt.Errorf("expected sasl request, got opcode %d", header.Opcode)
		}
		token := getSaslRequest{}
		if _, err := decodePacket(body[8:], &token); err != nil {
			return err
		}
		s.mu.Lock()
		s.saslSeen = append(s.saslSeen, token.Token)
		s.mu.Unlock()

		if s.gotRequest != nil {
			select {
			case s.gotRequest <- struct{}{}:
			default:
			}
		}
		if s.holdReply != nil {
			select {
			case <-s.holdReply:
			case <-time.After(10 * time.Second):
			}
		}

		xid := header.Xid
		if badXidOn == index {
			xid = header.Xid + 100
		}
		if err := writeSizedWithHeader(conn, xid, step.errCode, &setSaslResponse{Token: step.token}); err != nil {
			return err
		}
		if step.errCode != errOk {
			return fmt.Errorf("scripted rejection")
		}
	}
	return nil
}

func (s *fakeServer) serveChildren(conn net.Conn, children []string) error {
	body, err := readPacket(conn)
	if err != nil {
		return err
	}
	header := requestHeader{}
	if _, err := decodePacket(body[:8], &header); err != nil {
		return err
	}
	if header.Opcode != opGetChildren2 {
		return fmt.Errorf("expected getChildren2, got opcode %d", header.Opcode)
	}
	return writeSizedWithHeader(conn, header.Xid, errOk, &getChildren2Response{Children: children})
}

// encodeRecord encodes one record into a freshly allocated buffer.
func encodeRecord(record interface{}) []byte {
	buf := make([]byte, 1024)
	n, err := encodePacket(buf, record)
	if err != nil {
		panic(err) // the scripted records always fit
	}
	return buf[:n]
}

// writeSized writes a length-prefixed record without a response header (the
// connect handshake).
func writeSized(conn net.Conn, record interface{}) error {
	payload := encodeRecord(record)
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
	copy(out[4:], payload)
	_, err := conn.Write(out)
	return err
}

// writeSizedWithHeader writes a length-prefixed responseHeader + record.
func writeSizedWithHeader(conn net.Conn, xid int32, errCode ErrCode, record interface{}) error {
	header := encodeRecord(&responseHeader{Xid: xid, Zxid: 0, Err: errCode})
	payload := encodeRecord(record)
	out := make([]byte, 4+len(header)+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(header)+len(payload)))
	copy(out[4:], header)
	copy(out[4+len(header):], payload)
	_, err := conn.Write(out)
	return err
}

func waitForState(t *testing.T, events <-chan Event, want State) Event {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatalf("event channel closed while waiting for %s", want)
			}
			if event.State == want {
				return event
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %s", want)
		}
	}
}

// waitEventsClosed waits for the Connect goroutine to close the event
// channel, which happens after loop returned — a deterministic signal that
// no further reconnect dial can happen.
func waitEventsClosed(t *testing.T, events <-chan Event) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for the event channel to close")
		}
	}
}

func connectTo(t *testing.T, server *fakeServer, options ...connOption) (*Conn, <-chan Event) {
	t.Helper()
	conn, events, err := Connect([]string{server.addr()}, 900*time.Millisecond, options...)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, events
}

type recordingHostProvider struct {
	server string
	conn   *Conn
	mu     sync.Mutex
	ready  []State
}

func (p *recordingHostProvider) Init([]string) error { return nil }
func (p *recordingHostProvider) Len() int            { return 1 }
func (p *recordingHostProvider) Next() (string, bool) {
	return p.server, false
}
func (p *recordingHostProvider) Connected() {
	p.mu.Lock()
	p.ready = append(p.ready, p.conn.State())
	p.mu.Unlock()
}
func (p *recordingHostProvider) readyStates() []State {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]State(nil), p.ready...)
}
func (p *recordingHostProvider) hasReadyState(want State) bool {
	for _, state := range p.readyStates() {
		if state == want {
			return true
		}
	}
	return false
}

// TestSASLAuthSuccess walks the GSSAPI shape: initial token, an empty token
// after the acceptor challenge, the security-layer answer, then the final
// null-token packet from the server.
func TestSASLAuthSuccess(t *testing.T) {
	client := &fakeSaslClient{start: []byte("ap-req")}
	var gotChallenges [][]byte
	client.onNext = func(challenge []byte, calls int) ([]byte, error) {
		gotChallenges = append(gotChallenges, challenge)
		switch len(gotChallenges) {
		case 1:
			return []byte{}, nil // RFC 2222 7.2.1: respond with no data
		case 2:
			client.complete = true // the security-layer answer completes the context
			return []byte("security-layer-answer"), nil
		default:
			t.Errorf("unexpected extra challenge: %q", challenge)
			return nil, fmt.Errorf("too many challenges")
		}
	}
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("acceptor-token")},
		{errCode: errOk, token: []byte("wrapped-proposal")},
		{errCode: errOk, token: nil},
	})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		return client, nil
	}))
	waitForState(t, events, StateHasSession)
	if got := conn.State(); got != StateHasSession {
		t.Fatalf("state after SASL: %s, want StateHasSession", got)
	}
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want 1", server.dialCount())
	}
	tokens := server.seenTokens()
	if len(tokens) != 3 {
		t.Fatalf("server saw %d sasl tokens, want 3: %q", len(tokens), tokens)
	}
	if string(tokens[0]) != "ap-req" {
		t.Errorf("token 1 = %q, want ap-req", tokens[0])
	}
	if tokens[1] == nil || len(tokens[1]) != 0 {
		t.Errorf("token 2 = %v, want a non-nil empty slice", tokens[1])
	}
	if string(tokens[2]) != "security-layer-answer" {
		t.Errorf("token 3 = %q, want security-layer-answer", tokens[2])
	}
	wantChallenges := []string{"acceptor-token", "wrapped-proposal"}
	if len(gotChallenges) != len(wantChallenges) {
		t.Fatalf("got %d challenges, want %d: %q", len(gotChallenges), len(wantChallenges), gotChallenges)
	}
	for i, want := range wantChallenges {
		if string(gotChallenges[i]) != want {
			t.Errorf("challenge %d = %q, want %q", i+1, gotChallenges[i], want)
		}
	}
}

// TestSASLRejectedIsTerminal: a server rejection (-115) must end in
// StateAuthFailed, flush pending work with ErrAuthFailed and never
// reconnect; operations submitted afterwards fail fast.
func TestSASLRejectedIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errAuthFailed, token: nil}})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	if _, _, err := conn.Children("/probe"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("Children after terminal SASL failure: %v, want ErrAuthFailed", err)
	}
	// Terminal failure: loop returned, so Connect closes the event channel.
	// Wait for that instead of sleeping, then assert no extra dial happened.
	waitEventsClosed(t, events)
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want exactly 1 (no reconnect after SASL failure)", server.dialCount())
	}
}

// TestSASLTerminalEnqueueRaceFailsFast races the request against the
// terminal transition across many iterations: whichever wins (enqueue +
// post-enqueue recheck, or the parked-wake select case), the caller must
// receive ErrAuthFailed and never wait for a send loop that will not run.
func TestSASLTerminalEnqueueRaceFailsFast(t *testing.T) {
	for i := 0; i < 128; i++ {
		c := &Conn{
			sendChan:       make(chan *request, 1),
			shouldQuit:     make(chan struct{}),
			saslTerminalCh: make(chan struct{}),
		}
		result := make(chan (<-chan response), 1)
		go func() {
			result <- c.queueRequest(opGetChildren, &getChildrenRequest{}, &getChildrenResponse{}, nil)
		}()
		// Mirror the production terminal transition: close wakes parked
		// senders, the drain answers anything already enqueued. Either
		// interleaving must end with ErrAuthFailed.
		close(c.saslTerminalCh)
		c.flushUnsentRequests(ErrAuthFailed)

		var recv <-chan response
		select {
		case recv = <-result:
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: queueRequest did not return", i)
		}
		select {
		case response := <-recv:
			if !errors.Is(response.err, ErrAuthFailed) {
				t.Fatalf("iteration %d: racing request error = %v, want ErrAuthFailed", i, response.err)
			}
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: racing request was left waiting", i)
		}
	}
}

// TestSASLTerminalWakesParkedRequest proves the terminal channel wakes a
// sender that cannot enqueue because sendChan is still full; no drain occurs.
func TestSASLTerminalWakesParkedRequest(t *testing.T) {
	c := &Conn{
		sendChan:       make(chan *request, 1),
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
	}
	defer close(c.shouldQuit)
	c.sendChan <- &request{}
	result := make(chan (<-chan response), 1)
	go func() {
		result <- c.queueRequest(opGetChildren, &getChildrenRequest{}, &getChildrenResponse{}, nil)
	}()

	waitDeadline := time.NewTimer(time.Second)
	defer waitDeadline.Stop()
	waitTick := time.NewTicker(time.Millisecond)
	defer waitTick.Stop()
	for atomic.LoadUint32(&c.xid) == 0 {
		select {
		case <-waitTick.C:
		case <-waitDeadline.C:
			t.Fatal("request did not reach the parked send")
		}
	}
	close(c.saslTerminalCh)

	var recv <-chan response
	select {
	case recv = <-result:
	case <-time.After(time.Second):
		t.Fatal("parked queueRequest did not return")
	}
	select {
	case response := <-recv:
		if !errors.Is(response.err, ErrAuthFailed) {
			t.Fatalf("parked request error = %v, want ErrAuthFailed", response.err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("terminal channel did not wake the parked request")
	}
	if got := len(c.sendChan); got != 1 {
		t.Fatalf("send queue was drained unexpectedly: len = %d, want 1", got)
	}
}

// TestSASLTemporaryWrappedAuthFailureReconnects: a temporary mechanism error
// must stay reconnectable even when the mechanism wraps the package's own
// ErrAuthFailed sentinel; the temporary classification wins over errors.Is.
func TestSASLTemporaryWrappedAuthFailureReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	attempts := int32(0)
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			return &fakeSaslClient{
				startErr:  fmt.Errorf("wrapped: %w", ErrAuthFailed),
				temporary: true,
			}, nil
		}
		return &fakeSaslClient{start: []byte("ap-req"), complete: true}, nil
	}))
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without the expected state")
			}
			if event.State == StateAuthFailed {
				t.Fatal("temporary mechanism failure must reconnect, not surface as StateAuthFailed")
			}
			if event.State == StateHasSession {
				if got := atomic.LoadInt32(&attempts); got != 2 {
					t.Fatalf("attempts = %d, want a fresh mechanism on the second attempt", got)
				}
				if got := conn.State(); got != StateHasSession {
					t.Fatalf("state: %s, want StateHasSession", got)
				}
				return
			}
		case <-deadline:
			t.Fatalf("no reconnect after temporary wrapped error (attempts=%d)", atomic.LoadInt32(&attempts))
		}
	}
}

// TestSASLCloseAfterTerminalReturnIsFast: Close must not pay the opClose
// bounded wait after a terminal SASL rejection already tore the attempt down.
func TestSASLCloseAfterTerminalReturnIsFast(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errAuthFailed, token: nil}})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	done := make(chan struct{})
	go func() {
		conn.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close after terminal SASL rejection took longer than 500ms")
	}
}

// TestSASLChallengeAfterCompleteReconnects: once the mechanism reported
// Complete for the token it produced, the protocol allows only the final
// packet; another challenge is a protocol failure and must reconnect, not
// terminate the connection or reach the completed mechanism again.
func TestSASLChallengeAfterCompleteReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: []byte("unexpected-challenge")}})
	dials := 0
	seenAuthFailed := false
	conn, events, err := Connect([]string{server.addr()}, 900*time.Millisecond,
		WithSASLClientFactory(func(string) (SASLClient, error) {
			client := &fakeSaslClient{start: []byte("ap-req"), complete: true}
			client.onNext = func([]byte, int) ([]byte, error) {
				return nil, fmt.Errorf("mechanism must not be called after Complete")
			}
			return client, nil
		}))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	deadline := time.After(3 * time.Second)
	for dials < 2 && !seenAuthFailed {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without the expected state")
			}
			if event.State == StateAuthFailed {
				seenAuthFailed = true
			}
		case <-deadline:
			t.Fatalf("no reconnect after unexpected challenge (dials=%d)", dials)
		}
		dials = server.dialCount()
	}
	if seenAuthFailed {
		t.Fatal("an unexpected challenge after Complete must reconnect, not surface as StateAuthFailed")
	}
}

// TestSASLCloseWakesOnConcurrentTerminal: a Close that raced the terminal
// transition must wake up when the terminal channel closes instead of paying
// the full bounded wait on an opClose nobody will answer.
func TestSASLCloseWakesOnConcurrentTerminal(t *testing.T) {
	c := &Conn{
		sendChan:       make(chan *request, 1),
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
		connectTimeout: 50 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() {
		c.Close()
		close(done)
	}()
	enqueueDeadline := time.NewTimer(time.Second)
	defer enqueueDeadline.Stop()
	enqueueTick := time.NewTicker(time.Millisecond)
	defer enqueueTick.Stop()
	for len(c.sendChan) < 1 {
		select {
		case <-enqueueTick.C:
		case <-enqueueDeadline.C:
			t.Fatal("opClose was not enqueued")
		}
	}
	close(c.saslTerminalCh)
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close stayed parked after the terminal channel closed")
	}
}

// blockingStartClient keeps Start in flight until released, so a test can
// interleave Close with a running mechanism call.
type blockingStartClient struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingStartClient) Start() ([]byte, error) {
	close(b.entered)
	<-b.release
	return nil, fmt.Errorf("late permanent failure")
}

func (b *blockingStartClient) Next([]byte) ([]byte, error) {
	return nil, fmt.Errorf("unreachable")
}

func (b *blockingStartClient) Complete() bool { return false }

// TestSASLMechanismNotStartedAfterClose: when Close is already requested,
// the factory must not run at all and no mechanism call may begin.
func TestSASLMechanismNotStartedAfterClose(t *testing.T) {
	calls := 0
	c := &Conn{
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
	}
	c.saslClientFactory = func(string) (SASLClient, error) {
		calls++
		return &fakeSaslClient{startErr: fmt.Errorf("must not start")}, nil
	}
	close(c.shouldQuit)
	err := c.authenticateSasl()
	if err == nil {
		t.Fatal("authenticateSasl succeeded after Close")
	}
	if !errors.Is(err, errSaslQuit) {
		t.Fatalf("error = %v, want errSaslQuit", err)
	}
	if calls != 0 {
		t.Fatalf("factory called %d times after Close, want 0", calls)
	}
}

// TestSASLTerminalAfterCloseStaysDisconnected: a permanent mechanism error
// surfacing after Close was requested must end the loop as a closed
// connection, not publish StateAuthFailed after the fact.
func TestSASLTerminalAfterCloseStaysDisconnected(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	entered := make(chan struct{})
	release := make(chan struct{})
	conn, events, err := Connect([]string{server.addr()}, 900*time.Millisecond,
		WithSASLClientFactory(func(string) (SASLClient, error) {
			return &blockingStartClient{entered: entered, release: release}, nil
		}))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("mechanism never reached Start")
	}
	closeDone := make(chan struct{})
	go func() {
		conn.Close()
		close(closeDone)
	}()
	<-conn.shouldQuit // Close's cancellation is observable before it can block
	close(release)
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after the loop unwound")
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without StateDisconnected")
			}
			if event.State == StateAuthFailed {
				t.Fatal("a permanent error after Close must not surface as StateAuthFailed")
			}
			if event.State == StateDisconnected {
				if got := conn.State(); got != StateDisconnected {
					t.Fatalf("state = %s, want StateDisconnected", got)
				}
				waitEventsClosed(t, events) // nothing late may follow the close
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for StateDisconnected after Close")
		}
	}
}

// TestSASLExpectFinalAfterNextReconnects walks the multi-step GSSAPI shape:
// Next produces the final token and completes the mechanism, but the server
// answers with another challenge (a protocol violation). The exchange must
// reconnect and succeed on a fresh attempt without calling the completed
// mechanism again — this pins the expectFinal assignment in the Next branch.
func TestSASLExpectFinalAfterNextReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("challenge-1")},
		{errCode: errOk, token: []byte("challenge-2")},
		{errCode: errOk, token: nil},
	})
	attempts := int32(0)
	var hasSessionMu sync.Mutex
	hasSessionEvents := 0
	conn, events := connectTo(t, server,
		WithEventCallback(func(event Event) {
			if event.State == StateHasSession {
				hasSessionMu.Lock()
				hasSessionEvents++
				hasSessionMu.Unlock()
			}
		}),
		WithSASLClientFactory(func(string) (SASLClient, error) {
			number := atomic.AddInt32(&attempts, 1)
			client := &fakeSaslClient{start: []byte("ap-req")}
			nextCalls := 0
			client.onNext = func([]byte, int) ([]byte, error) {
				nextCalls++
				if nextCalls > 1 && number == 1 {
					return nil, fmt.Errorf("completed mechanism called again")
				}
				if number == 1 {
					// First attempt: the completed mechanism's token is answered
					// with another challenge; expectFinal must stop here.
					client.complete = true
					return []byte("security-layer-answer"), nil
				}
				if nextCalls == 1 {
					return []byte("answer"), nil
				}
				client.complete = true
				return []byte("answer-2"), nil
			}
			return client, nil
		}))
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without StateHasSession")
			}
			if event.State == StateAuthFailed {
				t.Fatal("an unexpected challenge after Complete must reconnect, not surface as StateAuthFailed")
			}
			if event.State == StateHasSession {
				if got := atomic.LoadInt32(&attempts); got != 2 || server.dialCount() != 2 {
					t.Fatalf("attempts = %d, dials = %d; want recovery on the second attempt", got, server.dialCount())
				}
				if got := conn.State(); got != StateHasSession {
					t.Fatalf("state: %s, want StateHasSession", got)
				}
				conn.Close() // deterministic end of the connection lifecycle
				waitEventsClosed(t, events)
				hasSessionMu.Lock()
				defer hasSessionMu.Unlock()
				if hasSessionEvents != 1 {
					t.Fatalf("StateHasSession published %d times, want exactly once", hasSessionEvents)
				}
				return
			}
		case <-deadline:
			t.Fatalf("no successful recovery (attempts=%d, dials=%d)", atomic.LoadInt32(&attempts), server.dialCount())
		}
	}
}

// TestSASLTerminalRejectionFlushesQueuedRequests: requests parked in the
// send queue when the exchange ends in a terminal rejection must all fail
// with ErrAuthFailed — a behavioral guard for the terminal flush path.
func TestSASLTerminalRejectionFlushesQueuedRequests(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errAuthFailed, token: nil}})
	server.mu.Lock()
	server.holdReply = make(chan struct{})
	server.gotRequest = make(chan struct{}, 1)
	server.mu.Unlock()
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	// Barrier 1: the server has the SASL request and holds its rejection.
	select {
	case <-server.gotRequest:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive the SASL request")
	}
	// Barrier 2: the send queue is full of parked public requests before the
	// rejection is released, so the terminal flush is what answers them.
	const callers = 3 * sendChanSize
	errCh := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			_, _, err := conn.Children("/queued")
			errCh <- err
		}()
	}
	queueDeadline := time.NewTimer(2 * time.Second)
	defer queueDeadline.Stop()
	queueTick := time.NewTicker(time.Millisecond)
	defer queueTick.Stop()
	for len(conn.sendChan) < sendChanSize {
		select {
		case <-queueTick.C:
		case <-queueDeadline.C:
			t.Fatalf("send queue never filled: %d of %d", len(conn.sendChan), sendChanSize)
		}
	}
	close(server.holdReply)
	waitForState(t, events, StateAuthFailed)
	deadline := time.After(5 * time.Second)
	for i := 0; i < callers; i++ {
		select {
		case err := <-errCh:
			if !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("queued request error = %v, want ErrAuthFailed", err)
			}
		case <-deadline:
			t.Fatalf("only %d of %d queued requests completed", i, callers)
		}
	}
	waitEventsClosed(t, events)
}

func TestSaslRequestTooLarge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tokenLen int
		want     bool
	}{
		{name: "zero", tokenLen: 0, want: false},
		{name: "one MiB", tokenLen: 1 << 20, want: false},
		{name: "max int32 minus overhead", tokenLen: math.MaxInt32 - 16, want: false},
		{name: "max int32 minus overhead plus one", tokenLen: math.MaxInt32 - 15, want: true},
		{name: "max int32", tokenLen: math.MaxInt32, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := saslRequestTooLarge(test.tokenLen); got != test.want {
				t.Fatalf("saslRequestTooLarge(%d) = %v, want %v", test.tokenLen, got, test.want)
			}
		})
	}
}

func TestSASLRequestRespectsConnBufferLimit(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &Conn{
		conn:        client,
		buf:         make([]byte, 80),
		recvTimeout: 200 * time.Millisecond,
	}
	// No server goroutine: the request must be rejected before any byte is
	// written, so the client side of the pipe stays silent.
	if _, err := c.sendSaslRequest(make([]byte, 128)); !errors.Is(err, ErrShortBuffer) {
		t.Fatalf("sendSaslRequest error = %v, want ErrShortBuffer for a 128-byte token with an 80-byte conn buffer", err)
	}

	// An explicit WithMaxConnBufferSize(0) yields a non-nil zero-length
	// buffer; the SASL request limit must still be enforced.
	client2, server2 := net.Pipe()
	defer client2.Close()
	defer server2.Close()
	c2 := &Conn{
		conn:        client2,
		buf:         make([]byte, 0),
		recvTimeout: 200 * time.Millisecond,
	}
	if _, err := c2.sendSaslRequest(make([]byte, 128)); !errors.Is(err, ErrShortBuffer) {
		t.Fatalf("sendSaslRequest error = %v, want ErrShortBuffer with a zero-length conn buffer", err)
	}

	// Boundary: an 80-byte buffer admits exactly a 64-byte token (16 bytes
	// of frame overhead) — pins saslRequestOverhead and the strict `>`.
	client3, server3 := net.Pipe()
	defer client3.Close()
	defer server3.Close()
	c3 := &Conn{
		conn:        client3,
		buf:         make([]byte, 80),
		recvTimeout: 200 * time.Millisecond,
	}
	go func() {
		if _, err := readPacket(server3); err != nil {
			reportReadError(t, err)
			return
		}
		body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
		body = append(body, 0xff, 0xff, 0xff, 0xff) // final null token
		writeFramed(server3, body)
	}()
	token, err := c3.sendSaslRequest(make([]byte, 64))
	if err != nil {
		t.Fatalf("sendSaslRequest with an exact-fit token: %v", err)
	}
	if token != nil {
		t.Fatalf("token = %#v, want nil (final packet)", token)
	}
}

// TestSASLTerminalSendRequestFailsFast pins the sendRequest guard: after a
// terminal rejection the credential-resend path must fail fast too.
func TestSASLTerminalSendRequestFailsFast(t *testing.T) {
	c := &Conn{saslTerminalCh: make(chan struct{})}
	close(c.saslTerminalCh)
	recv, err := c.sendRequest(opSetAuth, &setAuthRequest{}, &setAuthResponse{}, nil)
	if recv != nil || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("sendRequest = %v, %v; want nil, ErrAuthFailed", recv, err)
	}
}

// TestSASLCloseParkedOpCloseWakesOnTerminal: an opClose parked on a full
// send queue must wake through saslTerminalCh (queueRequest enqueue branch)
// instead of burning the connectTimeout*2 give-up window.
func TestSASLCloseParkedOpCloseWakesOnTerminal(t *testing.T) {
	c := &Conn{
		sendChan:       make(chan *request, 1),
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
		connectTimeout: time.Second,
	}
	// Close itself closes shouldQuit; no extra cleanup is needed.
	c.sendChan <- &request{} // park the opClose on the full queue
	done := make(chan struct{})
	go func() {
		c.Close()
		close(done)
	}()
	// Wait until the opClose passed the fast path and parked in
	// queueRequest (it consumes an XID there); only then fire the terminal,
	// otherwise Close would exit via the fast path without ever parking.
	parkDeadline := time.NewTimer(2 * time.Second)
	defer parkDeadline.Stop()
	parkTick := time.NewTicker(time.Millisecond)
	defer parkTick.Stop()
	for atomic.LoadUint32(&c.xid) == 0 {
		select {
		case <-parkTick.C:
		case <-parkDeadline.C:
			t.Fatal("opClose never parked in queueRequest")
		}
	}
	close(c.saslTerminalCh)
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("parked opClose did not wake on the terminal channel")
	}
}

// minimalSaslClient implements only the required SASLClient methods — no
// Temporary() — to pin the default permanent classification.
type minimalSaslClient struct {
	start     []byte
	startErr  error
	nextErr   error
	nextToken []byte
	complete  bool
}

func (c *minimalSaslClient) Start() ([]byte, error) { return c.start, c.startErr }
func (c *minimalSaslClient) Next([]byte) ([]byte, error) {
	if c.nextErr != nil {
		return nil, c.nextErr
	}
	return c.nextToken, nil
}
func (c *minimalSaslClient) Complete() bool { return c.complete }

// closableSaslClient records Close() hook invocations; Close returns an
// error to prove the library ignores it.
type closableSaslClient struct {
	fakeSaslClient
	closeCalls int32
}

func (c *closableSaslClient) Close() error {
	atomic.AddInt32(&c.closeCalls, 1)
	return fmt.Errorf("close error must be ignored")
}

// startRecordingClient reports whether Start was reached and can block
// until a channel is closed before returning.
type startRecordingClient struct {
	fakeSaslClient
	entered chan struct{}
	blockOn chan struct{} // when non-nil, Start waits for it to close
}

func (c *startRecordingClient) Start() ([]byte, error) {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	if c.blockOn != nil {
		<-c.blockOn
	}
	return c.fakeSaslClient.Start()
}

// TestSASLFinalPacketWithoutCompleteIsTerminal: a server answering the
// final null token before the mechanism completed is a broken exchange and
// must terminate authentication (mutual-auth invariant).
func TestSASLFinalPacketWithoutCompleteIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want exactly 1", server.dialCount())
	}
}

// TestSASLIncompleteStopIsTerminal: a mechanism that stops sending without
// a completed context must not pass authentication.
func TestSASLIncompleteStopIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: []byte("challenge")}})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return &minimalSaslClient{start: []byte("ap-req")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want exactly 1", server.dialCount())
	}
}

// TestSASLPermanentNextErrorIsTerminal: a permanent Next error (from a
// client without Temporary()) must terminate without reconnects — this pins
// the default permanent classification.
func TestSASLPermanentNextErrorIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: []byte("challenge")}})
	attempts := int32(0)
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		atomic.AddInt32(&attempts, 1)
		return &minimalSaslClient{start: []byte("ap-req"), nextErr: fmt.Errorf("unknown principal")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if got := atomic.LoadInt32(&attempts); got != 1 || server.dialCount() != 1 {
		t.Fatalf("attempts = %d, dials = %d; want a terminal failure without reconnect", got, server.dialCount())
	}
}

// TestSASLClientCloseHookCalledOnce: the optional Close() hook runs exactly
// once per attempt and its error is ignored.
func TestSASLClientCloseHookCalledOnce(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	client := &closableSaslClient{fakeSaslClient: fakeSaslClient{start: []byte("ap-req"), complete: true}}
	_, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return client, nil
	}))
	waitForState(t, events, StateHasSession)
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for atomic.LoadInt32(&client.closeCalls) < 1 {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("SASLClient.Close was not called after the attempt")
		}
	}
	if got := atomic.LoadInt32(&client.closeCalls); got != 1 {
		t.Fatalf("Close called %d times, want exactly 1", got)
	}
}

// TestSASLClientCloseHookCalledOnStartError: the hook also runs when Start
// fails permanently.
func TestSASLClientCloseHookCalledOnStartError(t *testing.T) {
	server := newFakeServer(t, nil)
	client := &closableSaslClient{fakeSaslClient: fakeSaslClient{startErr: fmt.Errorf("boom")}}
	_, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return client, nil
	}))
	waitForState(t, events, StateAuthFailed)
	waitEventsClosed(t, events)
	if got := atomic.LoadInt32(&client.closeCalls); got != 1 {
		t.Fatalf("Close called %d times after a Start error, want exactly 1", got)
	}
}

// TestSASLQuitAfterFactoryBeforeStart: a Close landing inside the factory
// must prevent Start from ever running.
func TestSASLQuitAfterFactoryBeforeStart(t *testing.T) {
	startEntered := make(chan struct{}, 1)
	c := &Conn{
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
	}
	c.saslClientFactory = func(string) (SASLClient, error) {
		close(c.shouldQuit)
		return &startRecordingClient{fakeSaslClient: fakeSaslClient{start: []byte("x")}, entered: startEntered}, nil
	}
	err := c.authenticateSasl()
	if !errors.Is(err, errSaslQuit) {
		t.Fatalf("error = %v, want errSaslQuit", err)
	}
	select {
	case <-startEntered:
		t.Fatal("Start ran after Close was requested")
	default:
	}
}

// TestSASLQuitInsideStartBeforeExchange: a Close landing inside Start must
// abort before the first request is written to the wire.
func TestSASLQuitInsideStartBeforeExchange(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &Conn{
		conn:           client,
		shouldQuit:     make(chan struct{}),
		saslTerminalCh: make(chan struct{}),
		recvTimeout:    200 * time.Millisecond,
	}
	startEntered := make(chan struct{}, 1)
	c.saslClientFactory = func(string) (SASLClient, error) {
		return &startRecordingClient{
			fakeSaslClient: fakeSaslClient{start: []byte("ap-req")},
			entered:        startEntered,
			blockOn:        c.shouldQuit, // Start returns only after Close
		}, nil
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.authenticateSasl()
	}()
	select {
	case <-startEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("mechanism never reached Start")
	}
	close(c.shouldQuit) // unblocks Start; the loop-head check must now quit
	select {
	case err := <-errCh:
		if !errors.Is(err, errSaslQuit) {
			t.Fatalf("error = %v, want errSaslQuit", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authenticateSasl did not exit after Close")
	}
	if _, err := readPacket(server); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("server read = %v, want a closed pipe with no SASL request written", err)
	}
}

// TestSASLLateSuccessAfterCloseStaysDisconnected: a success returning after
// Close was requested must not publish readiness for a closed connection.
func TestSASLLateSuccessAfterCloseStaysDisconnected(t *testing.T) {
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("challenge")},
		{errCode: errOk, token: nil},
	})
	nextEntered := make(chan struct{}, 1)
	release := make(chan struct{})
	conn, events, err := Connect([]string{server.addr()}, 900*time.Millisecond,
		WithSASLClientFactory(func(string) (SASLClient, error) {
			client := &fakeSaslClient{start: []byte("ap-req")}
			client.onNext = func(challenge []byte, calls int) ([]byte, error) {
				select {
				case nextEntered <- struct{}{}:
				default:
				}
				<-release
				client.complete = true
				return nil, nil
			}
			return client, nil
		}))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	select {
	case <-nextEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("mechanism never reached Next")
	}
	closeDone := make(chan struct{})
	go func() {
		conn.Close()
		close(closeDone)
	}()
	// Close closes shouldQuit synchronously before anything else; release
	// only after that so the late success has no scheduling race to lose.
	<-conn.shouldQuit
	close(release)
	sawDisconnected := false
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				if !sawDisconnected {
					t.Fatal("event channel closed without StateDisconnected")
				}
				select {
				case <-closeDone:
				case <-time.After(2 * time.Second):
					t.Fatal("Close did not return")
				}
				if got := conn.State(); got != StateDisconnected {
					t.Fatalf("state = %s, want StateDisconnected", got)
				}
				return
			}
			if event.State == StateHasSession {
				t.Fatal("a late SASL success published StateHasSession on a closed connection")
			}
			if event.State == StateDisconnected {
				sawDisconnected = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for StateDisconnected after late success")
		}
	}
}

// TestSASLTerminalRejectionInvalidatesWatches: watches registered before a
// terminal SASL rejection receive EventNotWatching with ErrAuthFailed.
func TestSASLTerminalRejectionInvalidatesWatches(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errAuthFailed, token: nil}})
	server.mu.Lock()
	server.holdReply = make(chan struct{})
	server.gotRequest = make(chan struct{}, 1)
	server.mu.Unlock()
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	select {
	case <-server.gotRequest:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive the SASL request")
	}
	watcher := conn.addWatcher("/queued-watch", watchTypeData)
	close(server.holdReply)
	waitForState(t, events, StateAuthFailed)
	select {
	case event := <-watcher:
		if event.Type != EventNotWatching || !errors.Is(event.Err, ErrAuthFailed) {
			t.Fatalf("watch event = %+v, want EventNotWatching with ErrAuthFailed", event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch was not invalidated after the terminal rejection")
	}
	waitEventsClosed(t, events)
}

var errWriteInjected = errors.New("write failure injected")

// failingWriteConn fails every Write, covering the send error path of the
// SASL exchange without a live server.
type failingWriteConn struct {
	net.Conn
}

func (c *failingWriteConn) Write(b []byte) (int, error) {
	return 0, errWriteInjected
}

func TestSASLRequestWriteErrorFailsFast(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &Conn{
		conn:        &failingWriteConn{Conn: client},
		buf:         make([]byte, 1024),
		recvTimeout: 200 * time.Millisecond,
	}
	if _, err := c.sendSaslRequest([]byte("token")); !errors.Is(err, errWriteInjected) {
		t.Fatalf("sendSaslRequest error = %v, want errWriteInjected", err)
	}
}

// TestSASLRequiresAuthCodeIsTerminal: SESSIONCLOSEDREQUIRESASLAUTH (-124)
// must be treated like an authentication failure.
func TestSASLRequiresAuthCodeIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: ErrCode(-124), token: nil}}) // literal: pins the wire code
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		return &fakeSaslClient{start: []byte("ap-req")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want exactly 1", server.dialCount())
	}
}

// TestSASLTransportDropReconnects: an IO failure mid-exchange is NOT a SASL
// rejection — the loop reconnects like it does for any failed connection,
// and the state never becomes StateAuthFailed.
func TestSASLTransportDropReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("challenge")},
		{errCode: errOk, token: nil},
	})
	server.mu.Lock()
	server.failOnStep = 1
	server.mu.Unlock()
	// The mechanism never completes: the exchange is still open when the
	// server drops the connection. A fresh client per attempt keeps the
	// factory contract (no shared mutable mechanism state).
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		client := &fakeSaslClient{start: []byte("ap-req")}
		client.onNext = func(challenge []byte, calls int) ([]byte, error) {
			return []byte("next-token"), nil
		}
		return client, nil
	}))
	deadline := time.After(3 * time.Second)
	for server.dialCount() < 2 {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without the expected state")
			}
			if event.State == StateAuthFailed {
				t.Fatal("a transport drop must not surface as StateAuthFailed")
			}
		case <-deadline:
			t.Fatalf("no reconnect after the transport drop (dials=%d)", server.dialCount())
		}
	}
	conn.Close()
}

// TestSASLTransportFailureDoesNotMarkConnectionReady ensures a dropped SASL
// attempt goes straight to reconnect instead of entering the normal request
// loops or marking the host as successfully connected.
func TestSASLTransportFailureDoesNotMarkConnectionReady(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	server.mu.Lock()
	server.failOnStep = 0
	server.failOnce = true
	server.mu.Unlock()
	provider := &recordingHostProvider{server: server.addr()}
	conn, events, err := Connect([]string{server.addr()}, 900*time.Millisecond,
		WithHostProvider(provider),
		WithSASLClientFactory(func(server string) (SASLClient, error) {
			return &fakeSaslClient{start: []byte("ap-req"), complete: true}, nil
		}),
		func(c *Conn) { provider.conn = c })
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	waitForState(t, events, StateHasSession)

	readyDeadline := time.NewTimer(3 * time.Second)
	defer readyDeadline.Stop()
	readyTick := time.NewTicker(time.Millisecond)
	defer readyTick.Stop()
	for !provider.hasReadyState(StateHasSession) {
		select {
		case <-readyTick.C:
		case <-readyDeadline.C:
			t.Fatal("timed out waiting for HostProvider.Connected after SASL")
		}
	}
	states := provider.readyStates()
	if len(states) != 1 || states[0] != StateHasSession {
		t.Fatalf("HostProvider.Connected states = %v, want exactly one call after successful SASL", states)
	}
}

// TestSASLCloseInterruptsBlockedRead verifies that Close wakes the exchange
// immediately instead of leaving it blocked until the receive deadline.
func TestSASLCloseInterruptsBlockedRead(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &Conn{
		conn:           client,
		shouldQuit:     make(chan struct{}),
		sendChan:       make(chan *request, sendChanSize),
		connectTimeout: 10 * time.Millisecond,
		recvTimeout:    5 * time.Second,
		saslClientFactory: func(string) (SASLClient, error) {
			return &fakeSaslClient{start: []byte("ap-req")}, nil
		},
	}
	requestSeen := make(chan struct{})
	go func() {
		if _, err := readPacket(server); err != nil {
			reportReadError(t, err)
			return
		}
		close(requestSeen)
		// Hold the response until Close interrupts the client.
		_, _ = readPacket(server)
	}()
	authDone := make(chan error, 1)
	go func() {
		authDone <- c.authenticateSasl()
	}()
	select {
	case <-requestSeen:
	case <-time.After(time.Second):
		t.Fatal("SASL request was not sent")
	}
	closeDone := make(chan struct{})
	go func() {
		c.Close()
		close(closeDone)
	}()
	select {
	case err := <-authDone:
		if err == nil {
			t.Fatal("authenticateSasl succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("authenticateSasl remained blocked after Close")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
}

func TestSASLTemporaryStartErrorReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	attempts := int32(0)
	_, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			return &fakeSaslClient{startErr: fmt.Errorf("KDC unavailable"), temporary: true}, nil
		}
		return &fakeSaslClient{start: []byte("ap-req"), complete: true}, nil
	}))
	waitForState(t, events, StateHasSession)
	if got := atomic.LoadInt32(&attempts); got != 2 || server.dialCount() != 2 {
		t.Fatalf("attempts = %d, dials = %d; want a fresh mechanism on the second connection", got, server.dialCount())
	}
}

func TestSASLPermanentStartErrorIsTerminal(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: nil}})
	attempts := int32(0)
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		atomic.AddInt32(&attempts, 1)
		return &fakeSaslClient{startErr: fmt.Errorf("unknown principal")}, nil
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if got := atomic.LoadInt32(&attempts); got != 1 || server.dialCount() != 1 {
		t.Fatalf("attempts = %d, dials = %d; want a terminal failure without reconnect", got, server.dialCount())
	}
}

func TestSASLTemporaryNextErrorReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("challenge")},
		{errCode: errOk, token: nil},
	})
	attempts := int32(0)
	_, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		number := atomic.AddInt32(&attempts, 1)
		client := &fakeSaslClient{start: []byte("ap-req")}
		if number == 1 {
			client.temporary = true
			client.onNext = func([]byte, int) ([]byte, error) {
				return nil, fmt.Errorf("temporary: %w", ErrAuthFailed)
			}
		} else {
			client.onNext = func([]byte, int) ([]byte, error) {
				client.complete = true
				return []byte("answer"), nil
			}
		}
		return client, nil
	}))
	waitForState(t, events, StateHasSession)
	if got := atomic.LoadInt32(&attempts); got != 2 || server.dialCount() != 2 {
		t.Fatalf("attempts = %d, dials = %d; want reconnect after a temporary Next error", got, server.dialCount())
	}
}

// TestSASLFactoryErrorIsTerminal: a permanent factory failure (wrong
// principal in the keytab, no keytab at all) is terminal.
func TestSASLFactoryErrorIsTerminal(t *testing.T) {
	server := newFakeServer(t, nil)
	conn, events := connectTo(t, server, WithSASLClientFactory(func(string) (SASLClient, error) {
		return nil, fmt.Errorf("no keytab mounted")
	}))
	waitForState(t, events, StateAuthFailed)
	if got := conn.State(); got != StateAuthFailed {
		t.Fatalf("state: %s, want StateAuthFailed", got)
	}
	waitEventsClosed(t, events)
	if server.dialCount() != 1 {
		t.Fatalf("server saw %d connections, want exactly 1", server.dialCount())
	}
}

// TestSASLXidMismatchReconnects: an out-of-order response is a protocol or
// transport failure, not a server SASL rejection. Reconnect and allow a fresh
// exchange to succeed instead of permanently terminating the connection.
func TestSASLXidMismatchReconnects(t *testing.T) {
	server := newFakeServer(t, []saslStep{{errCode: errOk, token: []byte("challenge")}})
	server.mu.Lock()
	server.badXidOn = 0
	server.badXidOnce = true
	server.mu.Unlock()
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		client := &fakeSaslClient{start: []byte("ap-req")}
		client.onNext = func([]byte, int) ([]byte, error) {
			client.complete = true
			return nil, nil
		}
		return client, nil
	}))
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed without the expected state")
			}
			if event.State == StateAuthFailed {
				t.Fatal("an XID mismatch must reconnect, not surface as StateAuthFailed")
			}
			if event.State == StateHasSession {
				if got := server.dialCount(); got != 2 {
					t.Fatalf("successful exchange used %d dials, want recovery on the second dial", got)
				}
				if got := conn.State(); got != StateHasSession {
					t.Fatalf("state after recovered exchange: %s, want StateHasSession", got)
				}
				return
			}
		case <-deadline:
			t.Fatalf("no successful reconnect after XID mismatch (dials=%d)", server.dialCount())
		}
	}
}

// TestDigestMD5Shape: a mechanism that completes without sending another
// token and without a final packet (Digest-MD5 after rspauth).
func TestDigestMD5Shape(t *testing.T) {
	client := &fakeSaslClient{start: []byte{}}
	var gotChallenge []byte
	client.onNext = func(challenge []byte, calls int) ([]byte, error) {
		gotChallenge = append(gotChallenge, challenge...)
		client.complete = true
		return nil, nil
	}
	server := newFakeServer(t, []saslStep{
		{errCode: errOk, token: []byte("rspauth")},
	})
	conn, events := connectTo(t, server, WithSASLClientFactory(func(server string) (SASLClient, error) {
		return client, nil
	}))
	waitForState(t, events, StateHasSession)
	if got := conn.State(); got != StateHasSession {
		t.Fatalf("state: %s, want StateHasSession", got)
	}
	tokens := server.seenTokens()
	if len(tokens) != 1 {
		t.Fatalf("server saw %d sasl tokens, want 1 (nothing sent after rspauth)", len(tokens))
	}
	if tokens[0] == nil || len(tokens[0]) != 0 {
		t.Errorf("start token = %v, want a non-nil empty slice", tokens[0])
	}
	if string(gotChallenge) != "rspauth" {
		t.Errorf("challenge = %q, want rspauth", gotChallenge)
	}
}

// TestOpenPathRegression: without the SASL option the connection must behave
// exactly like before (handshake, then normal requests).
func TestOpenPathRegression(t *testing.T) {
	server := newFakeServer(t, nil)
	server.mu.Lock()
	server.children = []string{"10.0.0.1:8983_solr"}
	server.mu.Unlock()
	conn, events := connectTo(t, server)
	waitForState(t, events, StateHasSession)
	children, _, err := conn.Children("/live_nodes")
	if err != nil {
		t.Fatalf("Children: %v", err)
	}
	if len(children) != 1 || children[0] != "10.0.0.1:8983_solr" {
		t.Fatalf("children: %v", children)
	}
}

// TestSendSaslRequestRoutesWatcherEvent verifies that an asynchronous
// notification is dispatched normally without being mistaken for the SASL
// response that follows it.
func TestSendSaslRequestRoutesWatcherEvent(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	events := make(chan Event, 2)
	c := &Conn{
		conn:        client,
		recvTimeout: 200 * time.Millisecond,
		eventCallback: func(event Event) {
			events <- event
		},
	}
	go func() {
		if _, err := readPacket(server); err != nil {
			reportReadError(t, err)
			return
		}
		header := encodeRecord(&responseHeader{Xid: -1, Zxid: 0, Err: errOk})
		notification := encodeRecord(&watcherEvent{
			Type:  EventNodeCreated,
			State: StateConnected,
			Path:  "/before-sasl",
		})
		writeFramed(server, append(header, notification...))
		header = encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
		response := encodeRecord(&setSaslResponse{Token: []byte("challenge")})
		writeFramed(server, append(header, response...))
	}()

	token, err := c.sendSaslRequest([]byte("token"))
	if err != nil {
		t.Fatalf("sendSaslRequest: %v", err)
	}
	if string(token) != "challenge" {
		t.Fatalf("token = %q, want challenge", token)
	}
	select {
	case event := <-events:
		if event.Type != EventNodeCreated || event.Path != "/before-sasl" {
			t.Fatalf("event = %+v, want node creation at /before-sasl", event)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher event was not dispatched")
	}
	select {
	case event := <-events:
		t.Fatalf("unexpected duplicate event: %+v", event)
	default:
	}
}

// TestSendSaslRequestFraming feeds sendSaslRequest raw wire frames through a
// net.Pipe — independent of the fake server's codec, which is the point:
// both sides sharing encodePacket could agree on a wrong format.
func TestSendSaslRequestFraming(t *testing.T) {
	// Error expectations are predicates: some fixtures map to package
	// sentinels, while a mismatched XID is deliberately a plain protocol
	// error (it reconnects) and must not be ErrAuthFailed.
	expectErrShortBuffer := func(err error) bool { return errors.Is(err, ErrShortBuffer) }
	expectErrAuthFailed := func(err error) bool { return errors.Is(err, ErrAuthFailed) }
	expectErrXidMismatch := func(err error) bool { return errors.Is(err, errXidMismatch) }
	type fixture struct {
		name    string
		token   []byte                // outgoing token; default "token"
		reply   func(server net.Conn) // server side: what is written for the request
		want    []byte                // nil nil-ness matters: nil = final packet
		wantErr func(error) bool
		// verifyRequest optionally inspects the client's outgoing request
		// body (length prefix already stripped by readPacket).
		verifyRequest func(t *testing.T, body []byte)
	}
	fixtures := []fixture{
		{
			name: "a malformed watcher payload fails the exchange",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: -1, Zxid: 0, Err: errOk})
				body = append(body, 0x01, 0x02) // not a decodable watcherEvent
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "a frame shorter than the response header is rejected",
			reply: func(server net.Conn) {
				writeFramed(server, make([]byte, 12))
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "trailing bytes after a null token are rejected",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0xff, 0xff, 0xff, 0xff, 0x01) // null token + 1 extra byte
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "trailing bytes after a valid token are rejected",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0x00, 0x00, 0x00, 0x03, 't', 'o', 'k', 0x01) // token + 1 extra byte
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "null token decodes to the final packet",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0xff, 0xff, 0xff, 0xff) // length -1, null
				writeFramed(server, body)
			},
			want: nil,
			verifyRequest: func(t *testing.T, body []byte) {
				if len(body) < 8 {
					t.Errorf("request body too short: %d bytes", len(body))
					return
				}
				header := requestHeader{}
				if _, err := decodePacket(body[:8], &header); err != nil {
					t.Errorf("decode request header: %v", err)
					return
				}
				if header.Opcode != 102 { // literal: pins the wire opcode, not the constant
					t.Errorf("request opcode = %d, want 102", header.Opcode)
				}
				if header.Xid != 1 {
					t.Errorf("request xid = %d, want 1", header.Xid)
				}
				req := getSaslRequest{}
				if _, err := decodePacket(body[8:], &req); err != nil {
					t.Errorf("decode request record: %v", err)
					return
				}
				if string(req.Token) != "token" {
					t.Errorf("request token = %q, want %q", req.Token, "token")
				}
			},
		},
		{
			name:  "an empty outgoing token is sent as present-empty",
			token: []byte{},
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0xff, 0xff, 0xff, 0xff) // length -1, null
				writeFramed(server, body)
			},
			want: nil,
			verifyRequest: func(t *testing.T, body []byte) {
				if len(body) < 8 {
					t.Errorf("request body too short: %d bytes", len(body))
					return
				}
				req := getSaslRequest{}
				if _, err := decodePacket(body[8:], &req); err != nil {
					t.Errorf("decode request record: %v", err)
					return
				}
				if req.Token == nil || len(req.Token) != 0 {
					t.Errorf("request token = %v, want a non-nil empty slice", req.Token)
				}
			},
		},
		{
			name: "empty present token decodes to an empty non-nil slice",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0x00, 0x00, 0x00, 0x00) // length 0, present
				writeFramed(server, body)
			},
			want: []byte{},
		},
		{
			name: "a truncated token record is rejected",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "an invalid negative token length is rejected",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				body = append(body, 0xff, 0xff, 0xff, 0xfe) // length -2
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "a declared length beyond the frame is rejected, not allocated",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				declared := make([]byte, 4)
				binary.BigEndian.PutUint32(declared, 0x7ff00000) // ~2 GiB inside a 4-byte frame
				body = append(body, declared...)
				writeFramed(server, body)
			},
			wantErr: expectErrShortBuffer,
		},
		{
			name: "an error header becomes the mapped error",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: ErrCode(-124)})
				body = append(body, 0xff, 0xff, 0xff, 0xff)
				writeFramed(server, body)
			},
			wantErr: expectErrAuthFailed,
		},
		{
			name: "a mismatched xid is rejected",
			reply: func(server net.Conn) {
				body := encodeRecord(&responseHeader{Xid: 999, Zxid: 0, Err: errOk})
				body = append(body, 0xff, 0xff, 0xff, 0xff)
				writeFramed(server, body)
			},
			wantErr: expectErrXidMismatch,
		},
	}
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			c := &Conn{conn: client, recvTimeout: 200 * time.Millisecond}
			go func() {
				// Drain the framed request first: net.Pipe is unbuffered, so
				// an unread request would block the client's Write.
				body, err := readPacket(server)
				if err != nil {
					reportReadError(t, err)
					return
				}
				if fx.verifyRequest != nil {
					fx.verifyRequest(t, body)
				}
				fx.reply(server)
			}()
			outToken := []byte("token")
			if fx.token != nil {
				outToken = fx.token
			}
			got, err := c.sendSaslRequest(outToken)
			if fx.wantErr != nil {
				if !fx.wantErr(err) {
					t.Fatalf("sendSaslRequest error = %v, want a matching error expectation", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("sendSaslRequest error: %v", err)
			}
			if fx.want == nil && got != nil {
				t.Fatalf("token = %q, want nil", got)
			}
			if (got == nil) != (fx.want == nil) || !bytes.Equal(got, fx.want) {
				t.Fatalf("token = %#v, want %#v (nil and empty are different SASL results)", got, fx.want)
			}
		})
	}
}

func TestSaslPacketLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		configured int
		want       int
	}{
		{name: "default", want: defaultMaxSaslPacketSize},
		{name: "nonpositive uses default", configured: -1, want: defaultMaxSaslPacketSize},
		{name: "smaller override", configured: 1024, want: 1024},
		{name: "larger override", configured: defaultMaxSaslPacketSize + 1024, want: defaultMaxSaslPacketSize + 1024},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := &Conn{maxBufferSize: test.configured}
			if got := c.saslPacketLimit(); got != test.want {
				t.Fatalf("saslPacketLimit() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestSendSaslRequestBufferLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		maxBufferSize int
		bodySize      int
		wantErr       error
	}{
		{
			name:     "default rejects a frame over one MiB",
			bodySize: defaultMaxSaslPacketSize + 1,
			wantErr:  ErrShortBuffer,
		},
		{
			name:          "smaller override rejects its first oversized frame",
			maxBufferSize: 128,
			bodySize:      129,
			wantErr:       ErrShortBuffer,
		},
		{
			name:          "larger override accepts a frame over one MiB",
			maxBufferSize: defaultMaxSaslPacketSize + 1,
			bodySize:      defaultMaxSaslPacketSize + 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			c := &Conn{
				conn:          client,
				recvTimeout:   time.Second,
				maxBufferSize: test.maxBufferSize,
			}
			go func() {
				if _, err := readPacket(server); err != nil {
					reportReadError(t, err)
					return
				}
				body := make([]byte, test.bodySize)
				header := encodeRecord(&responseHeader{Xid: 1, Zxid: 0, Err: errOk})
				copy(body, header)
				binary.BigEndian.PutUint32(body[16:20], uint32(test.bodySize-20))
				writeFramed(server, body)
			}()

			token, err := c.sendSaslRequest([]byte("token"))
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("sendSaslRequest error = %v, want %v (body %d bytes, limit %d)", err, test.wantErr, test.bodySize, test.maxBufferSize)
				}
				return
			}
			if err != nil {
				t.Fatalf("sendSaslRequest: %v", err)
			}
			if got, want := len(token), test.bodySize-20; got != want {
				t.Fatalf("token length = %d, want %d", got, want)
			}
		})
	}
}

// writeFramed writes one raw length-prefixed frame.
func writeFramed(conn net.Conn, body []byte) {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)))
	copy(out[4:], body)
	_, _ = conn.Write(out)
}
