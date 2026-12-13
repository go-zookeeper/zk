package zk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"
)

// SASLClient performs the client side of the ZooKeeper SASL authentication
// exchange for a single connection attempt. Implementations hold the
// mechanism state (e.g. a Kerberos GSSAPI context); this package only
// frames SASL request/response records (opcode 102) over the wire.
//
// The exchange mirrors ZooKeeper's Java client: after the session handshake
// (ConnectRequest/ConnectResponse) and before any other request, the client
// sends GetSASLRequest records carrying mechanism tokens until the SASL
// context is complete. For GSSAPI the server answers the final token with
// one last SetSASLResponse whose token is null; mechanisms without a final
// packet never see a null challenge.
//
// A client may optionally implement Temporary() bool to classify its most
// recent Start or Next error. A temporary error uses the normal reconnect
// path; a permanent error, or one from a client without that method, becomes
// ErrAuthFailed and stops reconnecting. A client may also implement
// Close() error, which is called when its connection attempt ends; the close
// error is ignored.
//
// Implementations must keep Start and Next time-bounded: the library cannot
// cancel a call that is blocked inside the mechanism (for example while it
// waits for a KDC). Close only interrupts the network phase of the exchange.
type SASLClient interface {
	// Start returns the initial mechanism token. Mechanisms without an
	// initial response must return a non-nil empty token, not nil.
	Start() ([]byte, error)
	// Next feeds a server challenge into the mechanism and returns the next
	// token to send. A non-nil empty token sends an empty response. A nil
	// token sends nothing more and completes the exchange when Complete is
	// true; this is the DIGEST-MD5 shape after verifying rspauth.
	Next(challenge []byte) ([]byte, error)
	// Complete reports whether the mechanism context is fully established.
	Complete() bool
}

// SASLClientFactory creates a fresh SASLClient for one connection attempt.
// It is called again on every (re)connect, so implementations must not share
// mutable mechanism state between invocations. A factory error is permanent
// and becomes ErrAuthFailed.
//
// The server argument is the resolved host:port of the current attempt. The
// default DNSHostProvider resolves ahead of time and returns an IP:port, so
// mechanisms that need the original DNS name to build a service principal
// should pair the factory with a custom HostProvider.
type SASLClientFactory func(server string) (SASLClient, error)

// WithSASLClientFactory returns a connection option that enables SASL
// authentication with the given client factory. Without it the connection
// behaves exactly like an unauthenticated client.
func WithSASLClientFactory(factory SASLClientFactory) connOption {
	return func(c *Conn) {
		c.saslClientFactory = factory
	}
}

// defaultMaxSaslPacketSize is the default cap for a single SASL response.
// Real GSSAPI tokens are a few kilobytes; 1 MiB matches the server's default
// jute.maxbuffer. WithMaxBufferSize overrides this limit when positive.
const defaultMaxSaslPacketSize = 1 << 20

func (c *Conn) saslPacketLimit() int {
	if c.maxBufferSize > 0 {
		return c.maxBufferSize
	}
	return defaultMaxSaslPacketSize
}

// saslRequestOverhead is everything around the token bytes in a
// GetSASLRequest frame: 4 bytes frame length + 8 bytes request header +
// 4 bytes token length.
const saslRequestOverhead = 4 + 8 + 4

// saslRequestTooLarge reports whether a GetSASLRequest carrying a token of
// tokenLen bytes cannot be represented as a Jute frame with a signed 32-bit
// length.
func saslRequestTooLarge(tokenLen int) bool {
	return tokenLen > math.MaxInt32-saslRequestOverhead
}

// errSaslQuit is returned when the connection is closed while the SASL
// exchange is in flight; it is not a SASL failure.
var errSaslQuit = errors.New("zk: connection closed during SASL authentication")

// errXidMismatch is the internal sentinel for a SASL reply whose XID does
// not match the request: a protocol failure that reconnects — deliberately
// not ErrAuthFailed, so it never terminates the connection.
var errXidMismatch = errors.New("zk: sasl reply xid mismatch")

// authenticateSasl runs the SASL exchange on the raw connection. It must be
// called after authenticate() (the session handshake) and before the send
// and recv loops are started, while this goroutine still owns c.conn.
//
// Loop contract, mirroring ZooKeeper's Java client:
//   - the first request always carries SASLClient.Start() (for GSSAPI the
//     initial AP-REQ; for mechanisms without an initial response an empty
//     token);
//   - a non-nil token returned by Next is sent as the next request (the
//     GSSAPI security-layer answer C2);
//   - a nil token returned by Next means the mechanism has nothing more to
//     send (DIGEST-MD5 after verifying rspauth): the exchange succeeds when
//     the mechanism reports Complete();
//   - a nil challenge from the server is the final packet (GSSAPI): the
//     exchange succeeds when the mechanism reports Complete().
//
// Failure classification (this is what turns into ErrAuthFailed and, via
// loop(), into a terminal StateAuthFailed without reconnects):
//   - the server REJECTED the exchange (reply header err -115/-124, or a
//     final/no-token outcome while the mechanism is not complete);
//   - the mechanism reports a permanent failure through the optional
//     Temporary() bool method (a KDC refusing an unknown principal is
//     permanent, an unreachable KDC is not).
//
// Transport errors (EOF, timeouts, a dropped socket) are returned as plain
// errors: loop() treats them like any failed connection attempt and
// reconnects, exactly as it does for authenticate().
func (c *Conn) authenticateSasl() error {
	// Once Close is requested, the library must not reach into a mechanism:
	// check before creating the client and again before Start.
	select {
	case <-c.shouldQuit:
		return errSaslQuit
	default:
	}
	sasl, err := c.saslClientFactory(c.Server())
	if err != nil {
		// The factory failed before any network I/O: a missing or unreadable
		// keytab, a broken principal. Retrying cannot fix configuration.
		return fmt.Errorf("%w: sasl client: %v", ErrAuthFailed, err)
	}
	defer func() {
		// Mechanisms may hold resources (a Kerberos client with a renewal
		// goroutine); give them a chance to release them per attempt.
		if closer, ok := sasl.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}()
	select {
	case <-c.shouldQuit:
		return errSaslQuit
	default:
	}

	// The normal send/recv loops are not running yet, so Close cannot wake a
	// blocked SASL read through them. Watch cancellation for this attempt:
	// the mutex check keeps the watcher from closing a socket whose exchange
	// already finished, and authenticateSasl does not return until the
	// watcher exited — after handover to the working loops it cannot close
	// the socket at all.
	conn := c.conn
	exchangeDone := make(chan struct{})
	var exchangeMu sync.Mutex
	exchangeFinished := false
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-exchangeDone:
			return
		case <-c.shouldQuit:
		}
		exchangeMu.Lock()
		finished := exchangeFinished
		exchangeMu.Unlock()
		if !finished {
			_ = conn.Close()
		}
	}()
	// Defers run LIFO: the exchange is marked finished first (which wakes the
	// watcher), then this attempt waits for the watcher to exit, and
	// mechanism resources are released last.
	defer func() {
		<-watcherDone
	}()
	defer func() {
		exchangeMu.Lock()
		exchangeFinished = true
		exchangeMu.Unlock()
		close(exchangeDone)
	}()

	token, err := sasl.Start()
	if err != nil {
		if saslTemporary(sasl) {
			// Deliberately %v: the temporary classification must win over
			// errors.Is, so a mechanism wrapping ErrAuthFailed inside a
			// retryable error must not make the connection terminal.
			return fmt.Errorf("sasl start (temporary): %v", err)
		}
		return fmt.Errorf("%w: sasl start: %v", ErrAuthFailed, err)
	}
	expectFinal := sasl.Complete()
	for {
		if err := c.saslQuitCheck(); err != nil {
			return err
		}
		challenge, err := c.sendSaslRequest(token)
		if err != nil {
			return err
		}
		if challenge == nil {
			if sasl.Complete() {
				if c.logInfo {
					c.logger.Printf("sasl authenticated: server=%s", c.Server())
				}
				return nil
			}
			return fmt.Errorf("%w: final packet without a complete mechanism", ErrAuthFailed)
		}
		if expectFinal {
			// The protocol only allows the final null-token packet after a
			// completed mechanism; another challenge means a broken exchange.
			// Treat it as a connection failure and retry on a fresh
			// connection instead of feeding the completed mechanism again.
			return fmt.Errorf("zk: expected final sasl packet, got another challenge")
		}
		if token, err = sasl.Next(challenge); err != nil {
			if saslTemporary(sasl) {
				// See the start branch: %v keeps the temporary error off the
				// ErrAuthFailed chain so the exchange stays reconnectable.
				return fmt.Errorf("sasl challenge (temporary): %v", err)
			}
			return fmt.Errorf("%w: sasl challenge: %v", ErrAuthFailed, err)
		}
		if token == nil {
			// The mechanism finished the exchange on its side; DIGEST-MD5
			// does this after verifying rspauth and expects no further
			// packets.
			if sasl.Complete() {
				if c.logInfo {
					c.logger.Printf("sasl authenticated: server=%s", c.Server())
				}
				return nil
			}
			return fmt.Errorf("%w: mechanism stopped without completing", ErrAuthFailed)
		}
		if sasl.Complete() {
			// A token produced by a complete mechanism (the final GSSAPI
			// security-layer answer) is sent as usual; the next reply must
			// be the final packet, which the loop head enforces.
			expectFinal = true
		}
	}
}

// saslQuitCheck fails the exchange when the connection was closed while it
// was in flight, and closes the socket so a blocked read wakes up.
func (c *Conn) saslQuitCheck() error {
	select {
	case <-c.shouldQuit:
		c.conn.Close()
		return errSaslQuit
	default:
		return nil
	}
}

// saslTemporary reports whether the mechanism marks its last failure as
// temporary (optional interface; mechanisms without it are treated as
// reporting permanent failures).
func saslTemporary(sasl SASLClient) bool {
	marker, ok := sasl.(interface{ Temporary() bool })
	return ok && marker.Temporary()
}

// sendSaslRequest writes one GetSASLRequest and reads the SetSASLResponse.
// The returned challenge is nil when the server sent the final null-token
// packet.
func (c *Conn) sendSaslRequest(token []byte) ([]byte, error) {
	req := getSaslRequest{Token: token}
	xid := c.nextXid()
	header := requestHeader{Xid: xid, Opcode: opSasl}

	// Outgoing limits: the token must be representable as a Jute frame, and
	// the request must fit the connection's send buffer just like sendData.
	// The exchange runs before the send loop owns c.buf.
	if saslRequestTooLarge(len(token)) {
		return nil, ErrShortBuffer
	}
	if c.buf != nil && saslRequestOverhead+len(token) > len(c.buf) {
		return nil, ErrShortBuffer
	}
	buf := make([]byte, saslRequestOverhead+len(token))
	nh, err := encodePacket(buf[4:], &header)
	if err != nil {
		return nil, err
	}
	nr, err := encodePacket(buf[4+nh:], &req)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(buf[:4], uint32(nh+nr))

	// recvTimeout per operation rather than authenticate()'s recvTimeout*10:
	// a dead peer must not hold this exchange hostage for minutes.
	c.conn.SetWriteDeadline(time.Now().Add(c.recvTimeout))
	_, err = c.conn.Write(buf[:4+nh+nr])
	c.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return nil, err
	}

	c.conn.SetReadDeadline(time.Now().Add(c.recvTimeout))
	defer c.conn.SetReadDeadline(time.Time{})
	for {
		lenBuf := make([]byte, 4)
		if _, err := io.ReadFull(c.conn, lenBuf); err != nil {
			return nil, err
		}
		blen := int(binary.BigEndian.Uint32(lenBuf))
		if blen < 16 || blen > c.saslPacketLimit() {
			return nil, ErrShortBuffer
		}
		body := make([]byte, blen)
		if _, err := io.ReadFull(c.conn, body); err != nil {
			return nil, err
		}

		res := responseHeader{}
		if _, err := decodePacket(body[:16], &res); err != nil {
			return nil, err
		}
		if res.Xid == -1 {
			if err := c.handleWatcherEvent(body[16:]); err != nil {
				return nil, err
			}
			continue
		}
		if res.Xid != xid {
			// Anything other than an asynchronous notification or the SASL
			// response is a broken server or broken framing. Treat it as a
			// connection failure and retry, not as a server SASL rejection.
			return nil, fmt.Errorf("%w: reply xid %d does not match request xid %d", errXidMismatch, res.Xid, xid)
		}
		if res.Err != errOk {
			return nil, res.Err.toError()
		}
		// The token length is decoded by hand rather than through the shared
		// Jute decoder: the decoder allocates the declared length before
		// checking that the frame actually carries those bytes, and this runs
		// before authentication on whatever the server sends first.
		//
		// A null token (wire length -1) decodes to nil; an empty but present
		// token decodes to a non-nil empty slice.
		return decodeSaslToken(body[16:])
	}
}

// decodeSaslToken reads a Jute u8-buffer field with validated bounds: a
// signed length, negative meaning null, and the declared bytes must be
// inside the frame. The whole record must be consumed.
func decodeSaslToken(record []byte) ([]byte, error) {
	if len(record) < 4 {
		return nil, ErrShortBuffer
	}
	length := int(int32(binary.BigEndian.Uint32(record[:4])))
	if length < 0 {
		if length != -1 {
			return nil, ErrShortBuffer
		}
		if len(record) != 4 {
			return nil, ErrShortBuffer
		}
		return nil, nil // null token: the final packet
	}
	if 4+length != len(record) {
		return nil, ErrShortBuffer
	}
	return record[4 : 4+length], nil
}
