package auth

import (
	"context"
	"sync"
	"time"
)

// keystoneTimeout bounds a request to Keystone, which is detached from the contexts of its callers.
const keystoneTimeout = 120 * time.Second

// session is what one request to Keystone returns. It is never modified.
type session struct {
	token     string
	expiresAt time.Time
	catalog   []catalogService
}

// flight is a request to Keystone in progress. session and err are set before done is closed.
type flight struct {
	done    chan struct{}
	session *session
	err     error
}

// sessionCache keeps the last session. A failed request is not kept.
type sessionCache struct {
	mu      sync.Mutex // guards the fields below
	current *session
	pending *flight
}

// get returns the current session, if it is still usable, or waits for a new one. Only one
// request runs at a time, and every caller stops waiting when its own ctx is done.
func (c *sessionCache) get(
	ctx context.Context,
	usable func(*session) bool,
	request func(context.Context) (*session, error),
) (*session, error) {
	c.mu.Lock()
	if c.current != nil && usable(c.current) {
		defer c.mu.Unlock()
		return c.current, nil
	}
	f := c.pending
	if f == nil {
		f = &flight{done: make(chan struct{})}
		c.pending = f
		go c.run(context.WithoutCancel(ctx), f, request)
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.session, f.err
	case <-ctx.Done():
		return nil, requestError(ctx.Err())
	}
}

// drop forgets the current session if it has this token.
func (c *sessionCache) drop(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil && c.current.token == token {
		c.current = nil
	}
}

func (c *sessionCache) run(ctx context.Context, f *flight, request func(context.Context) (*session, error)) {
	ctx, cancel := context.WithTimeout(ctx, keystoneTimeout)
	defer cancel()

	f.session, f.err = request(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	if f.err == nil {
		c.current = f.session
	}
	c.pending = nil
	close(f.done)
}
