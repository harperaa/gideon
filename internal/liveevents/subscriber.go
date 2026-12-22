package liveevents

import "sync"

// message is one encoded tracer event. data is shared between subscribers and
// must not be modified.
type message struct {
	id   uint64
	data []byte
}

// subscriber is a bounded queue between the tracer and one SSE client.
type subscriber struct {
	maxEvents int
	maxBytes  int
	// wake holds a token while the queue may have messages.
	wake chan struct{}

	mu      sync.Mutex
	queue   []message
	bytes   int
	dropped uint64
}

func newSubscriber(maxEvents, maxBytes int) *subscriber {
	return &subscriber{
		maxEvents: maxEvents,
		maxBytes:  maxBytes,
		wake:      make(chan struct{}, 1),
	}
}

// push appends msg and drops the oldest messages beyond the limits. The newest
// message is always kept, even when it is larger than maxBytes on its own.
func (s *subscriber) push(msg message) {
	s.mu.Lock()
	s.queue = append(s.queue, msg)
	s.bytes += len(msg.data)
	for len(s.queue) > 1 && (len(s.queue) > s.maxEvents || s.bytes > s.maxBytes) {
		s.removeOldest()
		s.dropped++
	}
	s.mu.Unlock()
	s.signal()
}

// pop returns the oldest message, or a zero message when the queue is empty,
// and reports whether more are queued.
func (s *subscriber) pop() (msg message, more bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return message{}, false
	}
	msg = s.removeOldest()
	return msg, len(s.queue) > 0
}

// removeOldest must be called with mu held and a non-empty queue.
func (s *subscriber) removeOldest() message {
	msg := s.queue[0]
	s.queue[0] = message{} // release the payload
	s.queue = s.queue[1:]
	s.bytes -= len(msg.data)
	return msg
}

// signal marks the queue as non-empty without ever blocking.
func (s *subscriber) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *subscriber) droppedCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}
