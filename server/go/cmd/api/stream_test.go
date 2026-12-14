package main

import "testing"

func TestHubPublishCoalescesAndUnsubscribes(t *testing.T) {
	h := newHub()
	ch, unsub := h.subscribe("s1")
	h.publish("s1")
	h.publish("s1") // must not block on a full buffer
	h.publish("other")
	select {
	case <-ch:
	default:
		t.Fatal("expected notification")
	}
	select {
	case <-ch:
		t.Fatal("notifications should coalesce")
	default:
	}
	unsub()
	if h.count("s1") != 0 {
		t.Fatal("unsubscribe should remove subscriber")
	}
	h.publish("s1")
}
