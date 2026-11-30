//go:build demo

package watch

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The demonstration connects only to hosts this project owns and keeps
// nothing: Watch runs nothing there, sends nothing, and refuses to start.
func TestTheDemonstrationDoesNotWatch(t *testing.T) {
	ch := &said{}
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	s := newService(t, a, domains{{Name: "denyfirst.dev"}}, &history{}, ch)
	_ = s.Settings.Choose(true, 0)

	done := make(chan struct{})
	go func() { s.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watch kept a schedule on the demonstration")
	}
	if err := s.Start(); !errors.Is(err, ErrOff) {
		t.Errorf("a run started on the demonstration: %v", err)
	}
	if _, err := s.Test(context.Background()); !errors.Is(err, ErrOff) {
		t.Errorf("a test message was sent on the demonstration: %v", err)
	}
	if s.send(context.Background(), MessageTest) || len(ch.all()) != 0 || len(a.asked) != 0 {
		t.Error("the demonstration sent or checked something")
	}
}
