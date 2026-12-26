package smart

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUnansweredClosesInARowRuleTheNodeOut(t *testing.T) {
	var w UnansweredWatch
	now := time.Now()

	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
	// neither another port, another node nor another site adds to the count
	require.False(t, w.NoteUnanswered("example.com", "node-a", 587, now))
	require.False(t, w.NoteUnanswered("example.com", "node-b", 465, now))
	require.False(t, w.NoteUnanswered("example.org", "node-a", 465, now))
	// an answer on another port does not clear it
	w.NoteAnswered("example.com", "node-a", 443)
	require.True(t, w.NoteUnanswered("example.com", "node-a", 465, now))
	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now), "a ruling starts the count over")
}

func TestAnAnswerOrTimeForgetsUnansweredCloses(t *testing.T) {
	var w UnansweredWatch
	now := time.Now()

	w.NoteAnswered("example.com", "node-a", 465) // the zero value is usable
	for range 5 {
		require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
		require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
		w.NoteAnswered("example.com", "node-a", 465)
	}

	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now))
	require.False(t, w.NoteUnanswered("example.com", "node-a", 465, now.Add(unansweredStrikeTTL+time.Second)))
}

func TestUnansweredWatchIsBounded(t *testing.T) {
	var w UnansweredWatch
	now := time.Now()
	for i := range unansweredLimit + 50 {
		w.NoteUnanswered(fmt.Sprintf("%d.example.com", i), "node-a", 465, now.Add(time.Duration(i)))
	}
	require.Len(t, w.states, unansweredLimit)
	require.NotContains(t, w.states, unansweredKey{site: "0.example.com", node: "node-a", port: 465})
}
