package watch

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Settings keeps what the operator chose and the dates Watch needs to keep
// its word across a restart: whether it is on, at which hour it checks, the
// day it first checked, the day it last checked and the day it last sent a
// message.
//
// A small file beside the access file, written whole and renamed into place,
// readable by this user alone. It holds no domain, no name, no host and no
// finding: what Watch found is in History, sealed under the password, and
// nowhere else. Off when the file is missing, unreadable or says anything
// else: the schedule that connects to servers every day is the one that has
// to be chosen, never the one a broken file falls into.
type Settings struct {
	// Path is the file. Empty keeps everything in memory, for tests.
	Path string

	mu   sync.Mutex
	file settingsFile
}

// DefaultHour is the hour a schedule turned on without one checks at, in UTC.
const DefaultHour = 6

const maxSettings = 1 << 10

type settingsFile struct {
	On   bool `json:"on"`
	Hour int  `json:"hour"`

	// Since is the day the first scheduled check ran; LastRun the day the
	// latest one did; LastMessage the day a message was last sent. Dates,
	// never times, as everything else this project keeps.
	Since       string `json:"since,omitempty"`
	LastRun     string `json:"lastRun,omitempty"`
	LastMessage string `json:"lastMessage,omitempty"`

	// Ran is how much the latest run checked, so that the page can still say
	// it after a restart. How much, never what it found: the number of
	// things to look at, like the things themselves, is behind the password
	// in History and nowhere on disk in the clear.
	Ran *Ran `json:"ran,omitempty"`
}

// Ran is how much one run checked: on which day, how many domains and hosts
// on the operator's network, how many checks, and how many of those could
// not run. Nothing about the domains or the hosts.
type Ran struct {
	Date    string `json:"date"`
	Domains int    `json:"domains"`
	Hosts   int    `json:"hosts,omitempty"`
	Checks  int    `json:"checks"`
	NotRun  int    `json:"notRun"`
}

// maxCount bounds a count read back from the file: more than any run makes.
const maxCount = 1 << 20

var day = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// Load reads the file. A missing one is the default: off, at DefaultHour.
func (s *Settings) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.file = settingsFile{Hour: DefaultHour}
	if s.Path == "" {
		return nil
	}
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("watch: the settings file could not be read")
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, maxSettings))
	dec.DisallowUnknownFields()
	var got settingsFile
	if err := dec.Decode(&got); err != nil || !got.valid() {
		return errors.New("watch: the settings file is not one this version wrote")
	}
	s.file = got
	return nil
}

func (f settingsFile) valid() bool {
	if f.Hour < 0 || f.Hour > 23 {
		return false
	}
	for _, d := range []string{f.Since, f.LastRun, f.LastMessage} {
		if d != "" && !day.MatchString(d) {
			return false
		}
	}
	if r := f.Ran; r != nil {
		if !day.MatchString(r.Date) {
			return false
		}
		for _, n := range []int{r.Domains, r.Hosts, r.Checks, r.NotRun} {
			if n < 0 || n > maxCount {
				return false
			}
		}
		if r.NotRun > r.Checks {
			return false
		}
	}
	return true
}

func (s *Settings) read() settingsFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file
}

// On reports whether the schedule is on.
func (s *Settings) On() bool { return s.read().On }

// Hour is the hour, in UTC, the schedule checks at.
func (s *Settings) Hour() int { return s.read().Hour }

// Choose records the operator's choice, on disk first: a choice that did not
// reach the disk is not reported as made.
func (s *Settings) Choose(on bool, hour int) error {
	if hour < 0 || hour > 23 {
		return errors.New("watch: an hour is 0 to 23")
	}
	return s.change(func(f *settingsFile) {
		f.On = on
		f.Hour = hour
	})
}

// ran records a run on today, the first one, and how much it checked.
func (s *Settings) ran(today string, how Ran) error {
	return s.change(func(f *settingsFile) {
		if f.Since == "" {
			f.Since = today
		}
		f.LastRun = today
		how.Date = today
		f.Ran = &how
	})
}

// sent records a message sent on today.
func (s *Settings) sent(today string) error {
	return s.change(func(f *settingsFile) { f.LastMessage = today })
}

func (s *Settings) change(edit func(*settingsFile)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.file
	edit(&next)
	if s.Path != "" {
		if err := write(s.Path, next); err != nil {
			return err
		}
	}
	s.file = next
	return nil
}

func write(path string, f settingsFile) error {
	body, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".watch-*.tmp")
	if err != nil {
		return errors.New("watch: the choice could not be kept")
	}
	name := tmp.Name()
	_, werr := tmp.Write(body)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(name)
		return errors.New("watch: the choice could not be kept")
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return errors.New("watch: the choice could not be kept")
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return errors.New("watch: the choice could not be kept")
	}
	return nil
}
