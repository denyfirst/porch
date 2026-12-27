package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sarif"
)

// findingsFile is where -sarif asks for the findings to be written, beside the
// report, and empty where it was not given.
type findingsFile string

// write writes the findings of every report that was graded, and returns the
// status the run ends with: the one it was given, or an error where a file
// that was asked for could not be written.
//
// A report that failed or graded nothing is left out and said to be, since the
// tools that read this file take a list without a finding as that finding put
// right (internal/sarif). Where that leaves none, no file is written.
func (f findingsFile) write(stderr io.Writer, reports []sarif.Report, status int) int {
	if f == "" {
		return status
	}
	var graded []sarif.Report
	for _, r := range reports {
		if r.Verdict == policy.Ungraded {
			fmt.Fprintf(stderr, "-sarif: %s is left out: a check that did not finish, or graded nothing, has no list of findings\n", r.Target)
			continue
		}
		graded = append(graded, r)
	}
	if len(graded) == 0 {
		fmt.Fprintf(stderr, "-sarif: %s was not written\n", string(f))
		return status
	}
	log, err := sarif.Write(version, graded)
	if err == nil {
		err = replace(string(f), log)
	}
	if err != nil {
		fmt.Fprintf(stderr, "-sarif: %v\n", err)
		return exitError
	}
	return status
}

// replace writes a file whole or not at all, readable by its owner alone: it
// names what is weak before anybody has put it right.
func replace(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".porch-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone already where the rename succeeded
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
