package main

import (
	"bytes"
	"io"
)

// scripted returns a prompter that reads secrets and lines from the given
// answers, in order, and writes its prompts to out.
func scripted(out *bytes.Buffer, secrets, lines []string) prompter {
	return prompter{
		out: out,
		readSecret: func() ([]byte, error) {
			if len(secrets) == 0 {
				return nil, io.EOF
			}
			s := secrets[0]
			secrets = secrets[1:]
			return []byte(s), nil
		},
		readLine: func() (string, error) {
			if len(lines) == 0 {
				return "", io.EOF
			}
			l := lines[0]
			lines = lines[1:]
			return l, nil
		},
	}
}
