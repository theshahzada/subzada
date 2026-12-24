package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const templateHead = `# Subzada configuration. Every setting is optional.
# Reference: docs/configuration.md

# Changes to the built-in defaults, for example:
# defaults:
#   dns_rate: 300        # DNS queries per second over all resolvers
#   probe_rate: 40       # HTTP requests per second over all hosts
#   resolvers: [1.1.1.1, 8.8.8.8]

# API keys. A source takes one key or a list; Subzada moves on to the next key
# when one is rejected or out of quota. The environment variable
# SUBZADA_KEY_<SOURCE> overrides an entry. Keep this file private.
keys:
`

const templateTail = `
# Request limits for single sources: <n>/s, <n>/m or <n>/h.
# rates:
#   hackertarget: 2/m

# Where --notify sends changes: a Discord or Slack webhook, or any address that
# accepts JSON. The variable SUBZADA_WEBHOOK overrides this.
# webhooks: [https://hooks.example.com/abc]

# Optional language model for --ai and "subzada report --ai" (see docs/ai.md).
# Keys come only from environment variables, never from this file.
# ai:
#   provider: ollama        # ollama, openai (any compatible API) or anthropic
#   model: ""               # empty: Ollama's first installed model
#   allow_remote: false     # needed for any service outside this network
#   redact: false           # hide the domain from the model

# Your own profiles, selected with --profile <name>.
# profiles:
#   bounty:
#     brute: true
#     probe: true
#     headers: {X-Bug-Bounty: your-handle}
`

// WriteTemplate creates a commented configuration file that only its owner can
// read. It never overwrites a file. sources lists the sources that take a key,
// with their web sites.
func WriteTemplate(path string, sources [][2]string) error {
	var b strings.Builder
	b.WriteString(templateHead)
	for _, s := range sources {
		fmt.Fprintf(&b, "  %-16s \"\"  # %s\n", s[0]+":", s[1])
	}
	b.WriteString(templateTail)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
