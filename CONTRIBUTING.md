# Contributing

Bug reports, sources and fixes are welcome.

```
go vet ./...
gofmt -l .          # must print nothing
go test ./...
```

## Adding a source

1. Try it as a [plugin](docs/plugins.md) first. That may be all you need.
2. Otherwise add a function to `internal/source/builtin.go` (no key) or
   `keyed.go`, and a prepared response to `builtin_test.go`.
3. Add it to [docs/sources.md](docs/sources.md) and say whether you tried it for
   real.

Sources must use an official API or a page whose terms allow it, and stay within
the published limits. Do not add anything that solves CAPTCHAs or hides who is
asking.

## Changes in general

- Explain why in the pull request, and add a test that fails without the change.
- Keep dependencies few. Ask first before adding one.
- Never put real keys, or results about domains of other people, into tests or
  issues.
- By contributing you agree to the [MIT License](LICENSE).
