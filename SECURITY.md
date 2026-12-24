# Security

## Reporting a problem

Please do not open a public issue. Use "Report a vulnerability" on the Security
tab of the repository. Include the version, the command and what happened.
Only the latest release gets fixes.

Examples of what matters: an API key that shows up in output, a scanned host that
can change files or run code on the computer of the user or in the HTML report,
and requests that leave the scope.

You can expect a first answer within two weeks. Please give us time to publish a fix
before you write about the problem. Test only with your own systems and data.

## Keeping your keys safe

- Enter keys with `subzada setup`, which does not show them, or set environment
  variables. [.env.example](.env.example) lists the names. Never commit real values.
- `config.yaml` is created so that only you can read it. Subzada warns when others can.
- Keys are sent only to their own service, and not along with a redirect to another host or
  to an unencrypted address. They do not appear in results, errors or answers to AI agents.
- A key that was published anywhere is lost: revoke it at the service. Deleting the text is
  not enough, because Git and copies keep it.

## What protects you, and what does not

- Web servers and DNS of a target are not trusted. Without `--probe-private`, probing, zone
  transfers and the browser for screenshots contact public addresses only.
- With `--proxy`, your proxy makes the connections. For screenshots it then decides alone
  which addresses are reached.
- Probing accepts invalid certificates in order to report them. Someone between you and the
  target can therefore read what you add with `--header`. Use no valuable session there.
- An AI agent can only read results and scan domains that you list with `--allow`. It cannot run
  commands or choose files. Its text can still be influenced by names and titles
  from scanned systems.
- Files you write with `--output` can be read by other users of the computer if the folder allows it.
- Plugins with `command` run with your rights. Use only files that you trust.
- Releases have checksums and a signed record of their build:
  `gh attestation verify <file> --repo theshahzada/subzada`.

## Using Subzada responsibly

Scan only domains that you own or are authorized to test. Active modes send many
DNS queries, and probing contacts web servers. In some places doing that without
permission is against the law. Start with `--passive` or `--profile gentle`, and
follow the rules of the program or contract you work under.
