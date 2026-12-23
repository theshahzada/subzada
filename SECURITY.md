# Security

## Reporting a problem

Please do not open a public issue. Use "Report a vulnerability" on the Security
tab of the repository. Include the version, the command and what happened.
Only the latest release gets fixes.

Examples of what matters: an API key that shows up in output, a scanned host that
can change files or run code on the computer of the user or in the HTML report,
and requests that leave the scope.

## Using Subzada responsibly

Scan only domains that you own or are authorized to test. Active modes send many
DNS queries, and probing contacts web servers. In some places doing that without
permission is against the law. Start with `--passive` or `--profile gentle`, and
follow the rules of the program or contract you work under.
