# Writing a source plugin

A plugin is a YAML file in the `plugins` directory next to your `config.yaml`
(`subzada config path` shows the place). It appears in `subzada sources`, and
`subzada sources test -s <name>` tries it. It gets the same rate limits,
retries, key rotation and scope checks as the built-in sources.

There are two examples in [examples/plugins](../examples/plugins).

| Field | Meaning |
|---|---|
| `name` | required; 2 to 32 characters: a-z, 0-9, `-`, `_` |
| `url` or `command` | exactly one: an address, or a program with its arguments as a list |
| `method`, `headers`, `body` | details of the request |
| `extract` | `text` (default) finds every name of the domain; `json` uses `path`; `regex` uses `pattern` |
| `path` | for `json`: keys joined by dots, `*` for every element |
| `pattern` | for `regex`: a regular expression with one group |
| `relative` | `true` when values are labels such as `www` instead of whole names |
| `key` | `none` (default), `optional` or `required` |
| `rate`, `timeout` | such as `30/m` and `45s`; default 1/s and 45s |
| `category` | `ct`, `pdns`, `archive`, `scan`, `search`, `code` or `custom` |
| `reserve` | `true` to use it only when other sources fail or find little |
| `subzones` | `true` when asking for a sub-zone can find more |
| `website` | shown in the list |

`{{domain}}` and `{{key}}` are replaced in `url`, `headers` and `body`, and
`{{domain}}` in `command`. Commands never receive a key.

A `command` plugin runs a program with your rights. Only use plugin files that
you trust.
