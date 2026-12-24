# The story behind Subzada

*Every domain has its heirs.*

## The name

*Shahzada* is the Persian word for a prince, also used in Urdu and other
languages. It is made of *shah*, king, and *zada*, born of. **Subzada** puts
*sub*, as in subdomain, in the place of the king: born of the domain.

It is also a signature. Subzada was created by Shahriar Khan, who is
[@theshahzada](https://github.com/theshahzada) on GitHub.

## The tale

Every root domain is a throne. The day it is registered, it rules alone. Then
the family grows. `www` is the firstborn, known to everyone. `mail` and `api`
follow and take up their duties. `dev` is sent away to be raised in private, and
`staging-old` is given a room in the east wing that nobody visits any more.

Years pass and people leave. The family tree in the hall shows five names, but
the kingdom has fifty heirs. Some hold keys to the treasury, some left their door
open, and some point to houses that were torn down long ago. The ruler cannot
protect heirs whose names are forgotten.

So a genealogist is called. They do not kick in doors. They read the public
records, ask many witnesses and compare what each one says. They know that
impostors will turn up, because in some kingdoms every stranger who gives a name
is told "yes, you belong here". So they ask for proof. In the end they
put a family tree on the table, with the evidence for every name on it and an
honest note about how many are probably still missing.

That genealogist is Subzada.

## What the tale means in the tool

| In the tale | In Subzada |
|---|---|
| The throne | the root domain, `example.com` |
| The heirs | its subdomains |
| Public records and witnesses | up to 41 passive sources, and what they agree on |
| Asking whether an heir lives | DNS checks with several resolvers |
| Impostors | wildcard answers, which say yes to every name |
| Houses torn down long ago | dangling aliases, which may allow a takeover |
| Visiting the heirs | HTTP probing, only when you ask for it |
| The family chronicle | the history of your scans, and what changed |
| Proof of descent | `subzada explain <host>` |
| "Some are still missing" | the coverage estimate |

## What follows from it

A genealogist who invents ancestors is worthless. Three rules come from that:

1. **Evidence before numbers.** A short list of real names is better than a long
   one full of guesses.
2. **Say what is not known.** "Could not be checked" is not "does not exist", and
   a failed source is reported as failed.
3. **Come as a guest.** Subzada sends nothing to the target's web servers unless
   told to, limits its speed, and is meant for domains that you own or are
   authorized to test.
