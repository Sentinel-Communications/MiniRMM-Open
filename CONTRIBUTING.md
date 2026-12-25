# Contributing

Thank you for helping. Bug reports, fixes and ideas are all welcome.

- **Bugs:** open an issue with what you did, what you expected and what happened, plus the server and agent versions and the host's OS.
- **Security problems:** please report them privately, as [SECURITY.md](SECURITY.md) explains.
- **Bigger changes:** open an issue first so we can agree on the approach before you spend time on it. MiniRMM aims to stay small: two binaries, SQLite, no external services.

## Building and testing

You need Go 1.26 and `make`. Once the Go modules are downloaded, building and testing need no network access, and the tests never talk to real services: Proxmox, SNMP, ntfy, email and GitHub are all faked.

```bash
make test        # go vet for Windows, then every test
make vet         # go vet, Linux and Windows
make all         # build the server and agents into dist/
```

`internal/loadtest` plays thousands of agents against a test server of its own and measures it: how much CPU, memory and disk it takes, and how fast it answers. Its first lines say how to run it. Use it when you change what happens at every check-in.

Run `gofmt -w` on what you change. Every pull request runs the same tests on GitHub.

## Guidelines

- **Keep the safeguards.** Approvals, patch limits on the agent, the console and script switches, signature checks and the hosts' local opt-outs exist on purpose. A change that weakens one needs a strong reason, stated in the pull request.
- **The agent update path is special.** Agents in the field must always be able to update to the next release. A change to update checks, signatures or the agent protocol needs a test showing that an agent of the previous version can still update.
- **Plain words in the dashboard.** Short sentences, no jargon where a plain word works, and say what will happen before it happens.
- **No inline styles or scripts** in templates: the content security policy forbids them, and a test checks it.
- **Tests for what you change,** using the fakes in the repository rather than real services.

## Licence

MiniRMM is licensed under the AGPL-3.0. By sending a contribution you agree that it is released under the same licence.
