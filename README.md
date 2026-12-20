# OPA Rego training course: companion repo

All policies, tests, sample inputs and solutions for the
[OPA Rego training course](https://claude.ai/artifact/H2Ng7ThgiFP7NdsgLXZ7EN),
in one repo you can run on macOS, Linux or Windows.

Every folder passes `opa check --strict`, `opa test` with 100% coverage, and Regal lint
on OPA 1.23 (Rego v1).

## Layout

```
.
├── modules/                    Worked examples from each module, with tests
│   ├── 01-fundamentals/        input, rules, defaults        (inputs/ = sample input.json)
│   ├── 02-rule-types/          deny sets, partial objects, else
│   ├── 03-data-rbac/           RBAC with data.json
│   ├── 04-iteration/           some, every, comprehensions   (inputs/deploy.json)
│   ├── 05-builtins/            functions, strings, time, JWT
│   ├── 06-testing/             table-driven tests, mocking time
│   └── 07-production/
│       ├── bundle/             bundle layout with .manifest
│       ├── conftest/           Conftest policy for Kubernetes YAML
│       └── config.yaml         OPA server config (bundles + decision logs)
├── solutions/                  Answers to the exercises, each with tests
├── capstone/
│   ├── starter/                Your work goes here (tests fail until you finish)
│   └── solution/               Reference solution
├── Makefile                    Tasks for macOS and Linux
├── make.ps1                    The same tasks for Windows PowerShell
├── .github/workflows/ci.yml    CI on Ubuntu and Windows, plus Regal lint
└── .regal/config.yaml          Lint settings
```

## Install OPA

You need OPA 1.0 or later. Check with `opa version`, which should show `Rego Version: v1`.

| OS | Install |
| --- | --- |
| macOS | `brew install opa` |
| Linux | `curl -L -o opa https://github.com/open-policy-agent/opa/releases/latest/download/opa_linux_amd64_static && chmod +x opa && sudo mv opa /usr/local/bin/` |
| Windows (winget) | `winget install --id open-policy-agent.opa -e`, then open a new terminal |
| Windows (manual) | Download `opa_windows_amd64.exe` from the [releases page](https://github.com/open-policy-agent/opa/releases), rename it `opa.exe`, put it in a folder such as `C:\tools`, and add that folder to your PATH |

If OPA isn't on your PATH, point the task runners at it:
`OPA=/path/to/opa make test` or `$env:OPA = "C:\tools\opa.exe"; .\make.ps1 test`.

Optional: install [Regal](https://github.com/open-policy-agent/regal) for `lint`, and the
VS Code OPA extension (this repo recommends it when you open the folder).

## Quick start

macOS and Linux:

```bash
make help
make ci          # format check, strict check, tests, 100% coverage
```

Windows (PowerShell):

```powershell
.\make.ps1 help
.\make.ps1 ci
```

If PowerShell refuses to run the script, allow it for this window only:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.
Git Bash and WSL users can use the Makefile instead.

## Tasks

| Task | What it does |
| --- | --- |
| `fmt` | Format every Rego file in place |
| `fmt-check` | Fail if any file needs formatting |
| `check` | `opa check --strict` on every folder |
| `test` | Run all module, solution and capstone-solution tests |
| `coverage` | Fail if any test folder is under 100% coverage |
| `lint` | Regal lint (skipped if Regal isn't installed) |
| `ci` | `fmt-check`, `check`, `test` and `coverage` |
| `bundle` | Build `bundle.tar.gz` from `modules/07-production/bundle` |
| `serve` | Build and serve the bundle on `127.0.0.1:8181` |
| `query` | Ask the running server whether alice may read her salary |
| `bench` | Benchmark the Module 3 RBAC decision |
| `capstone` | Run the acceptance tests against `capstone/starter` |
| `capstone-coverage` | Coverage for your capstone policy |
| `clean` | Remove build output |

Use `make <task>` on macOS and Linux, or `.\make.ps1 <task>` on Windows.
Change the port with `make serve PORT=8282` or `.\make.ps1 serve -Port 8282`.

## Working through the course

1. Read a module in the course doc, then open the matching `modules/` folder.
2. Run its examples by hand, for example:
   `opa eval -d modules/01-fundamentals --ignore inputs -i modules/01-fundamentals/inputs/input.json "data.httpapi.authz.allow"`
3. Try the exercises in a scratch folder, then compare with `solutions/`.
4. For the capstone, edit `capstone/starter/policy.rego` and run `make capstone`
   until all 5 tests pass, then `make capstone-coverage`.

Sample inputs are kept in `inputs/` folders and passed with `--ignore inputs`.
Without that flag, OPA would load them as data alongside the policy.

On Windows, use double quotes around queries in `cmd.exe`. PowerShell accepts single or double quotes.

## Continuous integration

`.github/workflows/ci.yml` runs `make ci` on Ubuntu and `.\make.ps1 ci` on Windows,
using `open-policy-agent/setup-opa`, plus a Regal lint job. Push the repo to GitHub
and it runs on every push to `main` and every pull request.

`.gitattributes` forces LF line endings so `opa fmt --fail` gives the same answer on Windows.
