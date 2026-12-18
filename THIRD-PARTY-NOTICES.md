# Third-Party Notices

ClauseGate's own source code is licensed under the MIT License (see `LICENSE`).
The project interacts with or depends on the following third-party software, runtimes, and models.
No third-party model weights, binaries, or proprietary assets are redistributed in this repository.

## Direct Runtime & Build Dependencies (npm)

1. **`@ai-openshell/sdk` (0.1.13)**
   - License: Apache-2.0
   - Source: https://github.com/ai-openshell/sdk-typescript
   - Usage: Pinned official TypeScript client and generated protobuf/Connect bindings for NVIDIA OpenShell Gateway RPCs.

2. **`@bufbuild/protobuf` (^2.17.0)** (transitive via `@ai-openshell/sdk`)
   - License: (Apache-2.0 AND BSD-3-Clause)
   - Source: https://github.com/bufbuild/protobuf-es

3. **`@connectrpc/connect` & `@connectrpc/connect-node` (^2.3.0)** (transitive via `@ai-openshell/sdk`)
   - License: Apache-2.0
   - Source: https://github.com/connectrpc/connect-es

4. **`yaml` (2.9.1)**
   - License: ISC
   - Source: https://github.com/eemeli/yaml
   - Usage: Strict YAML v1 serialization and round-trip verification for OpenShell policy files.

5. **`typescript` (5.9.3)** (devDependency)
   - License: Apache-2.0
   - Source: https://github.com/microsoft/TypeScript

6. **`@types/node` (24.19.5)** (devDependency)
   - License: MIT
   - Source: https://github.com/DefinitelyTyped/DefinitelyTyped

7. **`vite` (6.3.5)** (`inspector/` devDependency; zero runtime dependencies)
   - License: MIT
   - Source: https://github.com/vitejs/vite

## CI Proof Runtime Components (Installed Ephemerally in GitHub Actions Only)

8. **NVIDIA OpenShell & `openshell-prover` (v0.1.12)**
   - License: Apache-2.0
   - Source: https://github.com/ai-openshell/openshell (tag `v0.1.12`, commit `2b9b535669d7348d109ca3193a8114eb30d53435`)
   - Uses Z3 Theorem Prover (MIT License, https://github.com/Z3Prover/z3) inside `openshell-prover`.

9. **OpenClaw & `@openclaw/openshell-sandbox` (2026.12.15)**
   - License: MIT
   - Source: https://github.com/openclaw/openclaw
   - Installed only inside the ephemeral GitHub Actions `agent` job for Case D.

10. **Ollama & `qwen3:4b-instruct-2507-q4_K_M`**
   - Ollama License: MIT (https://github.com/ollama/ollama)
   - Qwen3 4B Instruct License: Apache-2.0 (https://ollama.com/library/qwen3:4b-instruct-2507-q4_K_M)
   - Pulled ephemerally inside the GitHub Actions `agent` job; weights are never committed or redistributed.

11. **Python `3.12-slim` Base Image**
    - License: Python Software Foundation License / Debian Free Software Guidelines (https://hub.docker.com/_/python)
    - Pinned by OCI index digest in `sandbox/Dockerfile`.

12. **OSV.dev Public Vulnerability API**
    - Source: https://api.osv.dev / https://osv.dev (CC-BY-4.0 / Apache-2.0 advisory metadata)
    - Queried live for single public advisory `GHSA-jfh8-c2jp-5v3q`.
