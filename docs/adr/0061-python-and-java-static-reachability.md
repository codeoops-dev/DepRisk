# ADR 0061: Multi-Language Static Reachability for Python and Java

- **Status:** Accepted (S65, `v1.5.0`)
- **Context:** DepRisk already supports offline dependency ingestion and OSV matching for Python/PyPI (ADR 0053) and Java/Maven (ADR 0059), while `deprisk-reach` previously analyzed only C# (ADR 0012) and JavaScript/TypeScript (ADR 0019). Users scanning PyPI and Maven projects received `unknown (no-analyzer-for-ecosystem)` for all reachability queries.

## Decision

Extend the existing Rust `deprisk-reach` binary (maintaining `#![forbid(unsafe_code)]`, Rust `1.89.0` pin, and the shared `reach::label_targets` BFS engine) with two conservative static front-ends:

1. **Python (`language: "python"`, ecosystem `pypi`):**
   - Grammar: `tree-sitter-python` (`0.23.x`, compatible with `tree-sitter 0.26` and `tree-sitter-language 0.1.5`).
   - Symbol syntax: dotted ASCII identifiers with at least two segments (`module.func`, `pkg.sub.Class.method`, `module.*`, `pkg.Class.*`).
   - Entrypoints:
     - `auto`: modules not imported by other project modules, modules with `if __name__ == "__main__":`, top-level `main()` functions, and decorated functions/methods (`@app.route`, `@router.get`, `@click.command`, `@celery.task`, etc.).
     - `public-api`: all `<module>` nodes and non-underscore-prefixed functions/methods.
     - `none`: explicit `path/to/file.py::name`, `path/to/file.py::Class.method`, or `path/to/file.py::*`.
   - Conservatism: `eval`, `exec`, `compile`, `getattr`, `setattr`, `delattr`, `__import__`, `importlib.import_module`, `globals`, `locals`, and dynamic subscript calls increment `reflectionSites` and record `Uncertainty::Reflection` (`unknown / unresolved-reflection`, never unsound `unreachable`). Wildcard imports (`from mod import *`) emit dynamic edges; unresolved receivers whose attribute name matches a target member record `Uncertainty::NameMatch` (`unknown / unresolved-receiver`).
   - Directory hygiene: skips `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `site-packages`, `dist`, `build`, and `.eggs`.

2. **Java (`language: "java"`, ecosystem `maven`):**
   - Grammar: `tree-sitter-java` (`0.23.x`, compatible with `tree-sitter 0.26` and `tree-sitter-language 0.1.5`).
   - Symbol syntax: identical to C# dotted FQNs (`package.Class.method`, `package.Class.#ctor`, `package.Class.*`). Symbol map entries for `language: "java"` accept Maven `groupId:artifactId` package identifiers.
   - Entrypoints:
     - `auto`: `public static void main(...)`, framework-annotated classes/methods (`@RestController`, `@Controller`, `@RequestMapping`, `@GetMapping`/`@PostMapping`/etc., `@Path`, `@WebServlet`, `@Scheduled`, `@EventListener`, `@KafkaListener`, `@SpringBootApplication`), and `HttpServlet` subclasses.
     - `public-api`: `public` methods and constructors of `public` types.
     - `none`: explicit `package.Class.method` or `package.Class.*`.
   - Conservatism: `Class.forName`, `Method.invoke`, `Constructor.newInstance`, `Class.newInstance`, `getMethod`/`getDeclaredMethod`, `Proxy.newProxyInstance`, and `MethodHandles.lookup` increment `reflectionSites` and record `Uncertainty::Reflection`. Interface/subclass overrides and method references (`::`) emit `EdgeKind::Dynamic` edges.
   - Directory hygiene: skips `target`, `build`, `.gradle`, `.mvn`, `.idea`, and `.settings`.

3. **.NET CLI, MCP, and Schema Integration:**
   - `SymbolLanguages` adds `python` and `java`; `ReachService.LanguageOf` maps `pypi -> python` and `maven -> java`.
   - `SymbolMapLoader`, `SymbolTemplate`, `SymbolMiner`, `SymbolMineService`, `ReachProtocol`, and `McpCommand` (`deprisk_reach`) support all four languages.
   - `schemas/reach-request.v1.schema.json`, `schemas/reach-result.v1.schema.json`, and `schemas/symbol-map.v1.schema.json` add `"python"` and `"java"` as backward-compatible additive enum values.

## Consequences

- Python/PyPI and Java/Maven projects gain full offline static reachability across `reach`, `rank --symbols`, `explain`, `vex`, `ci`, `symbols template|check|mine`, and `deprisk mcp`.
- No unsound `unreachable` verdicts are emitted in the presence of dynamic/reflective constructs, parse errors, skipped files, or incomplete symbol lists.
- All 7 bundled platform binaries continue to build with Rust `1.89.0` and `#![forbid(unsafe_code)]`, with smoke tests for all 4 languages in `analyzer-build.yml`.
