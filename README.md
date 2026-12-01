# cipherscope

<div align="center">
  <img src="https://raw.githubusercontent.com/script3r/cipherscope/main/cipherscope.png" alt="CipherScope Logo" width="350" height="350">
</div>

[![CI](https://github.com/script3r/cipherscope/actions/workflows/ci.yml/badge.svg)](https://github.com/script3r/cipherscope/actions/workflows/ci.yml)

`cipherscope` is a high-performance, command-line tool for scanning source code to detect the usage of cryptographic libraries and algorithms. The goal is to enable building an efficient, comprehensive cryptographic inventory. It uses language-aware static analysis powered by [Tree-sitter](https://tree-sitter.github.io/tree-sitter/) for high precision.

## Key Features

- **High Performance**: Parallelized scanning of large codebases.
- **Language-Aware**: Uses Tree-sitter parsers to reduce false positives by understanding code structure.
- **Inventory-First**: Focused on assembling a reliable crypto usage inventory across large repos.
- **Extensible Patterns**: Easily add new libraries and algorithms via a simple TOML configuration.
- **Broad Language Support**: Currently supports C, C++, Java, Python, Go, Swift, PHP, Objective-C, Rust, JavaScript, and TypeScript.
- **Developer Friendly**: JSONL output for easy integration with CI/CD pipelines and security tools.
- **Cross-Platform**: Native binaries for macOS, Linux, and Windows.

## How It Works

`cipherscope` operates in two main phases:

1.  **Discovery**: It walks the specified root directories in parallel, identifying source files based on their extensions. It respects `.gitignore` rules and can be configured to skip files that exceed a certain size to maintain speed.

2.  **Scanning**: Discovered files are processed in a thread pool:
    a.  **Anchor Hint**: A fast regex pre-scan checks for any potential library/API anchors. Files with no hints are skipped before AST parsing.
    b.  **Parsing**: Each file that passes the hint is parsed into an Abstract Syntax Tree (AST) using the relevant Tree-sitter grammar.
    c.  **Anchoring**: The scanner looks for "library anchors" (e.g., `import` or `#include` statements) that match known cryptographic libraries defined in `patterns.toml`.
    d.  **Algorithm Detection**: If an anchor is found, the scanner performs a deeper search within that file for specific algorithm usage patterns, such as function calls and constants.

Findings are streamed as JSONL to stdout for monitoring and processing.
For a deeper architecture overview, see `DESIGN.md`.

The CLI exits unsuccessfully if discovery, reading, parsing, or writing fails;
diagnostics go to stderr. Stdout may contain partial findings on failure. With
`--output`, results are staged beside the destination and replace it only after a
successful scan, preserving any previous inventory on failure. Output must be a
regular file, and existing source files or the custom patterns file cannot be
used as the destination. The destination directory must be writable.
On Windows, close open handles to an existing destination before scanning so it
can be replaced atomically.

## Installation

Ensure you have the Rust toolchain installed. You can install it from [rustup.rs](https://rustup.rs/).

Then, install `cipherscope` using `cargo`:
```bash
cargo install --path .
```

## Usage

```bash
cipherscope [OPTIONS]
```

### Options

- `-r, --roots <PATHS>`: One or more directories or source files to scan (default: `.`).
- `-e, --exclude <GLOBS>`: Globs relative to each directory root. `vendor/**` excludes files under that root's `vendor` directory. Use `**/vendor/**` to exclude files under `vendor` at any depth.
- `-p, --patterns <PATH>`: Path to a custom `patterns.toml` file (default: patterns embedded in the binary).
- `-o, --output <PATH>`: Output file path for JSONL results (default: stdout).
- `--threads <NUM>`: Maximum number of parallel threads to use.
- `-v, --progress`: Enable progress bars for discovery and scanning.
- `--gitignore[=<BOOL>]`: Respect `.gitignore` files (default: true; use `--gitignore=false` to disable).
- `--max-file-mb <MB>`: Skip files larger than this size in megabytes (default: 1).

An explicitly listed source file bypasses directory ignore rules and exclusion
globs. Overlapping roots scan each canonical source path once. Findings use the
path first discovered by the parallel walk. Separate hard-link paths are scanned
individually.

### Examples

**Scan the current directory and print results to the console:**
```bash
cipherscope
```

**Scan a specific project and save the output to a file:**
```bash
cipherscope --roots ~/projects/my-app -o my-app-crypto.jsonl
```

**Scan multiple directories at once:**
```bash
cipherscope --roots ~/projects/app1 --roots ~/projects/app2
```

**Scan a directory but exclude test and dependency folders:**
```bash
cipherscope --roots . --exclude '**/tests/**' --exclude '**/vendor/**'
```

**Skip oversized files (> 16 MB) during discovery:**
```bash
cipherscope --roots /path/to/repo --max-file-mb 16
```

The discovery progress will indicate how many files were skipped as oversized.

## Example Output

The output is a stream of JSONL objects, where each object represents a single finding.

**Library Finding:**
```json
{"assetType":"library","identifier":"OpenSSL","path":"/Users/user/dev/my-app/src/crypto.c","evidence":{"line":2,"column":1}}
```

**Algorithm Finding:**
```json
{"assetType":"algorithm","identifier":"AES-256-GCM","path":"/Users/user/dev/my-app/src/crypto.c","evidence":{"line":42,"column":18},"metadata":{"keysize":256,"primitive":"symmetric"}}
```

## Patterns

`cipherscope` relies on a `patterns.toml` file to define what to look for. This file contains definitions for:
- **Libraries**: Anchors used to detect specific crypto libraries, like import statements.
- **Algorithms**: Symbols and function calls associated with specific algorithms (e.g., "AES-GCM") within a library.

You can customize this file to add support for new libraries or improve detection for existing ones.
See [pattern configuration](docs/pattern-schema.md) for accepted fields, language
names, and validation behavior.

## Development

### Building from Source
1. Clone the repository.
2. Build the project using Cargo:
   ```bash
   cargo build --release
   ```
   The binary will be located at `./target/release/cipherscope`.

### Running Tests
To run the integration test suite:
```bash
cargo test
```

### Performance Micro-Benchmark
Run the scanning micro-benchmark (fixtures + repo mix, single-threaded and full CPU):
```bash
cargo bench --bench scan_bench
```
The benchmark shells out to the `cipherscope` binary and writes output to a temp file
to keep timing focused on scanning throughput.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
