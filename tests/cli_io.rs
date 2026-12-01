#[cfg(feature = "lang-c")]
use std::path::{Path, PathBuf};
use std::{fs, process::Command};
use tempfile::TempDir;

fn scanner() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cipherscope"))
}

#[test]
fn successful_scan_replaces_existing_output() {
    let dir = TempDir::new().unwrap();
    let output_path = dir.path().join("inventory.jsonl");
    fs::write(&output_path, "previous inventory\n").unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path())
        .arg("--output")
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fs::read(output_path).unwrap().is_empty());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn missing_root_fails_and_preserves_existing_output() {
    let dir = TempDir::new().unwrap();
    let output_path = dir.path().join("inventory.jsonl");
    fs::write(&output_path, "previous inventory\n").unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path().join("missing"))
        .arg("--output")
        .arg(&output_path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("scan incomplete"));
    assert_eq!(
        fs::read_to_string(output_path).unwrap(),
        "previous inventory\n"
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn invalid_exclusion_preserves_output() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("inventory.jsonl");
    fs::write(&path, "previous inventory").unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path())
        .args(["--exclude", "["])
        .arg("--output")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(path).unwrap(), "previous inventory");
}

#[cfg(feature = "lang-c")]
fn scan_paths(command: &mut Command) -> Vec<PathBuf> {
    let output = command.args(["--threads", "2"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut paths: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let finding: serde_json::Value = serde_json::from_str(line).unwrap();
            PathBuf::from(finding["path"].as_str().unwrap())
        })
        .collect();
    paths.sort();
    paths
}

#[cfg(feature = "lang-c")]
fn write_c_source(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "#include <openssl/evp.h>\n").unwrap();
}

#[cfg(feature = "lang-c")]
#[test]
fn exclusions_are_relative_to_each_root() {
    let dir = TempDir::new().unwrap();
    let absolute = dir.path().join("absolute");
    let relative = dir.path().join("relative");
    for root in [&absolute, &relative] {
        for source in [
            "vendor/excluded.c",
            "src/vendor/included.c",
            "generated/excluded.c",
            "src/generated/included.c",
            "src/cache/excluded.c",
        ] {
            write_c_source(&root.join(source));
        }
    }

    let actual = scan_paths(
        scanner()
            .current_dir(dir.path())
            .arg("--roots")
            .arg(&absolute)
            .args(["--roots", "relative"])
            .args([
                "--exclude",
                "vendor/**",
                "--exclude",
                "/generated/**",
                "--exclude",
                "**/cache/**",
            ]),
    );

    let mut expected = [
        absolute.join("src/vendor/included.c"),
        absolute.join("src/generated/included.c"),
        "relative/src/vendor/included.c".into(),
        "relative/src/generated/included.c".into(),
    ];
    expected.sort();
    assert_eq!(actual, expected);
}

#[cfg(feature = "lang-c")]
#[test]
fn overlapping_roots_scan_each_file_once_and_keep_explicit_ignored_files() {
    let dir = TempDir::new().unwrap();
    let project = dir.path().join("project");
    let source = project.join("src/source.c");
    let ignored = project.join("src/ignored.c");
    write_c_source(&source);
    write_c_source(&ignored);
    fs::write(project.join(".ignore"), "ignored.c\n").unwrap();

    let actual = scan_paths(
        scanner()
            .current_dir(dir.path())
            .args(["--roots", "project"])
            .arg("--roots")
            .arg(&project)
            .arg("--roots")
            .arg(project.join("src"))
            .arg("--roots")
            .arg(&source)
            .arg("--roots")
            .arg(&ignored),
    );

    assert_eq!(actual.len(), 2, "{actual:?}");
    assert!(actual.contains(&ignored), "{actual:?}");
    assert!(
        actual.contains(&source)
            || actual
                .iter()
                .any(|path| path == Path::new("project/src/source.c")),
        "{actual:?}"
    );
}

#[test]
fn output_cannot_replace_an_explicit_input() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("input.rs");
    let source = "use ring::digest;\n";
    fs::write(&path, source).unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(&path)
        .arg("--output")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite scan input"));
    assert_eq!(fs::read_to_string(path).unwrap(), source);
}

#[test]
fn output_cannot_replace_custom_patterns() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("custom.toml");
    let patterns = "library = []\n";
    fs::write(&path, patterns).unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path())
        .arg("--patterns")
        .arg(&path)
        .arg("--output")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(path).unwrap(), patterns);
}

#[cfg(feature = "lang-c")]
#[test]
fn failed_scan_still_streams_successful_findings_to_stdout() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("source.c"), "#include <openssl/evp.h>\n").unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path())
        .arg("--roots")
        .arg(dir.path().join("missing"))
        .args(["--threads", "1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("OpenSSL"));
}

#[cfg(unix)]
#[test]
fn output_symlink_does_not_modify_its_target() {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("source.rs");
    let output_path = dir.path().join("output.jsonl");
    fs::write(&source, "source text").unwrap();
    std::os::unix::fs::symlink(&source, &output_path).unwrap();
    let output = scanner()
        .arg("--roots")
        .arg(dir.path())
        .arg("--output")
        .arg(output_path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(source).unwrap(), "source text");
}
