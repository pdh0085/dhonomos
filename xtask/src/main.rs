//! Development tasks: `cargo xtask <command>`.
#![allow(clippy::print_stdout)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

mod bench;

#[derive(Debug, Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Performance regression gate (OP-11): clean PostgreSQL container, release `dhonomos`,
    /// `cwmp-load` scenarios. Results -> docs/perf/bench/history.jsonl, compared with
    /// docs/perf/bench/baseline.json; regression -> fail.
    Bench {
        /// Save this run as the new baseline.
        #[arg(long)]
        update_baseline: bool,
        /// Devices simulated.
        #[arg(long, default_value_t = 10_000)]
        devices: u32,
    },
    /// Write a CycloneDX 1.5 SBOM of the `dhonomos` binary (OP-09): Rust crates built for the
    /// release target + production npm packages of the UI bundle.
    Sbom {
        /// Output file.
        #[arg(long, default_value = "dist/dhonomos.cdx.json")]
        out: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Bench {
            update_baseline,
            devices,
        } => bench::run(update_baseline, devices),
        Cmd::Sbom { out } => sbom(&out),
    }
}

/// `name version -> sha256` from Cargo.lock.
fn lock_checksums() -> anyhow::Result<HashMap<(String, String), String>> {
    let text = std::fs::read_to_string("Cargo.lock").context("reading Cargo.lock")?;
    let mut out = HashMap::new();
    for block in text.split("[[package]]") {
        let field = |key: &str| {
            block.lines().find_map(|l| {
                l.strip_prefix(&format!("{key} = \""))
                    .and_then(|v| v.strip_suffix('"'))
                    .map(str::to_owned)
            })
        };
        if let (Some(n), Some(v), Some(c)) = (field("name"), field("version"), field("checksum")) {
            out.insert((n, v), c);
        }
    }
    Ok(out)
}

fn purl(name: &str, version: &str) -> String {
    format!("pkg:cargo/{name}@{version}")
}

/// Release target (Dockerfile: musl static) -> deps of other platforms stay out.
const RELEASE_TARGET: &str = "x86_64-unknown-linux-musl";

/// `(name, version)` of a crate.
type Crate = (String, String);

/// Crate list (root first, no repeats) + edges `parent -> children`.
type Graph = (Vec<Crate>, BTreeMap<Crate, BTreeSet<Crate>>);

/// Crates built into `dhonomos` for [`RELEASE_TARGET`].
/// `cargo tree` -> active features + target cfg only. Not `cargo metadata` resolve: it also
/// lists inactive optional deps (weak `dep?/feature`, e.g. sqlx -> sqlx-sqlite ->
/// libsqlite3-sys) + every platform -> SBOM with crates never built.
/// Normal edges only (no dev/build deps); proc-macros stay, as before.
fn built_crates() -> anyhow::Result<Graph> {
    let tree = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "-p",
            "dhonomos",
            "-e",
            "normal",
            "--target",
            RELEASE_TARGET,
            "--prefix",
            "depth",
            "-f",
            "{p}",
        ])
        .output()
        .context("running cargo tree")?;
    if !tree.status.success() {
        bail!(
            "cargo tree failed: {}",
            String::from_utf8_lossy(&tree.stderr)
        );
    }
    parse_tree(&String::from_utf8(tree.stdout)?)
}

/// `--prefix depth -f {p}` lines: `<depth><name> v<version>[ (<path>|proc-macro)][ (*)]`.
/// Parent = last line one level up. `(*)` = repeat, its subtree already printed.
fn parse_tree(text: &str) -> anyhow::Result<Graph> {
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    let mut edges: BTreeMap<Crate, BTreeSet<Crate>> = BTreeMap::new();
    let mut stack: Vec<Crate> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let rest = line.trim_start_matches(|c: char| c.is_ascii_digit());
        let depth: usize = line
            .get(..line.len() - rest.len())
            .and_then(|d| d.parse().ok())
            .with_context(|| format!("no depth in cargo tree line: {line}"))?;
        let mut words = rest.split_whitespace();
        let (Some(name), Some(version)) =
            (words.next(), words.next().and_then(|v| v.strip_prefix('v')))
        else {
            bail!("unexpected cargo tree line: {line}");
        };
        if depth > stack.len() {
            bail!("depth jump in cargo tree line: {line}");
        }
        stack.truncate(depth);
        let c = (name.to_owned(), version.to_owned());
        if let Some(parent) = stack.last() {
            edges.entry(parent.clone()).or_default().insert(c.clone());
        }
        stack.push(c.clone());
        if seen.insert(c.clone()) {
            order.push(c);
        }
    }
    if order.is_empty() {
        bail!("cargo tree printed no crates");
    }
    Ok((order, edges))
}

fn sbom(out: &PathBuf) -> anyhow::Result<()> {
    let (crates, edges) = built_crates()?;
    let Some((root, deps)) = crates.split_first() else {
        bail!("no crates");
    };
    if root.0 != "dhonomos" {
        bail!("cargo tree root is {}, not dhonomos", root.0);
    }
    // Licenses only (graph from cargo tree).
    let meta = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .context("running cargo metadata")?;
    if !meta.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&meta.stderr)
        );
    }
    let meta: Value = serde_json::from_slice(&meta.stdout)?;
    let licenses: HashMap<(&str, &str), &str> = meta["packages"]
        .as_array()
        .context("no packages")?
        .iter()
        .filter_map(|p| {
            Some((
                (p["name"].as_str()?, p["version"].as_str()?),
                p["license"].as_str()?,
            ))
        })
        .collect();
    let checksums = lock_checksums()?;
    let mut components = Vec::new();
    for (name, version) in deps {
        let mut c = json!({
            "type": "library",
            "bom-ref": purl(name, version),
            "name": name,
            "version": version,
            "purl": purl(name, version),
        });
        if let Some(l) = licenses.get(&(name.as_str(), version.as_str())) {
            c["licenses"] = json!([{ "expression": l }]);
        }
        if let Some(sum) = checksums.get(&(name.clone(), version.clone())) {
            c["hashes"] = json!([{ "alg": "SHA-256", "content": sum }]);
        }
        components.push(c);
    }
    // UI bundle is embedded in the binary. SvelteKit lists all as dev deps (bundler inlines
    // what is used) -> start from runtime packages in the bundle + follow their deps.
    let ui: Value = serde_json::from_str(
        &std::fs::read_to_string("ui/package-lock.json").context("reading ui/package-lock.json")?,
    )?;
    let lock = ui["packages"]
        .as_object()
        .context("no packages in the npm lockfile")?;
    let mut npm_seen = BTreeSet::new();
    let mut todo: Vec<String> = vec!["svelte".into(), "@sveltejs/kit".into()];
    while let Some(name) = todo.pop() {
        let Some(p) = lock.get(&format!("node_modules/{name}")) else {
            continue;
        };
        if !npm_seen.insert(name.clone()) {
            continue;
        }
        let version = p["version"].as_str().unwrap_or_default();
        let purl = format!("pkg:npm/{}@{version}", name.replace('@', "%40"));
        let mut c = json!({
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
        });
        if let Some(l) = p["license"].as_str() {
            c["licenses"] = json!([{ "expression": l }]);
        }
        components.push(c);
        for dep in p["dependencies"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k)
        {
            todo.push(dep.clone());
        }
    }
    let npm = npm_seen.len();
    let version = root.1.as_str();
    let dependencies: Vec<Value> = edges
        .iter()
        .map(|((n, v), to)| json!({ "ref": purl(n, v), "dependsOn": to.iter().map(|(n, v)| purl(n, v)).collect::<Vec<_>>() }))
        .collect();
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": { "components": [ { "type": "application", "name": "cargo xtask sbom" } ] },
            "component": {
                "type": "application",
                "bom-ref": purl("dhonomos", version),
                "name": "dhonomos",
                "version": version,
                "licenses": [ { "license": { "id": "Apache-2.0" } } ],
            },
        },
        "components": components,
        "dependencies": dependencies,
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&doc)?)?;
    println!(
        "{}: {} Rust crates, {npm} npm packages",
        out.display(),
        deps.len()
    );
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn c(name: &str, version: &str) -> Crate {
        (name.to_owned(), version.to_owned())
    }

    #[test]
    fn parse_tree_follows_depth_and_repeats() {
        let text = "0dhonomos v0.0.0 (/w/bins/dhonomos)\n\
                    1anyhow v1.0.104\n\
                    1async-trait v0.1.92 (proc-macro)\n\
                    2proc-macro2 v1.0.107\n\
                    3unicode-ident v1.0.26\n\
                    2quote v1.0.47\n\
                    3proc-macro2 v1.0.107 (*)\n\
                    1quote v1.0.47 (*)\n";
        let (order, edges) = parse_tree(text).unwrap();
        assert_eq!(
            order,
            [
                c("dhonomos", "0.0.0"),
                c("anyhow", "1.0.104"),
                c("async-trait", "0.1.92"),
                c("proc-macro2", "1.0.107"),
                c("unicode-ident", "1.0.26"),
                c("quote", "1.0.47"),
            ]
        );
        let root = &edges[&c("dhonomos", "0.0.0")];
        assert!(root.contains(&c("anyhow", "1.0.104")));
        assert!(root.contains(&c("quote", "1.0.47")));
        assert_eq!(root.len(), 3);
        assert_eq!(
            edges[&c("quote", "1.0.47")],
            BTreeSet::from([c("proc-macro2", "1.0.107")])
        );
        assert_eq!(
            edges[&c("proc-macro2", "1.0.107")],
            BTreeSet::from([c("unicode-ident", "1.0.26")])
        );
    }

    #[test]
    fn parse_tree_rejects_bad_lines() {
        assert!(parse_tree("").is_err());
        assert!(parse_tree("dhonomos v0.0.0\n").is_err());
        assert!(parse_tree("0dhonomos v0.0.0\n2skip v1.0.0\n").is_err());
    }
}
