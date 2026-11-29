//! `atenia-ctl model` and `atenia-ctl config` on the shipped catalog and
//! configuration, with the hardware captures of `atenia-models`.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::path::{Path, PathBuf};

use atenia_ctl::Hardware;
use common::{FakeSystem, Run, Scripted, snapshot};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A machine, the shipped vendor files and an empty atenia-llm state.
struct Setup {
    dir: tempfile::TempDir,
}

impl Setup {
    fn new(gpus: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fixtures = repo().join("crates/atenia-models/tests/fixtures/hardware");
        copy_tree(
            &fixtures.join("cpu/i7-11800h-wsl"),
            &dir.path().join("root/proc"),
        );
        let drm = dir.path().join("root/sys/class/drm");
        std::fs::create_dir_all(&drm).unwrap();
        for gpu in gpus {
            copy_tree(&fixtures.join("gpu").join(gpu), &drm);
        }
        let vendor = dir.path().join("vendor");
        std::fs::create_dir_all(vendor.join("models")).unwrap();
        std::fs::copy(
            repo().join("data/models/catalog.toml"),
            vendor.join("models/catalog.toml"),
        )
        .unwrap();
        std::fs::copy(repo().join("data/config/llm.toml"), vendor.join("llm.toml")).unwrap();
        for name in ["taskd.toml", "capd.toml"] {
            let from = repo().join("data/config").join(name);
            if from.exists() {
                std::fs::copy(from, vendor.join(name)).unwrap();
            }
        }
        std::fs::create_dir_all(dir.path().join("admin")).unwrap();
        std::fs::create_dir_all(dir.path().join("user")).unwrap();
        Self { dir }
    }

    fn run(&self, input: Scripted) -> Run {
        let mut run = Run::new(None, input);
        let p = self.dir.path();
        run.ctx.dirs.vendor = p.join("vendor");
        run.ctx.dirs.admin = p.join("admin");
        run.ctx.dirs.user = Some(p.join("user"));
        run.ctx.dirs.llm_state = p.join("llm");
        run.ctx.hardware = Hardware::Root(p.join("root"));
        run
    }

    /// Replaces the temporary directory in `text` so snapshots are stable.
    fn stable(&self, text: &str) -> String {
        text.replace(self.dir.path().to_str().unwrap(), "<tmp>")
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tier_of_the_reference_laptop_cpu() {
    let setup = Setup::new(&["wsl-vgem"]);
    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["model", "tier"]).await, 0, "{}", run.err.text());
    snapshot("model/tier-cpu.txt", &run.out.text());

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["--json", "model", "tier"]).await, 0);
    let doc: serde_json::Value = serde_json::from_str(&run.out.text()).unwrap();
    assert!(doc["assessment"].is_object(), "{doc}");
    snapshot("model/tier-cpu.json", &run.out.text());
}

#[tokio::test(flavor = "current_thread")]
async fn tier_with_a_gpu() {
    let setup = Setup::new(&["amd-rx6600"]);
    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["model", "tier"]).await, 0, "{}", run.err.text());
    snapshot("model/tier-rx6600.txt", &run.out.text());
}

#[tokio::test(flavor = "current_thread")]
async fn status_lists_the_catalog() {
    let setup = Setup::new(&["wsl-vgem"]);
    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["model", "status"]).await, 0, "{}", run.err.text());
    snapshot("model/status.txt", &setup.stable(&run.out.text()));

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["--json", "model", "status"]).await, 0);
    snapshot("model/status.json", &setup.stable(&run.out.text()));
}

#[tokio::test(flavor = "current_thread")]
async fn pull_needs_the_licence_and_starts_the_pull_unit() {
    let setup = Setup::new(&["wsl-vgem"]);
    let model = "smollm2-360m-instruct-q8_0";

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["model", "pull", model]).await, 1);
    snapshot("model/pull-no-licence.err.txt", &run.err.text());

    let mut run = setup.run(Scripted::default());
    assert_eq!(
        run.run(&["model", "pull", model, "--accept-licence", "MIT"])
            .await,
        1
    );
    snapshot("model/pull-wrong-licence.err.txt", &run.err.text());

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["model", "pull", "no-such-model"]).await, 1);
    snapshot("model/pull-unknown.err.txt", &run.err.text());

    let system = FakeSystem::default();
    let mut run = setup.run(Scripted::default());
    run.ctx.system = Box::new(system.clone());
    let status = run
        .run(&["model", "pull", model, "--accept-licence", "Apache-2.0"])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    assert_eq!(
        *system.started.lock().unwrap(),
        [format!("atenia-llm-pull@{model}:Apache-2.0.service")]
    );
    snapshot("model/pull.out.txt", &run.out.text());

    let system = FakeSystem {
        fail_start: true,
        ..FakeSystem::default()
    };
    let mut run = setup.run(Scripted::default());
    run.ctx.system = Box::new(system);
    let status = run
        .run(&["model", "pull", model, "--accept-licence", "Apache-2.0"])
        .await;
    assert_eq!(status, 1);
    snapshot("model/pull-failed.err.txt", &run.err.text());
}

#[tokio::test(flavor = "current_thread")]
async fn config_show_merges_the_layers() {
    let setup = Setup::new(&["wsl-vgem"]);
    std::fs::write(
        setup.dir.path().join("admin/llm.toml"),
        "# The administrator's choice.\nctx_size = 2048\n",
    )
    .unwrap();
    let mut run = setup.run(Scripted::default());
    assert_eq!(
        run.run(&["config", "show", "llm"]).await,
        0,
        "{}",
        run.err.text()
    );
    snapshot("config/llm.txt", &setup.stable(&run.out.text()));

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["--json", "config", "show", "llm"]).await, 0);
    snapshot("config/llm.json", &setup.stable(&run.out.text()));

    let mut run = setup.run(Scripted::default());
    assert_eq!(run.run(&["config", "show"]).await, 0, "{}", run.err.text());
    snapshot("config/all.txt", &setup.stable(&run.out.text()));
}

#[tokio::test(flavor = "current_thread")]
async fn json_output_and_errors_are_one_document() {
    let setup = Setup::new(&["wsl-vgem"]);
    for args in [
        vec!["--json", "model", "status"],
        vec!["--json", "model", "tier"],
        vec!["--json", "config", "show"],
        vec!["--json", "config", "show", "taskd"],
    ] {
        let mut run = setup.run(Scripted::default());
        assert_eq!(run.run(&args).await, 0, "{args:?}: {}", run.err.text());
        let text = run.out.text();
        let mut docs = serde_json::Deserializer::from_str(&text).into_iter::<serde_json::Value>();
        let doc = docs.next().unwrap().unwrap();
        assert!(docs.next().is_none(), "{args:?}: more than one document");
        assert!(doc.get("error").is_none(), "{args:?}: {doc}");
    }

    // A failed pull: the error document has the exit status, and nothing
    // was started.
    let system = FakeSystem::default();
    let mut run = setup.run(Scripted::default());
    run.ctx.system = Box::new(system.clone());
    let status = run
        .run(&["--json", "model", "pull", "smollm2-360m-instruct-q8_0"])
        .await;
    assert_eq!(status, 1);
    let doc: serde_json::Value = serde_json::from_str(&run.out.text()).unwrap();
    assert_eq!(doc["error"]["status"], 1, "{doc}");
    assert!(
        doc["error"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("--accept-licence Apache-2.0")),
        "{doc}"
    );
    assert_eq!(*system.started.lock().unwrap(), Vec::<String>::new());
}

#[tokio::test(flavor = "current_thread")]
async fn a_licence_or_model_that_could_break_the_unit_name_is_refused() {
    // The unit is `atenia-llm-pull@<ID>:<SPDX>.service`: an ID or licence
    // with `/`, `:`, `@` or spaces must never reach systemctl.
    let setup = Setup::new(&["wsl-vgem"]);
    for (model, licence) in [
        ("smollm2-360m-instruct-q8_0", "Apache-2.0:x"),
        ("smollm2-360m-instruct-q8_0", "Apache-2.0 MIT"),
        ("smollm2-360m-instruct-q8_0", "../Apache-2.0"),
        ("../smollm2-360m-instruct-q8_0", "Apache-2.0"),
        ("smollm2@x", "Apache-2.0"),
    ] {
        let system = FakeSystem::default();
        let mut run = setup.run(Scripted::default());
        run.ctx.system = Box::new(system.clone());
        let status = run
            .run(&["model", "pull", model, "--accept-licence", licence])
            .await;
        assert_ne!(status, 0, "{model} {licence}");
        assert!(
            system.started.lock().unwrap().is_empty(),
            "{model} {licence}: started {:?}",
            system.started.lock().unwrap()
        );
    }
}
